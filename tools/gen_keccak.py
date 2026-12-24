#!/usr/bin/env python3
"""Generate lib/hash/pqc_keccak.silica: SHA3-256, SHA3-512, SHAKE128 and SHAKE256 (FIPS 202).

The round constants come from the rc(t) linear feedback shift register and the rotation offsets from the
rho step's (x, y) walk, both as FIPS 202 section 3.2 defines them, so no constant is typed by hand. One
Keccak-f[1600] round is a single straight-line function that keeps all 25 lanes in local bindings; the
24 rounds are unrolled.

Run from the repository root:  python3 tools/gen_keccak.py
"""
import re
from pathlib import Path

MASK64 = (1 << 64) - 1


def rc_bit_ref(t):
    # FIPS 202 Algorithm 5, written literally on a list of bits.
    if t % 255 == 0:
        return 1
    R = [1, 0, 0, 0, 0, 0, 0, 0]
    for _ in range(1, t % 255 + 1):
        R = [0] + R
        R[0] ^= R[8]
        R[4] ^= R[8]
        R[5] ^= R[8]
        R[6] ^= R[8]
        R = R[:8]
    return R[0]


def round_constant(ir):
    rc = 0
    for j in range(7):
        if rc_bit_ref(j + 7 * ir):
            rc |= 1 << ((1 << j) - 1)
    return rc


RC = [round_constant(i) for i in range(24)]
assert RC[0] == 1 and RC[1] == 0x8082 and RC[23] == 0x8000000080008008

# Rotation offsets r[x][y] (FIPS 202 Algorithm 2).
ROT = [[0] * 5 for _ in range(5)]
x, y = 1, 0
for t in range(24):
    ROT[x][y] = ((t + 1) * (t + 2) // 2) % 64
    x, y = y, (2 * x + 3 * y) % 5
assert ROT[1][0] == 1 and ROT[0][2] == 3 and ROT[4][4] == 14


def lane(x, y):
    return x + 5 * y


def round_fn():
    out = []
    for y in range(5):
        for x in range(5):
            out.append(f"        a{x}{y}: uint64 <- read_buf(cx, {lane(x, y)});")
    for x in range(5):
        out.append(
            f"        c{x}: uint64 <- (((a{x}0 bxor a{x}1) bxor a{x}2) bxor a{x}3) bxor a{x}4;"
        )
    for x in range(5):
        out.append(f"        d{x}: uint64 <- c{(x - 1) % 5} bxor (c{(x + 1) % 5} rotl 1);")
    # rho and pi: B[y, 2x + 3y] = rot(A[x, y] xor D[x], r[x, y])
    for y in range(5):
        for x in range(5):
            bx, by = y, (2 * x + 3 * y) % 5
            r = ROT[x][y]
            if r == 0:
                out.append(f"        b{bx}{by}: uint64 <- a{x}{y} bxor d{x};")
            else:
                out.append(f"        b{bx}{by}: uint64 <- (a{x}{y} bxor d{x}) rotl {r};")
    # chi, and iota on lane (0, 0)
    writes = []
    for y in range(5):
        for x in range(5):
            expr = f"b{x}{y} bxor ((bnot b{(x + 1) % 5}{y}) band b{(x + 2) % 5}{y})"
            if x == 0 and y == 0:
                expr = f"({expr}) bxor rcon"
            writes.append(f"        _: atom <- write_buf(cx, {lane(x, y)}, {expr})")
    out.append(";\n".join(writes))
    body = "\n".join(out)
    return f"""// One round of Keccak-f[1600] on lanes 0..24 of cx, with round constant rcon.
fn round(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32)), rcon: uint64) -> atom {{
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint64, 32)) <- cx_p;
{body}
    produces
        pure :pqc_done
    end
}}
"""


def permute_fn():
    calls = "\n".join(f"        _: atom <- round(cx_p, 0x{c:016x});" for c in RC)
    return f"""// Keccak-f[1600]: the 24 rounds.
fn permute(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32))) -> atom {{
    sequence
{calls.rstrip(';')}
    produces
        pure :pqc_done
    end
}}
"""


def fixed_squeeze(n):
    writes = ";\n".join(f"        _: atom <- write_buf_le64(out, {8 * k}, read_buf(cx, {k}))" for k in range(n // 8))
    return f"""// Writes the first {n} bytes of output to out (a buf of {n} bytes): {n // 8} little-endian lanes. It is called
// once, right after finish, when the output starts at lane 0.
fn squeeze_{n}(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32)), out_p: (region(LO, normal), buf(LO, normal, uint8, {n}))) -> atom {{
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint64, 32)) <- cx_p;
        (_: region(LO, normal), out: buf(LO, normal, uint8, {n})) <- out_p;
{writes}
    produces
        pure :pqc_done
    end
}}
"""


def sha3_fns(bits, rate):
    n = bits // 8
    return f"""// Starts a SHA3-{bits} computation in cx.
fn init_sha3_{bits}(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32))) -> atom {{
    init(cx_p, {rate})
}}

// Finishes a SHA3-{bits} computation and writes the {n}-byte digest to out. The context is cleared.
fn final_sha3_{bits}(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32)), out_p: (region(LO, normal), buf(LO, normal, uint8, {n}))) -> atom {{
    sequence
        _: atom <- finish(cx_p, 6);
        _: atom <- squeeze_{n}(cx_p, out_p);
        _: atom <- clear(cx_p)
    produces
        pure :pqc_done
    end
}}

// SHA3-{bits} of len bytes of msg starting at off, in one call.
fn sha3_{bits}(msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), off: int64, len: int64, out_p: (region(LO, normal), buf(LO, normal, uint8, {n}))) -> atom {{
    sequence proc[mem(normal)]
        LC: lifetime <- fresh_lifetime();
        rc: region(LC, normal) <- alloc_region(normal);
        cx: buf(LC, normal, uint64, 32) <- alloc_buf(rc, 32);
        _: atom <- init((rc, cx), {rate});
        _: atom <- update((rc, cx), msg_n, msg_p, off, len);
        _: atom <- final_sha3_{bits}((rc, cx), out_p)
    produces
        pure :pqc_done
    end
}}
"""


def shake_fns(bits, rate):
    return f"""// Starts a SHAKE{bits} computation in cx.
fn init_shake{bits}(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32))) -> atom {{
    init(cx_p, {rate})
}}

// SHAKE{bits} of len bytes of msg starting at off, in one call: fills all of out (out_n bytes).
fn shake{bits}(msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), off: int64, len: int64, out_n: int64, out_p: (region(LO, normal), buf(LO, normal, uint8, out_n))) -> atom {{
    sequence proc[mem(normal)]
        LC: lifetime <- fresh_lifetime();
        rc: region(LC, normal) <- alloc_region(normal);
        cx: buf(LC, normal, uint64, 32) <- alloc_buf(rc, 32);
        _: atom <- init((rc, cx), {rate});
        _: atom <- update((rc, cx), msg_n, msg_p, off, len);
        _: atom <- finish_shake((rc, cx));
        _: atom <- squeeze((rc, cx), out_n, out_p, 0, out_n);
        _: atom <- clear((rc, cx))
    produces
        pure :pqc_done
    end
}}
"""


LICENSE = """{-

   Copyright 2026 Lee Scott Barney

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
-}

"""

HEADER = LICENSE + """// pqc_keccak: SHA3-256, SHA3-512, SHAKE128 and SHAKE256, as FIPS 202 defines them.
//
// GENERATED by tools/gen_keccak.py. Do not edit by hand: change the generator and run it again.
//
// Use
//   One call:  sha3_256(msg_n, (rm, msg), off, len, (ro, out32))    sha3_512(msg_n, (rm, msg), off, len, (ro, out64))
//              shake128(msg_n, (rm, msg), off, len, out_n, (ro, out))    shake256(... the same ...)
//   Streaming: init_sha3_256 / init_sha3_512 / init_shake128 / init_shake256 ((rc, cx)), then
//              update((rc, cx), msg_n, (rm, msg), off, len) any number of times (or update_1568, update_2592 or update_3168,
//              without msg_n, for a message buffer of exactly that many bytes), then
//              - for SHA3: final_sha3_256((rc, cx), (ro, out32)) or final_sha3_512((rc, cx), (ro, out64));
//              - for SHAKE: finish_shake((rc, cx)) once, then squeeze((rc, cx), out_n, (ro, out), off, len) any
//                number of times (each call continues the output stream), then clear((rc, cx)).
//
// The context cx is a buf(LC, normal, uint64, 32) that the caller allocates. A message buffer's size must be
// bound to a variable named msg_n, and a variable-size output buffer's to out_n (Silica matches buffer
// sizes by name). The message, the context and the output must each be in a region of their own.
//
// Context layout (uint64 words)
//   0..24   the state lanes, lane (x, y) at word x + 5y
//   25      rate in bytes (168 SHAKE128, 136 SHAKE256 and SHA3-256, 72 SHA3-512)
//   26      byte position within the rate, while absorbing and while squeezing
//   27..31  unused
//
// Recursion. Silica has no loops. Repeated work over a buffer here is tail recursion: a function whose last act
// is to call itself, with the index advanced by the result of a leaf function that does one step and returns how
// far it went (`walk(..., i + step(..., i), stop)`). The compiler turns that self call into a jump, so the
// recursion runs in constant stack however long the buffer is. A self call made from inside a sequence's `produces` is an
// ordinary call and uses stack for every step, so it is kept for short, bounded walks only.

use pqc_numbers;

export update_1568/4, update_2592/4, update_3168/4, init_sha3_256/1, init_sha3_512/1, init_shake128/1, init_shake256/1, update/5, final_sha3_256/2, final_sha3_512/2, finish_shake/1, squeeze/5, clear/1, sha3_256/5, sha3_512/5, shake128/6, shake256/6;

"""

COMMON = """fn init(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32)), rate: uint64) -> atom {
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint64, 32)) <- cx_p;
        _: atom <- clear(cx_p);
        _: atom <- write_buf(cx, 25, rate)
    produces
        pure :pqc_done
    end
}

// Writes 0 to every word of cx.
fn clear(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32))) -> atom {
    zero_words(cx_p, 0)
}

fn zero_words(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32)), i: int64) -> atom {
    case i >= 32 of {
        true -> :pqc_done;
        false -> zero_words(cx_p, i + zero_word(cx_p, i))
    }
}

fn zero_word(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32)), i: int64) -> int64 {
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint64, 32)) <- cx_p;
        _: atom <- write_buf(cx, i, 0)
    produces
        pure 1
    end
}

// XORs byte b into the state at byte position p (lanes are little-endian).
fn xor_byte(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32)), p: int64, b: uint64) -> atom {
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint64, 32)) <- cx_p;
        w: uint64 <- read_buf(cx, p / 8);
        _: atom <- write_buf(cx, p / 8, w bxor (b shl (8 * (p % 8))))
    produces
        pure :pqc_done
    end
}

// Absorbs len bytes of msg, starting at off.
fn update(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32)), msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), off: int64, len: int64) -> atom {
    absorb(cx_p, msg_n, msg_p, off, off + len)
}

fn absorb(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32)), msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), i: int64, stop: int64) -> atom {
    case i >= stop of {
        true -> :pqc_done;
        false -> absorb(cx_p, msg_n, msg_p, i + take(cx_p, msg_n, msg_p, i, whole_block_bytes(cx_p, stop - i)), stop)
    }
}

// The rate in bytes when a whole rate block can be absorbed at once: the position is at the start of a block
// and at least that many bytes are left. Otherwise 0.
fn whole_block_bytes(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32)), left: int64) -> int64 {
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint64, 32)) <- cx_p;
        rate: uint64 <- read_buf(cx, 25);
        pos: uint64 <- read_buf(cx, 26)
    produces
        pure case pos == 0 and left >= pqc_numbers@int_of_u64(rate) of {
            true -> pqc_numbers@int_of_u64(rate);
            false -> 0
        }
    end
}

// Absorbs the next bytes of the message and returns how many: a whole rate block (`whole` bytes), or one byte.
fn take(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32)), msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), i: int64, whole: int64) -> int64 {
    case whole of {
        0 -> put_byte(cx_p, read_byte(msg_n, msg_p, i));
        n: int64 -> whole_block(cx_p, msg_n, msg_p, i, n)
    }
}

// XORs a whole rate block into the state as little-endian lanes, then permutes. Returns the rate.
fn whole_block(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32)), msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), i: int64, rate: int64) -> int64 {
    sequence
        _: atom <- xor_lanes(cx_p, msg_n, msg_p, i, 0, rate / 8);
        _: atom <- permute(cx_p)
    produces
        pure rate
    end
}

fn xor_lanes(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32)), msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), i: int64, k: int64, lanes: int64) -> atom {
    case k >= lanes of {
        true -> :pqc_done;
        false -> xor_lanes(cx_p, msg_n, msg_p, i, k + xor_lane(cx_p, msg_n, msg_p, i, k), lanes)
    }
}

fn xor_lane(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32)), msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), i: int64, k: int64) -> int64 {
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint64, 32)) <- cx_p;
        (_: region(LM, normal), msg: buf(LM, normal, uint8, msg_n)) <- msg_p;
        _: atom <- write_buf(cx, k, read_buf(cx, k) bxor read_buf_le64(msg, i + 8 * k))
    produces
        pure 1
    end
}

// Byte i of the message as a uint64. Silica has no type conversions, so the byte is read inside a
// little-endian word of the message and shifted out of it: the same steps whatever the byte is. A message of
// fewer than 8 bytes has no such word, and its byte goes through an 8-byte buffer instead.
fn read_byte(msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), i: int64) -> uint64 {
    case msg_n >= 8 of {
        true -> byte_in_word(msg_n, msg_p, i, case i + 8 <= msg_n of { true -> i; false -> msg_n - 8 });
        false -> byte_through_buffer(msg_n, msg_p, i)
    }
}

fn byte_in_word(msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), i: int64, j: int64) -> uint64 {
    sequence proc[mem(normal)]
        (_: region(LM, normal), msg: buf(LM, normal, uint8, msg_n)) <- msg_p;
        w: uint64 <- read_buf_le64(msg, j);
        sh: int64 <- 8 * (i - j)
    produces
        pure (w shr sh) band 255
    end
}

fn byte_through_buffer(msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), i: int64) -> uint64 {
    sequence proc[mem(normal)]
        (_: region(LM, normal), msg: buf(LM, normal, uint8, msg_n)) <- msg_p;
        LS: lifetime <- fresh_lifetime();
        rs: region(LS, normal) <- alloc_region(normal);
        s: buf(LS, normal, uint8, 8) <- alloc_buf(rs, 8);
        _: atom <- fill_buf(s, 0);
        _: atom <- write_buf(s, 0, read_buf(msg, i));
        w: uint64 <- read_buf_le64(s, 0);
        _: atom <- zeroize(rs, s)
    produces
        pure w
    end
}

// Absorbs one byte, and permutes when a full rate block has been absorbed. Returns 1.
fn put_byte(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32)), b: uint64) -> int64 {
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint64, 32)) <- cx_p;
        rate: uint64 <- read_buf(cx, 25);
        pos: uint64 <- read_buf(cx, 26);
        _: atom <- xor_byte(cx_p, pqc_numbers@int_of_u64(pos), b);
        _: atom <- write_buf(cx, 26, pos + 1);
        _: atom <- permute_if_full(cx_p, pos + 1 == rate)
    produces
        pure 1
    end
}

fn permute_if_full(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32)), full: boolean) -> atom {
    case full of {
        true -> permute_and_restart(cx_p);
        false -> :pqc_done
    }
}

fn permute_and_restart(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32))) -> atom {
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint64, 32)) <- cx_p;
        _: atom <- permute(cx_p);
        _: atom <- write_buf(cx, 26, 0)
    produces
        pure :pqc_done
    end
}

// Ends absorbing: adds the domain separation bits ds and the pad10*1 padding, permutes, and starts
// squeezing at byte 0. ds is 6 for SHA3 and 31 (0x1F) for SHAKE.
fn finish(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32)), ds: uint64) -> atom {
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint64, 32)) <- cx_p;
        rate: uint64 <- read_buf(cx, 25);
        pos: uint64 <- read_buf(cx, 26);
        _: atom <- xor_byte(cx_p, pqc_numbers@int_of_u64(pos), ds);
        _: atom <- xor_byte(cx_p, pqc_numbers@int_of_u64(rate) - 1, 128);
        _: atom <- permute_and_restart(cx_p)
    produces
        pure :pqc_done
    end
}

// Ends absorbing for SHAKE128 or SHAKE256.
fn finish_shake(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32))) -> atom {
    finish(cx_p, 31)
}

// Writes the next output byte at out[i], permuting first when the rate block is used up. Returns 1.
fn give_byte(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32)), out_n: int64, out_p: (region(LO, normal), buf(LO, normal, uint8, out_n)), i: int64) -> int64 {
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint64, 32)) <- cx_p;
        rate: uint64 <- read_buf(cx, 25);
        pos0: uint64 <- read_buf(cx, 26);
        _: atom <- permute_if_full(cx_p, pos0 == rate);
        pos: uint64 <- read_buf(cx, 26);
        p: int64 <- pqc_numbers@int_of_u64(pos);
        w: uint64 <- read_buf(cx, p / 8);
        _: atom <- write_buf(cx, 26, pos + 1);
        sh: int64 <- 8 * (p % 8)
    produces
        pure put_out(out_n, out_p, i, (w shr sh) band 255)
    end
}

// Squeezes len bytes into out, starting at off. Each call continues where the last one ended.
fn squeeze(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32)), out_n: int64, out_p: (region(LO, normal), buf(LO, normal, uint8, out_n)), off: int64, len: int64) -> atom {
    squeeze_range(cx_p, out_n, out_p, off, off + len)
}

fn squeeze_range(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32)), out_n: int64, out_p: (region(LO, normal), buf(LO, normal, uint8, out_n)), i: int64, stop: int64) -> atom {
    case i >= stop of {
        true -> :pqc_done;
        false -> squeeze_range(cx_p, out_n, out_p, i + give(cx_p, out_n, out_p, i, stop - i), stop)
    }
}

// Writes the next output and returns how many bytes: a whole lane of 8 when the position is at the start of a
// lane and 8 bytes are wanted, otherwise one byte. Permutes first when the rate block is used up.
fn give(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32)), out_n: int64, out_p: (region(LO, normal), buf(LO, normal, uint8, out_n)), i: int64, left: int64) -> int64 {
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint64, 32)) <- cx_p;
        rate: uint64 <- read_buf(cx, 25);
        pos0: uint64 <- read_buf(cx, 26);
        _: atom <- permute_if_full(cx_p, pos0 == rate);
        pos: uint64 <- read_buf(cx, 26);
        p: int64 <- pqc_numbers@int_of_u64(pos)
    produces
        pure case p % 8 == 0 and left >= 8 of {
            true -> give_lane(cx_p, out_n, out_p, i, p);
            false -> give_byte(cx_p, out_n, out_p, i)
        }
    end
}

fn give_lane(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32)), out_n: int64, out_p: (region(LO, normal), buf(LO, normal, uint8, out_n)), i: int64, p: int64) -> int64 {
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint64, 32)) <- cx_p;
        (_: region(LO, normal), out: buf(LO, normal, uint8, out_n)) <- out_p;
        _: atom <- write_buf_le64(out, i, read_buf(cx, p / 8));
        _: atom <- write_buf(cx, 26, pqc_numbers@u64_of(p + 8))
    produces
        pure 8
    end
}

// Writes the byte v (below 256) at out[i] and returns 1. Silica has no type conversions, so the byte is put into
// the little-endian word of out around it: the same steps whatever the byte is. An out of fewer than 8 bytes has
// no such word, and the byte goes through an 8-byte buffer instead.
fn put_out(out_n: int64, out_p: (region(LO, normal), buf(LO, normal, uint8, out_n)), i: int64, v: uint64) -> int64 {
    case out_n >= 8 of {
        true -> put_in_word(out_n, out_p, i, case i + 8 <= out_n of { true -> i; false -> out_n - 8 }, v);
        false -> put_through_buffer(out_n, out_p, i, v)
    }
}

fn put_in_word(out_n: int64, out_p: (region(LO, normal), buf(LO, normal, uint8, out_n)), i: int64, j: int64, v: uint64) -> int64 {
    sequence proc[mem(normal)]
        (_: region(LO, normal), out: buf(LO, normal, uint8, out_n)) <- out_p;
        w: uint64 <- read_buf_le64(out, j);
        sh: int64 <- 8 * (i - j);
        mask: uint64 <- 255;
        _: atom <- write_buf_le64(out, j, (w band (bnot (mask shl sh))) bor (v shl sh))
    produces
        pure 1
    end
}

fn put_through_buffer(out_n: int64, out_p: (region(LO, normal), buf(LO, normal, uint8, out_n)), i: int64, v: uint64) -> int64 {
    sequence proc[mem(normal)]
        (_: region(LO, normal), out: buf(LO, normal, uint8, out_n)) <- out_p;
        LS: lifetime <- fresh_lifetime();
        rs: region(LS, normal) <- alloc_region(normal);
        s: buf(LS, normal, uint8, 8) <- alloc_buf(rs, 8);
        _: atom <- write_buf_le64(s, 0, v);
        _: atom <- write_buf(out, i, read_buf(s, 0));
        _: atom <- zeroize(rs, s)
    produces
        pure 1
    end
}

"""


def fixed_absorb(n):
    """update_N: absorbs part of a message buffer of exactly N bytes.

    ML-KEM hashes its keys and ciphertexts, which are buffers of a fixed size. Silica matches a buffer's size
    by name, so a buffer declared with a literal size cannot be passed to update, whose message size is the
    name msg_n. update_N copies the buffer with copy_buf into one whose size is msg_n (copy_buf checks once, at
    run time, that the lengths are equal) and gives that to update. One function, where a copy of the seven
    absorb functions for each size took about 9 KB on the Nucleo. The copy may hold a secret (a decapsulation
    key), so it is zeroized before it is released, as well as cleared by the runtime on release.
    """
    return f"""// Absorbs len bytes of msg, a buffer of exactly {n} bytes, starting at off: msg is copied into a buffer whose
// size is msg_n, which update takes, and the copy is zeroized afterwards.
fn update_{n}(cx_p: (region(LC, normal), buf(LC, normal, uint64, 32)), msg_p: (region(LM, normal), buf(LM, normal, uint8, {n})), off: int64, len: int64) -> atom {{
    sequence proc[mem(normal)]
        (_: region(LM, normal), msg: buf(LM, normal, uint8, {n})) <- msg_p;
        LW: lifetime <- fresh_lifetime();
        rw: region(LW, normal) <- alloc_region(normal);
        msg_n: int64 <- {n};
        copy: buf(LW, normal, uint8, msg_n) <- alloc_buf(rw, msg_n);
        _: atom <- copy_buf(copy, msg);
        done: atom <- update(cx_p, msg_n, (rw, copy), off, len);
        _: atom <- zeroize(rw, copy)
    produces
        pure done
    end
}}
"""


def fixed_absorb_in_place(n):
    """update_N and its helpers: the absorb functions again, for a message buffer of exactly N bytes, with no copy.

    ML-KEM hashes its keys and ciphertexts, which are buffers of a fixed size. Silica matches a buffer's size
    by name, so a buffer declared with a literal size cannot be passed to update, whose message size is the
    name msg_n. These copies of the absorb functions take the literal size instead.
    """
    start = COMMON.index("// Absorbs len bytes of msg, starting at off.")
    end = COMMON.index("// Absorbs one byte, and permutes when a full rate block has been absorbed.")
    text = COMMON[start:end]
    # whole_block_bytes does not take the message, so the one in COMMON serves every size.
    a = text.index("// The rate in bytes when a whole rate block can be absorbed at once")
    b = text.index("// Absorbs the next bytes of the message and returns how many")
    text = text[:a] + text[b:]
    text = text.replace("msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n))", f"msg_p: (region(LM, normal), buf(LM, normal, uint8, {n}))")
    text = text.replace("msg_n, msg_p", "msg_p")
    text = re.sub(r"\bmsg_n\b", str(n), text)
    for name in ("update", "absorb", "take", "whole_block", "xor_lanes", "xor_lane", "read_byte", "byte_in_word", "byte_through_buffer"):
        text = re.sub(r"\b%s\(" % name, f"{name}_{n}(", text)
    text = text.replace("// Absorbs len bytes of msg, starting at off.", f"// Absorbs len bytes of msg, a buffer of exactly {n} bytes, starting at off.")
    return text


# ML-KEM-1024's encapsulation keys and ciphertexts (1568) and decapsulation keys (3168) are absorbed through a copy:
# one function each. ML-DSA-87's public key (2592) is absorbed in place, by its own copy of the absorb functions,
# because ML-DSA hashes it while its 19.5 KB working buffer is held: on the Nucleo the 2,592-byte copy left no
# block large enough, and :pqc_signer ran out of memory at a verification.
FIXED_ABSORB = [1568, 3168]
FIXED_ABSORB_IN_PLACE = [2592]


def main():
    parts = [
        HEADER,
        COMMON,
        round_fn(),
        permute_fn(),
        *[fixed_absorb(n) for n in FIXED_ABSORB],
        *[fixed_absorb_in_place(n) for n in FIXED_ABSORB_IN_PLACE],
        fixed_squeeze(32),
        fixed_squeeze(64),
        sha3_fns(256, 136),
        sha3_fns(512, 72),
        shake_fns(128, 168),
        shake_fns(256, 136),
    ]
    out = Path(__file__).resolve().parent.parent / "lib" / "hash" / "pqc_keccak.silica"
    out.write_text("\n".join(p.rstrip("\n") + "\n" for p in parts))
    print("wrote", out)


if __name__ == "__main__":
    main()
