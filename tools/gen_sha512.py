#!/usr/bin/env python3
"""Generate lib/hash/pqc_sha512.silica: SHA-512 and SHA-384 (FIPS 180-4).

The round constants and initial hash values are computed here from the
primes, exactly as FIPS 180-4 section 4.2.3 and 5.3 define them, so no
constant is typed by hand. The 80 rounds are unrolled because Silica has
no constant tables yet (docs/needed-silica-changes.md, item 8).

Run from the repository root:  python3 tools/gen_sha512.py
"""
from math import isqrt
from pathlib import Path

MASK64 = (1 << 64) - 1


def icbrt(n):
    x = 1 << ((n.bit_length() + 2) // 3)
    while True:
        y = (2 * x + n // (x * x)) // 3
        if y >= x:
            break
        x = y
    while x ** 3 > n:
        x -= 1
    while (x + 1) ** 3 <= n:
        x += 1
    return x


PRIMES = [p for p in range(2, 500) if all(p % d for d in range(2, isqrt(p) + 1))]
K = [icbrt(p << 192) & MASK64 for p in PRIMES[:80]]
IV512 = [isqrt(p << 128) & MASK64 for p in PRIMES[:8]]
IV384 = [isqrt(p << 128) & MASK64 for p in PRIMES[8:16]]

assert K[0] == 0x428A2F98D728AE22 and K[79] == 0x6C44198C4A475817
assert IV512[0] == 0x6A09E667F3BCC908 and IV384[0] == 0xCBBB9D5DC1059ED8


def h(v):
    return "0x%016x" % v


def init_fn(name, iv, label):
    writes = "\n".join(
        "        _: atom <- write_buf(cx, %d, %s);" % (i, h(v)) for i, v in enumerate(iv)
    )
    return f"""// Starts a {label} computation in cx.
fn {name}(cx_p: (region(LC, normal), buf(LC, normal, uint64, 40))) -> atom {{
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint64, 40)) <- cx_p;
{writes}
        _: atom <- zero_words(cx_p, 8, 40)
    produces
        pure :pqc_done
    end
}}
"""


def compress_fn():
    lines = ["        _: atom <- load_vars(cx_p);"]
    for t in range(80):
        if t >= 16:
            lines.append("        _: atom <- schedule(cx_p, %d);" % t)
        lines.append("        _: atom <- round(cx_p, %d, %s);" % (t, h(K[t])))
    lines.append("        _: atom <- add_vars(cx_p);")
    lines.append("        _: atom <- zero_words(cx_p, 16, 32);")
    lines.append("        _: atom <- write_buf(cx, 32, 0)")
    body = "\n".join(lines)
    return f"""// Compresses the 128-byte block held in words 16..31 into the hash value (words 0..7),
// then clears the block and the block byte count.
fn compress(cx_p: (region(LC, normal), buf(LC, normal, uint64, 40))) -> atom {{
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint64, 40)) <- cx_p;
{body}
    produces
        pure :pqc_done
    end
}}
"""


def final_fn(name, words, label):
    nbytes = words * 8
    stores = "\n".join(
        "        _: atom <- store_word_%d(cx_p, out_p, %d);" % (nbytes, i) for i in range(words)
    )
    return f"""// Finishes a {label} computation and writes the {nbytes}-byte digest to out.
fn {name}(cx_p: (region(LC, normal), buf(LC, normal, uint64, 40)), out_p: (region(LO, normal), buf(LO, normal, uint8, {nbytes}))) -> atom {{
    sequence
        _: atom <- pad(cx_p);
{stores}
        _: atom <- zero_words(cx_p, 0, 40)
    produces
        pure :pqc_done
    end
}}

// Writes hash word i of cx to out, big-endian.
fn store_word_{nbytes}(cx_p: (region(LC, normal), buf(LC, normal, uint64, 40)), out_p: (region(LO, normal), buf(LO, normal, uint8, {nbytes})), i: int64) -> atom {{
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint64, 40)) <- cx_p;
        (_: region(LO, normal), out: buf(LO, normal, uint8, {nbytes})) <- out_p;
        w: uint64 <- read_buf(cx, i);
        _: atom <- write_buf_be64(out, 8 * i, w)
    produces
        pure :pqc_done
    end
}}
"""


def oneshot_fn(name, init, final, nbytes, label):
    return f"""// {label} of len bytes of msg starting at off, in one call. The digest goes to out.
fn {name}(msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), off: int64, len: int64, out_p: (region(LO, normal), buf(LO, normal, uint8, {nbytes}))) -> atom {{
    sequence proc[mem(normal)]
        LC: lifetime <- fresh_lifetime();
        rc: region(LC, normal) <- alloc_region(normal);
        cx: buf(LC, normal, uint64, 40) <- alloc_buf(rc, 40);
        _: atom <- {init}((rc, cx));
        _: atom <- update((rc, cx), msg_n, msg_p, off, len);
        _: atom <- {final}((rc, cx), out_p)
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

HEADER = LICENSE + """// pqc_sha512: SHA-512 and SHA-384, as FIPS 180-4 defines them.
//
// GENERATED by tools/gen_sha512.py. Do not edit by hand: change the generator and run it again.
//
// Use
//   One call:   sha512(msg_n, (rm, msg), off, len, (ro, out64))   sha384(msg_n, (rm, msg), off, len, (ro, out48))
//   Streaming:  init512((rc, cx)) or init384((rc, cx)), then update((rc, cx), msg_n, (rm, msg), off, len) any number
//               of times, then final512((rc, cx), (ro, out64)) or final384((rc, cx), (ro, out48)).
//
// The context cx is a buf(LC, normal, uint64, 40) that the caller allocates. The final call clears it.
// A message buffer's size must be bound to a variable named msg_n (Silica matches buffer sizes by name).
// The digest buffer is a buf(LO, normal, uint8, 64) for SHA-512 and a buf(LO, normal, uint8, 48) for SHA-384.
// Messages up to 2^61 - 1 bytes are supported.
//
// Context layout (uint64 words)
//   0..7    hash value H0..H7
//   8..15   working variables a..h. Variable j (a = 0) is at word 8 + ((j - t) mod 8) in round t, so a
//           round writes only the two words that change (the new a and the new e).
//   16..31  the current message block as 16 big-endian words, which become the message schedule
//   32      bytes in the current block (0..127)
//   33      total message bytes so far
//
// Recursion. Silica has no loops. Repeated work over a buffer here is tail recursion: a function whose last act
// is to call itself, with the index advanced by the result of a leaf function that does one step and returns how
// far it went (`walk(..., i + step(..., i), stop)`). The compiler turns that self call into a jump, so the
// recursion runs in constant stack however long the buffer is. A self call made from inside a sequence's `produces` is an
// ordinary call and uses stack for every step, so it is kept for short, bounded walks only.

use pqc_numbers;

export init512/1, init384/1, update/5, final512/2, final384/2, sha512/5, sha384/5;

"""

COMMON = """// Writes 0 to words i..stop-1 of cx.
fn zero_words(cx_p: (region(LC, normal), buf(LC, normal, uint64, 40)), i: int64, stop: int64) -> atom {
    case i >= stop of {
        true -> :pqc_done;
        false -> zero_words(cx_p, i + zero_word(cx_p, i), stop)
    }
}

fn zero_word(cx_p: (region(LC, normal), buf(LC, normal, uint64, 40)), i: int64) -> int64 {
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint64, 40)) <- cx_p;
        _: atom <- write_buf(cx, i, 0)
    produces
        pure 1
    end
}

// Adds len bytes of msg, starting at off, to the computation in cx.
fn update(cx_p: (region(LC, normal), buf(LC, normal, uint64, 40)), msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), off: int64, len: int64) -> atom {
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint64, 40)) <- cx_p;
        total: uint64 <- read_buf(cx, 33);
        _: atom <- write_buf(cx, 33, total + pqc_numbers@u64_of(len))
    produces
        pure absorb(cx_p, msg_n, msg_p, off, off + len)
    end
}

fn absorb(cx_p: (region(LC, normal), buf(LC, normal, uint64, 40)), msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), i: int64, stop: int64) -> atom {
    case i >= stop of {
        true -> :pqc_done;
        false -> absorb(cx_p, msg_n, msg_p, i + take(cx_p, msg_n, msg_p, i, stop - i), stop)
    }
}

// Takes the next bytes of the message and returns how many it took: a whole 128-byte block when the block
// buffer is empty and that many bytes are left, otherwise one byte.
fn take(cx_p: (region(LC, normal), buf(LC, normal, uint64, 40)), msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), i: int64, left: int64) -> int64 {
    case left >= 128 and block_is_empty(cx_p) of {
        true -> whole_block(cx_p, msg_n, msg_p, i);
        false -> put_byte(cx_p, read_byte(msg_n, msg_p, i))
    }
}

fn block_is_empty(cx_p: (region(LC, normal), buf(LC, normal, uint64, 40))) -> boolean {
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint64, 40)) <- cx_p;
        pos: uint64 <- read_buf(cx, 32)
    produces
        pure pos == 0
    end
}

// Loads a block's 16 big-endian words straight from the message and compresses it. Returns 128.
fn whole_block(cx_p: (region(LC, normal), buf(LC, normal, uint64, 40)), msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), i: int64) -> int64 {
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint64, 40)) <- cx_p;
        (_: region(LM, normal), msg: buf(LM, normal, uint8, msg_n)) <- msg_p;
        _: atom <- write_buf(cx, 16, read_buf_be64(msg, i + 0));
        _: atom <- write_buf(cx, 17, read_buf_be64(msg, i + 8));
        _: atom <- write_buf(cx, 18, read_buf_be64(msg, i + 16));
        _: atom <- write_buf(cx, 19, read_buf_be64(msg, i + 24));
        _: atom <- write_buf(cx, 20, read_buf_be64(msg, i + 32));
        _: atom <- write_buf(cx, 21, read_buf_be64(msg, i + 40));
        _: atom <- write_buf(cx, 22, read_buf_be64(msg, i + 48));
        _: atom <- write_buf(cx, 23, read_buf_be64(msg, i + 56));
        _: atom <- write_buf(cx, 24, read_buf_be64(msg, i + 64));
        _: atom <- write_buf(cx, 25, read_buf_be64(msg, i + 72));
        _: atom <- write_buf(cx, 26, read_buf_be64(msg, i + 80));
        _: atom <- write_buf(cx, 27, read_buf_be64(msg, i + 88));
        _: atom <- write_buf(cx, 28, read_buf_be64(msg, i + 96));
        _: atom <- write_buf(cx, 29, read_buf_be64(msg, i + 104));
        _: atom <- write_buf(cx, 30, read_buf_be64(msg, i + 112));
        _: atom <- write_buf(cx, 31, read_buf_be64(msg, i + 120));
        _: atom <- compress(cx_p)
    produces
        pure 128
    end
}

// Byte i of the message as a uint64. Silica has no type conversions, so the byte is read inside a big-endian
// word of the message and shifted out of it: the same steps whatever the byte is. A message of fewer than 8
// bytes has no such word, and its byte goes through an 8-byte buffer instead.
fn read_byte(msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), i: int64) -> uint64 {
    case msg_n >= 8 of {
        true -> byte_in_word(msg_n, msg_p, i, case i + 8 <= msg_n of { true -> i; false -> msg_n - 8 });
        false -> byte_through_buffer(msg_n, msg_p, i)
    }
}

fn byte_in_word(msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), i: int64, j: int64) -> uint64 {
    sequence proc[mem(normal)]
        (_: region(LM, normal), msg: buf(LM, normal, uint8, msg_n)) <- msg_p;
        w: uint64 <- read_buf_be64(msg, j);
        sh: int64 <- 8 * (7 - (i - j))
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

// Puts one byte into the current block, and compresses the block when it is full. Returns 1.
fn put_byte(cx_p: (region(LC, normal), buf(LC, normal, uint64, 40)), b: uint64) -> int64 {
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint64, 40)) <- cx_p;
        pos: uint64 <- read_buf(cx, 32);
        p: int64 <- pqc_numbers@int_of_u64(pos);
        wi: int64 <- 16 + p / 8;
        w: uint64 <- read_buf(cx, wi);
        _: atom <- write_buf(cx, wi, w bor (b shl (56 - 8 * (p % 8))));
        _: atom <- write_buf(cx, 32, pos + 1);
        _: atom <- compress_if_full(cx_p, p + 1)
    produces
        pure 1
    end
}

fn compress_if_full(cx_p: (region(LC, normal), buf(LC, normal, uint64, 40)), p: int64) -> atom {
    case p of {
        128 -> compress(cx_p);
        _: int64 -> :pqc_done
    }
}

// Appends the padding and the 128-bit message length in bits, compressing once or twice.
fn pad(cx_p: (region(LC, normal), buf(LC, normal, uint64, 40))) -> atom {
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint64, 40)) <- cx_p;
        total: uint64 <- read_buf(cx, 33);
        _: int64 <- put_byte(cx_p, 128);
        pos: uint64 <- read_buf(cx, 32);
        _: atom <- compress_if_past(cx_p, pqc_numbers@int_of_u64(pos));
        _: atom <- write_buf(cx, 30, total shr 61);
        _: atom <- write_buf(cx, 31, total shl 3);
        _: atom <- compress(cx_p)
    produces
        pure :pqc_done
    end
}

// The length needs the last 16 bytes of a block. If the padding byte went past byte 112, that block is
// compressed first and the length goes in a block of its own.
fn compress_if_past(cx_p: (region(LC, normal), buf(LC, normal, uint64, 40)), p: int64) -> atom {
    case p > 112 of {
        true -> compress(cx_p);
        false -> :pqc_done
    }
}

// Copies H0..H7 into the working variables a..h (round 0 places variable j at word 8 + j).
fn load_vars(cx_p: (region(LC, normal), buf(LC, normal, uint64, 40))) -> atom {
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint64, 40)) <- cx_p;
        _: atom <- write_buf(cx, 8, read_buf(cx, 0));
        _: atom <- write_buf(cx, 9, read_buf(cx, 1));
        _: atom <- write_buf(cx, 10, read_buf(cx, 2));
        _: atom <- write_buf(cx, 11, read_buf(cx, 3));
        _: atom <- write_buf(cx, 12, read_buf(cx, 4));
        _: atom <- write_buf(cx, 13, read_buf(cx, 5));
        _: atom <- write_buf(cx, 14, read_buf(cx, 6));
        _: atom <- write_buf(cx, 15, read_buf(cx, 7))
    produces
        pure :pqc_done
    end
}

// Adds the working variables back into H0..H7. After 80 rounds variable j is at word 8 + j again.
fn add_vars(cx_p: (region(LC, normal), buf(LC, normal, uint64, 40))) -> atom {
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint64, 40)) <- cx_p;
        _: atom <- write_buf(cx, 0, read_buf(cx, 0) + read_buf(cx, 8));
        _: atom <- write_buf(cx, 1, read_buf(cx, 1) + read_buf(cx, 9));
        _: atom <- write_buf(cx, 2, read_buf(cx, 2) + read_buf(cx, 10));
        _: atom <- write_buf(cx, 3, read_buf(cx, 3) + read_buf(cx, 11));
        _: atom <- write_buf(cx, 4, read_buf(cx, 4) + read_buf(cx, 12));
        _: atom <- write_buf(cx, 5, read_buf(cx, 5) + read_buf(cx, 13));
        _: atom <- write_buf(cx, 6, read_buf(cx, 6) + read_buf(cx, 14));
        _: atom <- write_buf(cx, 7, read_buf(cx, 7) + read_buf(cx, 15))
    produces
        pure :pqc_done
    end
}

// Message schedule for round t >= 16, kept in a ring of 16 words:
// W[t] = s1(W[t-2]) + W[t-7] + s0(W[t-15]) + W[t-16].
fn schedule(cx_p: (region(LC, normal), buf(LC, normal, uint64, 40)), t: int64) -> atom {
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint64, 40)) <- cx_p;
        w2: uint64 <- read_buf(cx, 16 + (t - 2) % 16);
        w7: uint64 <- read_buf(cx, 16 + (t - 7) % 16);
        w15: uint64 <- read_buf(cx, 16 + (t - 15) % 16);
        w16: uint64 <- read_buf(cx, 16 + t % 16);
        s0: uint64 <- ((w15 rotr 1) bxor (w15 rotr 8)) bxor (w15 shr 7);
        s1: uint64 <- ((w2 rotr 19) bxor (w2 rotr 61)) bxor (w2 shr 6);
        _: atom <- write_buf(cx, 16 + t % 16, ((s1 + w7) + s0) + w16)
    produces
        pure :pqc_done
    end
}

// Round t with round constant k.
fn round(cx_p: (region(LC, normal), buf(LC, normal, uint64, 40)), t: int64, k: uint64) -> atom {
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint64, 40)) <- cx_p;
        a: uint64 <- read_buf(cx, 8 + (80 - t) % 8);
        b: uint64 <- read_buf(cx, 8 + (81 - t) % 8);
        c: uint64 <- read_buf(cx, 8 + (82 - t) % 8);
        d: uint64 <- read_buf(cx, 8 + (83 - t) % 8);
        e: uint64 <- read_buf(cx, 8 + (84 - t) % 8);
        f: uint64 <- read_buf(cx, 8 + (85 - t) % 8);
        g: uint64 <- read_buf(cx, 8 + (86 - t) % 8);
        h: uint64 <- read_buf(cx, 8 + (87 - t) % 8);
        w: uint64 <- read_buf(cx, 16 + t % 16);
        big_s1: uint64 <- ((e rotr 14) bxor (e rotr 18)) bxor (e rotr 41);
        ch: uint64 <- (e band f) bxor ((bnot e) band g);
        t1: uint64 <- (((h + big_s1) + ch) + k) + w;
        big_s0: uint64 <- ((a rotr 28) bxor (a rotr 34)) bxor (a rotr 39);
        maj: uint64 <- ((a band b) bxor (a band c)) bxor (b band c);
        _: atom <- write_buf(cx, 8 + (87 - t) % 8, t1 + (big_s0 + maj));
        _: atom <- write_buf(cx, 8 + (83 - t) % 8, d + t1)
    produces
        pure :pqc_done
    end
}

"""


def main():
    parts = [
        HEADER,
        init_fn("init512", IV512, "SHA-512"),
        init_fn("init384", IV384, "SHA-384"),
        COMMON,
        compress_fn(),
        final_fn("final512", 8, "SHA-512"),
        final_fn("final384", 6, "SHA-384"),
        oneshot_fn("sha512", "init512", "final512", 64, "SHA-512"),
        oneshot_fn("sha384", "init384", "final384", 48, "SHA-384"),
    ]
    out = Path(__file__).resolve().parent.parent / "lib" / "hash" / "pqc_sha512.silica"
    out.write_text("\n".join(p.rstrip("\n") + "\n" for p in parts))
    print("wrote", out)


if __name__ == "__main__":
    main()
