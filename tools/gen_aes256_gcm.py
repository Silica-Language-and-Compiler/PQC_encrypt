#!/usr/bin/env python3
"""Generate lib/cipher/pqc_aes256_gcm.silica: AES-256 (FIPS 197) in Galois/Counter Mode (NIST SP 800-38D).

Everything that touches the key or the data is written to take the same time whatever their values:

- The S-box is the Boyar-Peralta Boolean circuit (113 AND/XOR/XNOR gates plus bit packing), not a table,
  because a table lookup indexed by a secret byte leaks through the cache. This generator checks the
  circuit against the S-box's definition (the inverse in GF(2^8), then the affine map) for all 256 inputs
  before it writes anything.
- xtime, MixColumns and the GF(2^128) multiplication of GHASH select with masks, never with a branch.

Those pieces are `con_time_fn` functions, so the compiler refuses the module if one of them could branch.

Run from the repository root:  python3 tools/gen_aes256_gcm.py
"""
import re
from pathlib import Path

# --- the S-box circuit ---------------------------------------------------------------------------------------
# Boyar and Peralta, "A small depth-16 circuit for the AES S-box". U0 is the most significant input bit and
# S0 the most significant output bit. + is XOR, * is AND, # is XNOR.
TOP = """T1=U0+U3 T2=U0+U5 T3=U0+U6 T4=U3+U5 T5=U4+U6 T6=T1+T5 T7=U1+U2 T8=U7+T6 T9=U7+T7 T10=T6+T7 T11=U1+U5 T12=U2+U5
T13=T3+T4 T14=T6+T11 T15=T5+T11 T16=T5+T12 T17=T9+T16 T18=U3+U7 T19=T7+T18 T20=T1+T19 T21=U6+U7 T22=T7+T21 T23=T2+T22
T24=T2+T10 T25=T20+T17 T26=T3+T16 T27=T1+T12"""
MID = """M1=T13*T6 M2=T23*T8 M3=T14+M1 M4=T19*U7 M5=M4+M1 M6=T3*T16 M7=T22*T9 M8=T26+M6 M9=T20*T17 M10=M9+M6 M11=T1*T15
M12=T4*T27 M13=M12+M11 M14=T2*T10 M15=M14+M11 M16=M3+M2 M17=M5+T24 M18=M8+M7 M19=M10+M15 M20=M16+M13 M21=M17+M15
M22=M18+M13 M23=M19+T25 M24=M22+M23 M25=M22*M20 M26=M21+M25 M27=M20+M21 M28=M23+M25 M29=M28*M27 M30=M26*M24 M31=M20*M23
M32=M27*M31 M33=M27+M25 M34=M21*M22 M35=M24*M34 M36=M24+M25 M37=M21+M29 M38=M32+M33 M39=M23+M30 M40=M35+M36 M41=M38+M40
M42=M37+M39 M43=M37+M38 M44=M39+M40 M45=M42+M41 M46=M44*T6 M47=M40*T8 M48=M39*U7 M49=M43*T16 M50=M38*T9 M51=M37*T17
M52=M42*T15 M53=M45*T27 M54=M41*T10 M55=M44*T13 M56=M40*T23 M57=M39*T19 M58=M43*T3 M59=M38*T22 M60=M37*T20 M61=M42*T1
M62=M45*T4 M63=M41*T2"""
BOT = """L0=M61+M62 L1=M50+M56 L2=M46+M48 L3=M47+M55 L4=M54+M58 L5=M49+M61 L6=M62+L5 L7=M46+L3 L8=M51+M59 L9=M52+M53
L10=M53+L4 L11=M60+L2 L12=M48+M51 L13=M50+L0 L14=M52+M61 L15=M55+L1 L16=M56+L0 L17=M57+L1 L18=M58+L8 L19=M63+L4
L20=L0+L1 L21=L1+L7 L22=L3+L12 L23=L18+L2 L24=L15+L9 L25=L6+L10 L26=L7+L9 L27=L8+L10 L28=L11+L14 L29=L11+L17
S0=L6+L24 S1=L16#L26 S2=L19#L28 S3=L6+L21 S4=L20+L22 S5=L25+L29 S6=L13#L27 S7=L6#L23"""
GATES = [re.match(r"(\w+)=(\w+)([+*#])(\w+)", g).groups() for g in (TOP + " " + MID + " " + BOT).split()]


def circuit(x):
    v = {f"U{i}": (x >> (7 - i)) & 1 for i in range(8)}
    for out, a, op, b in GATES:
        v[out] = {"+": v[a] ^ v[b], "*": v[a] & v[b], "#": 1 ^ v[a] ^ v[b]}[op]
    return sum(v[f"S{i}"] << (7 - i) for i in range(8))


def gf_mul(a, b):
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        a = (a << 1) ^ (0x11B if a & 0x80 else 0)
        b >>= 1
    return r


def sbox_by_definition(x):
    inv = 0 if x == 0 else next(y for y in range(1, 256) if gf_mul(x, y) == 1)
    out = 0
    for i in range(8):
        bit = inv >> i ^ inv >> (i + 4) % 8 ^ inv >> (i + 5) % 8 ^ inv >> (i + 6) % 8 ^ inv >> (i + 7) % 8 ^ 0x63 >> i
        out |= (bit & 1) << i
    return out


assert all(circuit(x) == sbox_by_definition(x) for x in range(256)), "the S-box circuit is wrong"
assert sbox_by_definition(0x00) == 0x63 and sbox_by_definition(0x53) == 0xED

CX = "cx_p: (region(LC, normal), buf(LC, normal, uint8, 288))"
GX = "gx_p: (region(LC, normal), buf(LC, normal, uint64, 10))"
BOTH = CX + ", " + GX


def sbox_fn():
    lines = [f"    u{i}: uint8 <- (x shr {7 - i}) band 1;" for i in range(7)] + ["    u7: uint8 <- x band 1;"]
    for out, a, op, b in GATES:
        o, a, b = out.lower(), a.lower(), b.lower()
        expr = {"+": f"{a} bxor {b}", "*": f"{a} band {b}", "#": f"({a} bxor {b}) bxor 1"}[op]
        lines.append(f"    {o}: uint8 <- {expr};")
    packed = "s7"
    for i in range(6, -1, -1):
        packed = f"({packed}) bor (s{i} shl {7 - i})" if packed != "s7" else f"s7 bor (s{i} shl {7 - i})"
    lines.append(f"    {packed}")
    body = "\n".join(lines)
    return f"""// The AES S-box as a Boolean circuit (Boyar and Peralta). u0 is the most significant bit of x and s0 the
// most significant bit of the result. No table and no branch: the time does not depend on x.
con_time_fn sbox(x: uint8) -> uint8 {{
{body}
}}
"""


def shifted(i):
    """Index of the byte that ShiftRows moves to position i (the state is column-major: i = 4 * column + row)."""
    column, row = divmod(i, 4)
    return 4 * ((column + row) % 4) + row


def round_fn(name, mix):
    lines = [f"        s{i}: uint8 <- read_buf(cx, at + {i});" for i in range(16)]
    lines += [f"        t{i}: uint8 <- sbox(s{shifted(i)});" for i in range(16)]
    writes = []
    for i in range(16):
        c, r = divmod(i, 4)
        if mix:
            a = [f"t{4 * c + (r + k) % 4}" for k in range(4)]
            value = f"mix({a[0]}, {a[1]}, {a[2]}, {a[3]})"
        else:
            value = f"t{i}"
        writes.append(f"        _: atom <- write_buf(cx, at + {i}, {value} bxor read_buf(cx, rk + {i}))")
    body = "\n".join(lines) + "\n" + ";\n".join(writes)
    what = "SubBytes, ShiftRows, MixColumns and AddRoundKey" if mix else "SubBytes, ShiftRows and AddRoundKey (the last round has no MixColumns)"
    return f"""// One round on the 16-byte block at cx[at ..] with the round key at cx[rk ..]: {what}.
fn {name}({CX}, at: int64, rk: int64) -> atom {{
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint8, 288)) <- cx_p;
{body}
    produces
        pure :pqc_done
    end
}}
"""


def add_round_key_fn():
    writes = ";\n".join(
        f"        _: atom <- write_buf(cx, at + {i}, read_buf(cx, at + {i}) bxor read_buf(cx, {i}))" for i in range(16)
    )
    return f"""// AddRoundKey with round key 0, which starts the encryption of the block at cx[at ..].
fn add_first_key({CX}, at: int64) -> atom {{
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint8, 288)) <- cx_p;
{writes}
    produces
        pure :pqc_done
    end
}}
"""


def encrypt_fn():
    rounds = "\n".join(f"        _: atom <- full_round(cx_p, at, {16 * r});" for r in range(1, 14))
    return f"""// Encrypts the 16-byte block at cx[at ..] in place with the expanded key in cx[0 .. 239]: 14 rounds.
fn encrypt_at({CX}, at: int64) -> atom {{
    sequence
        _: atom <- add_first_key(cx_p, at);
{rounds}
        _: atom <- last_round(cx_p, at, 224)
    produces
        pure :pqc_done
    end
}}
"""


def absorb_fns(tag, what):
    R = f"{tag}_n: int64, {tag}_p: (region(L{tag[0].upper()}, normal), buf(L{tag[0].upper()}, normal, uint8, {tag}_n))"
    A = f"{tag}_n, {tag}_p"
    return f"""// GHASH over {what}: every 16 bytes are XORed into Y and Y is multiplied by H. A last short block counts as
// padded with zeros.
fn absorb_{tag}({GX}, {R}, off: int64) -> atom {{
    case off >= {tag}_n of {{
        true -> :pqc_done;
        false -> absorb_{tag}(gx_p, {A}, off + block_{tag}(gx_p, {A}, off))
    }}
}}

fn block_{tag}({GX}, {R}, off: int64) -> int64 {{
    sequence
        _: atom <- fold_block_{tag}(gx_p, {A}, off, off + 16 <= {tag}_n);
        _: atom <- multiply(gx_p)
    produces
        pure 16
    end
}}

// XORs the next block into Y: a whole block as two big-endian words, a last short block byte by byte.
fn fold_block_{tag}({GX}, {R}, off: int64, whole: boolean) -> atom {{
    case whole of {{
        true -> fold_words_{tag}(gx_p, {A}, off);
        false -> fold_{tag}(gx_p, {A}, off, 0)
    }}
}}

fn fold_words_{tag}({GX}, {R}, off: int64) -> atom {{
    sequence proc[mem(normal)]
        (_: region(LC, normal), gx: buf(LC, normal, uint64, 10)) <- gx_p;
        (_: region(L{tag[0].upper()}, normal), {tag}: buf(L{tag[0].upper()}, normal, uint8, {tag}_n)) <- {tag}_p;
        _: atom <- write_buf(gx, 0, read_buf(gx, 0) bxor read_buf_be64({tag}, off));
        _: atom <- write_buf(gx, 1, read_buf(gx, 1) bxor read_buf_be64({tag}, off + 8))
    produces
        pure :pqc_done
    end
}}

fn fold_{tag}({GX}, {R}, off: int64, j: int64) -> atom {{
    case off + j >= {tag}_n of {{
        true -> :pqc_done;
        false -> fold_{tag}(gx_p, {A}, off, j + xor_into_y(gx_p, j, byte_of_{tag}({A}, off + j)))
    }}
}}

// Byte i of {tag} as a uint64. Silica has no type conversions, so the byte is read inside a big-endian word of
// {tag} and shifted out of it: the same steps whatever the byte is. A {tag} of fewer than 8 bytes has no such
// word, and its byte goes through an 8-byte buffer instead.
fn byte_of_{tag}({R}, i: int64) -> uint64 {{
    case {tag}_n >= 8 of {{
        true -> byte_in_word_{tag}({A}, i, case i + 8 <= {tag}_n of {{ true -> i; false -> {tag}_n - 8 }});
        false -> byte_through_buffer_{tag}({A}, i)
    }}
}}

fn byte_in_word_{tag}({R}, i: int64, j: int64) -> uint64 {{
    sequence proc[mem(normal)]
        (_: region(L{tag[0].upper()}, normal), {tag}: buf(L{tag[0].upper()}, normal, uint8, {tag}_n)) <- {tag}_p;
        w: uint64 <- read_buf_be64({tag}, j);
        sh: int64 <- 8 * (7 - (i - j))
    produces
        pure (w shr sh) band 255
    end
}}

fn byte_through_buffer_{tag}({R}, i: int64) -> uint64 {{
    sequence proc[mem(normal)]
        (_: region(L{tag[0].upper()}, normal), {tag}: buf(L{tag[0].upper()}, normal, uint8, {tag}_n)) <- {tag}_p;
        LS: lifetime <- fresh_lifetime();
        rs: region(LS, normal) <- alloc_region(normal);
        s: buf(LS, normal, uint8, 8) <- alloc_buf(rs, 8);
        _: atom <- fill_buf(s, 0);
        _: atom <- write_buf(s, 0, read_buf({tag}, i));
        w: uint64 <- read_buf_le64(s, 0);
        _: atom <- zeroize(rs, s)
    produces
        pure w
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

HEADER = LICENSE + """// pqc_aes256_gcm: AES-256 (FIPS 197) in Galois/Counter Mode (NIST SP 800-38D), with a 96-bit nonce and a
// 128-bit tag. This is the cipher of TLS 1.3's TLS_AES_256_GCM_SHA384.
//
// GENERATED by tools/gen_aes256_gcm.py. Do not edit by hand: change the generator and run it again.
//
// Use, in this order
//   start((rc, cx), (rc, gx), (rk, key32), (rn, nonce12))       the key and the nonce of one message
//   aad((rc, cx), (rc, gx), aad_n, (ra, aad))                 the data that is authenticated but not encrypted; optional
//   seal((rc, cx), (rc, gx), msg_n, (rm, msg), (rt, tag16))     encrypts msg in place and writes the tag, or
//   open((rc, cx), (rc, gx), msg_n, (rm, msg), (rt, tag16))     checks the tag, and only if it is right decrypts msg in place
//   wipe((rc, cx), (rc, gx))                                clears the working buffers, which hold the expanded key
//
// AES-256 alone, one block at a time (FIPS 197), for uses that need the block cipher itself, such as PRP-SEEC in
// the PQNoise handshake:
//   block_key((rc, cx), (rk, key32))                    expands the key into cx
//   block_encrypt((rc, cx), (rb, block16))              encrypts the 16 bytes of block in place; any number of times
//   block_wipe((rc, cx))                              clears cx, which holds the expanded key
// Between block_key and block_wipe, cx holds the key schedule: do not use it for GCM at the same time.
//
// open answers :pqc_done, or :pqc_gcm_tag_mismatch, in which case msg is left as it was: nothing of a message
// that fails the check is decrypted. The tag is compared in constant time.
//
// SP 800-38D allows at most 2^39 - 256 bits in one message, which is 68719476704 bytes: beyond that the 32-bit
// block counter would repeat. seal and open answer :pqc_gcm_message_too_long for a longer msg and do nothing to
// it or to the tag. (The limit on the additional data, 2^61 bytes, is beyond any buffer.)
//
// A nonce must never be used twice with the same key: that breaks both the secrecy and the authentication of
// GCM. The caller chooses the nonce and is responsible for this.
//
// cx is a buf(LC, normal, uint8, 288) and gx a buf(LC, normal, uint64, 10), both in one region that the caller
// allocates. Sizes are matched by name (aad_n, msg_n). Across modules, lifetimes are matched by name too: LC
// the working buffers, LK the key, LN the nonce, LA the additional data, LM the message, LT the tag, LB a block.
//
// Constant time. The S-box, xtime, MixColumns and the GF(2^128) multiplication are con_time_fn functions:
// the compiler checks that they hold no branch. Every other branch in this module is on a position or a
// length, never on a byte of the key or the data.
//
// Working buffers
//   cx    0 .. 239   the 15 round keys
//       240 .. 255   the counter block
//       256 .. 271   the block being encrypted (a key stream block, or the hash key)
//       272 .. 287   E(K, J0), the mask of the tag
//   gx    0, 1   Y, the running GHASH value        2, 3   H, the hash key
//         4, 5   V and 6, 7 Z, used by a multiplication
//         8      bytes of additional data          9      bytes of message
//   A 128-bit value is two big-endian uint64 words, the high word first.
//
// Recursion. Silica has no loops: repeated work is tail recursion, a function whose last act is to call itself,
// with the index advanced by the result of a leaf function that does one step. The compiler turns that self call
// into a jump, so the recursion runs in constant stack however long the message is.

use pqc_numbers;

export start/4, aad/4, seal/5, open/5, wipe/2, block_key/2, block_encrypt/2, block_wipe/1;

"""

CORE = f"""// --- AES-256 -------------------------------------------------------------------------------------------------

// Multiplication by x in GF(2^8): a shift, then the reduction by x^8 + x^4 + x^3 + x + 1 under a mask made
// from the bit that was shifted out.
con_time_fn xtime(x: uint8) -> uint8 {{
    (x shl 1) bxor ((0 - (x shr 7)) band 27)
}}

// One byte of MixColumns: 2*a0 + 3*a1 + a2 + a3 in GF(2^8), written as 2*(a0 + a1) + a1 + a2 + a3.
con_time_fn mix(a0: uint8, a1: uint8, a2: uint8, a3: uint8) -> uint8 {{
    ((xtime(a0 bxor a1) bxor a1) bxor a2) bxor a3
}}

// Writes one byte of cx. Returns 1, the number of bytes written.
fn put_cx({CX}, i: int64, b: uint8) -> int64 {{
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint8, 288)) <- cx_p;
        _: atom <- write_buf(cx, i, b)
    produces
        pure 1
    end
}}

// Copies a 16-byte block inside cx, as two words.
fn copy_block({CX}, from: int64, to: int64) -> atom {{
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint8, 288)) <- cx_p;
        _: atom <- write_buf_be64(cx, to, read_buf_be64(cx, from));
        _: atom <- write_buf_be64(cx, to + 8, read_buf_be64(cx, from + 8))
    produces
        pure :pqc_done
    end
}}

fn zero_cx({CX}, at: int64, n: int64) -> atom {{
    case n of {{
        0 -> :pqc_done;
        left: int64 -> zero_cx(cx_p, at + put_cx(cx_p, at, 0), left - 1)
    }}
}}

// The key schedule (FIPS 197 section 5.2): 60 words of 4 bytes, the first 8 being the key. Word i is word i-8
// XOR a function of word i-1 that depends on i mod 8.
fn expand_key({CX}, i: int64) -> atom {{
    case i >= 60 of {{
        true -> :pqc_done;
        false -> expand_key(cx_p, i + expand_word(cx_p, i, i % 8))
    }}
}}

fn expand_word({CX}, i: int64, position: int64) -> int64 {{
    case position of {{
        0 -> rotated_word(cx_p, i);
        4 -> substituted_word(cx_p, i);
        _: int64 -> plain_word(cx_p, i)
    }}
}}

// i mod 8 = 0: SubWord(RotWord(word i-1)) XOR the round constant.
fn rotated_word({CX}, i: int64) -> int64 {{
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint8, 288)) <- cx_p;
        p0: uint8 <- read_buf(cx, 4 * i - 4);
        p1: uint8 <- read_buf(cx, 4 * i - 3);
        p2: uint8 <- read_buf(cx, 4 * i - 2);
        p3: uint8 <- read_buf(cx, 4 * i - 1);
        _: atom <- write_buf(cx, 4 * i, (read_buf(cx, 4 * i - 32) bxor sbox(p1)) bxor round_constant(i / 8));
        _: atom <- write_buf(cx, 4 * i + 1, read_buf(cx, 4 * i - 31) bxor sbox(p2));
        _: atom <- write_buf(cx, 4 * i + 2, read_buf(cx, 4 * i - 30) bxor sbox(p3));
        _: atom <- write_buf(cx, 4 * i + 3, read_buf(cx, 4 * i - 29) bxor sbox(p0))
    produces
        pure 1
    end
}}

// i mod 8 = 4: SubWord(word i-1).
fn substituted_word({CX}, i: int64) -> int64 {{
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint8, 288)) <- cx_p;
        p0: uint8 <- read_buf(cx, 4 * i - 4);
        p1: uint8 <- read_buf(cx, 4 * i - 3);
        p2: uint8 <- read_buf(cx, 4 * i - 2);
        p3: uint8 <- read_buf(cx, 4 * i - 1);
        _: atom <- write_buf(cx, 4 * i, read_buf(cx, 4 * i - 32) bxor sbox(p0));
        _: atom <- write_buf(cx, 4 * i + 1, read_buf(cx, 4 * i - 31) bxor sbox(p1));
        _: atom <- write_buf(cx, 4 * i + 2, read_buf(cx, 4 * i - 30) bxor sbox(p2));
        _: atom <- write_buf(cx, 4 * i + 3, read_buf(cx, 4 * i - 29) bxor sbox(p3))
    produces
        pure 1
    end
}}

// Otherwise: word i-1 as it is.
fn plain_word({CX}, i: int64) -> int64 {{
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint8, 288)) <- cx_p;
        _: atom <- write_buf(cx, 4 * i, read_buf(cx, 4 * i - 32) bxor read_buf(cx, 4 * i - 4));
        _: atom <- write_buf(cx, 4 * i + 1, read_buf(cx, 4 * i - 31) bxor read_buf(cx, 4 * i - 3));
        _: atom <- write_buf(cx, 4 * i + 2, read_buf(cx, 4 * i - 30) bxor read_buf(cx, 4 * i - 2));
        _: atom <- write_buf(cx, 4 * i + 3, read_buf(cx, 4 * i - 29) bxor read_buf(cx, 4 * i - 1))
    produces
        pure 1
    end
}}

// Rcon: x^(n-1) in GF(2^8), for n = 1 .. 7 (AES-256 uses seven).
fn round_constant(n: int64) -> uint8 {{
    case n of {{
        1 -> 1;
        2 -> 2;
        3 -> 4;
        4 -> 8;
        5 -> 16;
        6 -> 32;
        _: int64 -> 64
    }}
}}

"""

GCM = f"""// --- GHASH: multiplication in GF(2^128) ---------------------------------------------------------------------
// Z = Y * H, bit by bit (SP 800-38D algorithm 1): for each bit of Y from the most significant, Z is XORed
// with V when the bit is set, then V is multiplied by x. Both choices are made with a mask.

// z XOR v when bit is 1, z when bit is 0.
con_time_fn add_if(z: uint64, v: uint64, bit: uint64) -> uint64 {{
    z bxor (v band (0 - bit))
}}

// The high word of V * x: a shift right (the bit order of GCM is reflected), then the reduction by
// x^128 + x^7 + x^2 + x + 1 when the bit shifted out of the low word was 1.
con_time_fn times_x_high(vh: uint64, vl: uint64) -> uint64 {{
    (vh shr 1) bxor ((0 - (vl band 1)) band 0xe100000000000000)
}}

con_time_fn times_x_low(vh: uint64, vl: uint64) -> uint64 {{
    (vl shr 1) bor (vh shl 63)
}}

// Bit i of the 128-bit value (yh, yl), counted from the most significant. The branch is on the position.
fn bit_of(yh: uint64, yl: uint64, i: int64) -> uint64 {{
    case i < 64 of {{
        true -> (yh shr (63 - i)) band 1;
        false -> (yl shr (127 - i)) band 1
    }}
}}

// One of the 128 steps. Returns 1.
fn multiply_step({GX}, i: int64) -> int64 {{
    sequence proc[mem(normal)]
        (_: region(LC, normal), gx: buf(LC, normal, uint64, 10)) <- gx_p;
        bit: uint64 <- bit_of(read_buf(gx, 0), read_buf(gx, 1), i);
        vh: uint64 <- read_buf(gx, 4);
        vl: uint64 <- read_buf(gx, 5);
        _: atom <- write_buf(gx, 6, add_if(read_buf(gx, 6), vh, bit));
        _: atom <- write_buf(gx, 7, add_if(read_buf(gx, 7), vl, bit));
        _: atom <- write_buf(gx, 4, times_x_high(vh, vl));
        _: atom <- write_buf(gx, 5, times_x_low(vh, vl))
    produces
        pure 1
    end
}}

fn multiply_steps({GX}, i: int64) -> atom {{
    case i >= 128 of {{
        true -> :pqc_done;
        false -> multiply_steps(gx_p, i + multiply_step(gx_p, i))
    }}
}}

// Y = Y * H.
fn multiply({GX}) -> atom {{
    sequence proc[mem(normal)]
        (_: region(LC, normal), gx: buf(LC, normal, uint64, 10)) <- gx_p;
        _: atom <- write_buf(gx, 4, read_buf(gx, 2));
        _: atom <- write_buf(gx, 5, read_buf(gx, 3));
        _: atom <- write_buf(gx, 6, 0);
        _: atom <- write_buf(gx, 7, 0);
        _: atom <- multiply_steps(gx_p, 0);
        _: atom <- write_buf(gx, 0, read_buf(gx, 6));
        _: atom <- write_buf(gx, 1, read_buf(gx, 7))
    produces
        pure :pqc_done
    end
}}

// XORs byte b into Y at byte position j (0 is the most significant byte). Returns 1.
fn xor_into_y({GX}, j: int64, b: uint64) -> int64 {{
    sequence proc[mem(normal)]
        (_: region(LC, normal), gx: buf(LC, normal, uint64, 10)) <- gx_p;
        w: uint64 <- read_buf(gx, j / 8);
        _: atom <- write_buf(gx, j / 8, w bxor (b shl (56 - 8 * (j % 8))))
    produces
        pure 1
    end
}}

"""

MODE = f"""// --- counter mode ---------------------------------------------------------------------------------------------

// Adds 1 to the 32-bit big-endian counter in the last four bytes of the counter block. The counter is public.
fn increment({CX}) -> atom {{
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint8, 288)) <- cx_p;
        count: uint32 <- read_buf_be32(cx, 252);
        _: atom <- write_buf_be32(cx, 252, count + 1)
    produces
        pure :pqc_done
    end
}}

// XORs the message with the key stream, 16 bytes at a time: encryption and decryption are the same.
fn crypt({CX}, msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), off: int64) -> atom {{
    case off >= msg_n of {{
        true -> :pqc_done;
        false -> crypt(cx_p, msg_n, msg_p, off + crypt_block(cx_p, msg_n, msg_p, off))
    }}
}}

// One block: the counter block is encrypted to make 16 bytes of key stream, then the counter moves on. A whole
// block of message is XORed as two words; a last short block byte by byte.
fn crypt_block({CX}, msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), off: int64) -> int64 {{
    sequence
        _: atom <- copy_block(cx_p, 240, 256);
        _: atom <- encrypt_at(cx_p, 256);
        _: atom <- xor_stream(cx_p, msg_n, msg_p, off, off + 16 <= msg_n);
        _: atom <- increment(cx_p)
    produces
        pure 16
    end
}}

fn xor_stream({CX}, msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), off: int64, whole: boolean) -> atom {{
    case whole of {{
        true -> xor_stream_words(cx_p, msg_n, msg_p, off);
        false -> xor_stream_bytes(cx_p, msg_n, msg_p, off, 0)
    }}
}}

fn xor_stream_words({CX}, msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), off: int64) -> atom {{
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint8, 288)) <- cx_p;
        (_: region(LM, normal), msg: buf(LM, normal, uint8, msg_n)) <- msg_p;
        _: atom <- write_buf_be64(msg, off, read_buf_be64(msg, off) bxor read_buf_be64(cx, 256));
        _: atom <- write_buf_be64(msg, off + 8, read_buf_be64(msg, off + 8) bxor read_buf_be64(cx, 264))
    produces
        pure :pqc_done
    end
}}

fn xor_stream_bytes({CX}, msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), off: int64, j: int64) -> atom {{
    case off + j >= msg_n of {{
        true -> :pqc_done;
        false -> xor_stream_bytes(cx_p, msg_n, msg_p, off, j + xor_stream_byte(cx_p, msg_n, msg_p, off + j, 256 + j))
    }}
}}

fn xor_stream_byte({CX}, msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), i: int64, k: int64) -> int64 {{
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint8, 288)) <- cx_p;
        (_: region(LM, normal), msg: buf(LM, normal, uint8, msg_n)) <- msg_p;
        _: atom <- write_buf(msg, i, read_buf(msg, i) bxor read_buf(cx, k))
    produces
        pure 1
    end
}}

// --- the tag ---------------------------------------------------------------------------------------------------

// Finishes GHASH with the two lengths in bits, and writes the tag: the result XOR E(K, J0), as two words.
fn make_tag({BOTH}, tag_p: (region(LT, normal), buf(LT, normal, uint8, 16))) -> atom {{
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint8, 288)) <- cx_p;
        (_: region(LC, normal), gx: buf(LC, normal, uint64, 10)) <- gx_p;
        (_: region(LT, normal), tag: buf(LT, normal, uint8, 16)) <- tag_p;
        _: atom <- write_buf(gx, 0, read_buf(gx, 0) bxor (read_buf(gx, 8) shl 3));
        _: atom <- write_buf(gx, 1, read_buf(gx, 1) bxor (read_buf(gx, 9) shl 3));
        _: atom <- multiply(gx_p);
        _: atom <- write_buf_be64(tag, 0, read_buf(gx, 0) bxor read_buf_be64(cx, 272));
        _: atom <- write_buf_be64(tag, 8, read_buf(gx, 1) bxor read_buf_be64(cx, 280))
    produces
        pure :pqc_done
    end
}}

fn copy_tag(from_p: (region(LF, normal), buf(LF, normal, uint8, 16)), to_p: (region(LT, normal), buf(LT, normal, uint8, 16))) -> atom {{
    sequence proc[mem(normal)]
        (_: region(LF, normal), from: buf(LF, normal, uint8, 16)) <- from_p;
        (_: region(LT, normal), to: buf(LT, normal, uint8, 16)) <- to_p;
        _: atom <- write_buf_be64(to, 0, read_buf_be64(from, 0));
        _: atom <- write_buf_be64(to, 8, read_buf_be64(from, 8))
    produces
        pure :pqc_done
    end
}}

// All ones when the tag of what has been absorbed equals `tag`, otherwise 0. The two tags are compared in
// constant time; con_time_buf_eq wants them in one region, so both are copied into a region of their own.
fn tag_matches({BOTH}, tag_p: (region(LT, normal), buf(LT, normal, uint8, 16))) -> uint64 {{
    sequence proc[mem(normal)]
        LE: lifetime <- fresh_lifetime();
        re: region(LE, normal) <- alloc_region(normal);
        mine: buf(LE, normal, uint8, 16) <- alloc_buf(re, 16);
        theirs: buf(LE, normal, uint8, 16) <- alloc_buf(re, 16);
        _: atom <- make_tag(cx_p, gx_p, (re, mine));
        _: atom <- copy_tag(tag_p, (re, theirs));
        same: uint64 <- con_time_buf_eq(re, mine, theirs);
        _: atom <- zeroize(re, mine)
    produces
        pure same
    end
}}

// --- public functions --------------------------------------------------------------------------------------------

// Copies the 32-byte key into the first four words of the key schedule.
fn load_key({CX}, key_p: (region(LK, normal), buf(LK, normal, uint8, 32))) -> atom {{
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint8, 288)) <- cx_p;
        (_: region(LK, normal), key: buf(LK, normal, uint8, 32)) <- key_p;
        _: atom <- write_buf_be64(cx, 0, read_buf_be64(key, 0));
        _: atom <- write_buf_be64(cx, 8, read_buf_be64(key, 8));
        _: atom <- write_buf_be64(cx, 16, read_buf_be64(key, 16));
        _: atom <- write_buf_be64(cx, 24, read_buf_be64(key, 24))
    produces
        pure :pqc_done
    end
}}

// Copies the 12-byte nonce into the front of the counter block.
fn load_nonce({CX}, nonce_p: (region(LN, normal), buf(LN, normal, uint8, 12))) -> atom {{
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint8, 288)) <- cx_p;
        (_: region(LN, normal), nonce: buf(LN, normal, uint8, 12)) <- nonce_p;
        _: atom <- write_buf_be64(cx, 240, read_buf_be64(nonce, 0));
        _: atom <- write_buf_be32(cx, 248, read_buf_be32(nonce, 8))
    produces
        pure :pqc_done
    end
}}

// Sets up one message: expands the key, makes the hash key H = E(K, 0), the first counter block
// J0 = nonce || 0x00000001 and the tag mask E(K, J0), and starts GHASH at zero.
fn start({BOTH}, key_p: (region(LK, normal), buf(LK, normal, uint8, 32)), nonce_p: (region(LN, normal), buf(LN, normal, uint8, 12))) -> atom {{
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint8, 288)) <- cx_p;
        (_: region(LC, normal), gx: buf(LC, normal, uint64, 10)) <- gx_p;
        _: atom <- load_key(cx_p, key_p);
        _: atom <- expand_key(cx_p, 8);
        _: atom <- zero_cx(cx_p, 256, 16);
        _: atom <- encrypt_at(cx_p, 256);
        _: atom <- write_buf(gx, 2, read_buf_be64(cx, 256));
        _: atom <- write_buf(gx, 3, read_buf_be64(cx, 264));
        _: atom <- load_nonce(cx_p, nonce_p);
        _: atom <- zero_cx(cx_p, 252, 3);
        _: atom <- write_buf(cx, 255, 1);
        _: atom <- copy_block(cx_p, 240, 272);
        _: atom <- encrypt_at(cx_p, 272);
        _: atom <- increment(cx_p);
        _: atom <- write_buf(gx, 0, 0);
        _: atom <- write_buf(gx, 1, 0);
        _: atom <- write_buf(gx, 8, 0);
        _: atom <- write_buf(gx, 9, 0)
    produces
        pure :pqc_done
    end
}}

// Authenticates all aad_n bytes of aad without encrypting them. Call it once, after start and before seal
// or open, or not at all.
fn aad({BOTH}, aad_n: int64, aad_p: (region(LA, normal), buf(LA, normal, uint8, aad_n))) -> atom {{
    sequence proc[mem(normal)]
        (_: region(LC, normal), gx: buf(LC, normal, uint64, 10)) <- gx_p;
        _: atom <- write_buf(gx, 8, pqc_numbers@u64_of(aad_n));
        _: atom <- absorb_aad(gx_p, aad_n, aad_p, 0)
    produces
        pure :pqc_done
    end
}}

// Encrypts all msg_n bytes of msg in place and writes the 16-byte tag.
fn seal({BOTH}, msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), tag_p: (region(LT, normal), buf(LT, normal, uint8, 16))) -> :pqc_done | :pqc_gcm_message_too_long {{
    case msg_n > 68719476704 of {{
        true -> :pqc_gcm_message_too_long;
        false -> seal_all(cx_p, gx_p, msg_n, msg_p, tag_p)
    }}
}}

fn seal_all({BOTH}, msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), tag_p: (region(LT, normal), buf(LT, normal, uint8, 16))) -> :pqc_done | :pqc_gcm_message_too_long {{
    sequence proc[mem(normal)]
        (_: region(LC, normal), gx: buf(LC, normal, uint64, 10)) <- gx_p;
        _: atom <- write_buf(gx, 9, pqc_numbers@u64_of(msg_n));
        _: atom <- crypt(cx_p, msg_n, msg_p, 0);
        _: atom <- absorb_msg(gx_p, msg_n, msg_p, 0);
        _: atom <- make_tag(cx_p, gx_p, tag_p)
    produces
        pure :pqc_done
    end
}}

// Checks the tag of the encrypted msg and, only if it is right, decrypts msg in place. A wrong tag is
// answered :pqc_gcm_tag_mismatch and msg is left as it was.
fn open({BOTH}, msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), tag_p: (region(LT, normal), buf(LT, normal, uint8, 16))) -> :pqc_done | :pqc_gcm_tag_mismatch | :pqc_gcm_message_too_long {{
    case msg_n > 68719476704 of {{
        true -> :pqc_gcm_message_too_long;
        false -> open_all(cx_p, gx_p, msg_n, msg_p, tag_p)
    }}
}}

fn open_all({BOTH}, msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), tag_p: (region(LT, normal), buf(LT, normal, uint8, 16))) -> :pqc_done | :pqc_gcm_tag_mismatch | :pqc_gcm_message_too_long {{
    sequence proc[mem(normal)]
        (_: region(LC, normal), gx: buf(LC, normal, uint64, 10)) <- gx_p;
        _: atom <- write_buf(gx, 9, pqc_numbers@u64_of(msg_n));
        _: atom <- absorb_msg(gx_p, msg_n, msg_p, 0);
        same: uint64 <- tag_matches(cx_p, gx_p, tag_p)
    produces
        pure decrypt_if(same == 18446744073709551615, cx_p, msg_n, msg_p)
    end
}}

fn decrypt_if(authentic: boolean, {CX}, msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n))) -> :pqc_done | :pqc_gcm_tag_mismatch | :pqc_gcm_message_too_long {{
    case authentic of {{
        true -> decrypted(cx_p, msg_n, msg_p);
        false -> :pqc_gcm_tag_mismatch
    }}
}}

fn decrypted({CX}, msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n))) -> :pqc_done | :pqc_gcm_tag_mismatch | :pqc_gcm_message_too_long {{
    sequence
        _: atom <- crypt(cx_p, msg_n, msg_p, 0)
    produces
        pure :pqc_done
    end
}}

// Clears the working buffers. They hold the expanded key, the hash key and the tag mask, so call this when the
// message is done.
fn wipe({BOTH}) -> atom {{
    sequence proc[mem(normal)]
        (rc: region(LC, normal), cx: buf(LC, normal, uint8, 288)) <- cx_p;
        (_: region(LC, normal), gx: buf(LC, normal, uint64, 10)) <- gx_p;
        _: atom <- zeroize(rc, cx);
        _: atom <- zeroize(rc, gx)
    produces
        pure :pqc_done
    end
}}
"""


BLOCK = f"""// --- AES-256 alone, one block at a time -----------------------------------------------------------------------

// Expands the 32-byte key into cx[0 .. 239] for block_encrypt.
fn block_key({CX}, key_p: (region(LK, normal), buf(LK, normal, uint8, 32))) -> atom {{
    sequence
        _: atom <- load_key(cx_p, key_p);
        _: atom <- expand_key(cx_p, 8)
    produces
        pure :pqc_done
    end
}}

// Encrypts the 16 bytes of block in place under the key block_key expanded, then clears the copy of the block in cx.
fn block_encrypt({CX}, block_p: (region(LB, normal), buf(LB, normal, uint8, 16))) -> atom {{
    sequence proc[mem(normal)]
        (_: region(LC, normal), cx: buf(LC, normal, uint8, 288)) <- cx_p;
        (_: region(LB, normal), block: buf(LB, normal, uint8, 16)) <- block_p;
        _: atom <- write_buf_be64(cx, 256, read_buf_be64(block, 0));
        _: atom <- write_buf_be64(cx, 264, read_buf_be64(block, 8));
        _: atom <- encrypt_at(cx_p, 256);
        _: atom <- write_buf_be64(block, 0, read_buf_be64(cx, 256));
        _: atom <- write_buf_be64(block, 8, read_buf_be64(cx, 264));
        _: atom <- zero_cx(cx_p, 256, 16)
    produces
        pure :pqc_done
    end
}}

// Clears cx, which holds the expanded key.
fn block_wipe({CX}) -> atom {{
    sequence proc[mem(normal)]
        (rc: region(LC, normal), cx: buf(LC, normal, uint8, 288)) <- cx_p;
        _: atom <- zeroize(rc, cx)
    produces
        pure :pqc_done
    end
}}
"""


def main():
    parts = [
        HEADER,
        CORE,
        sbox_fn(),
        add_round_key_fn(),
        round_fn("full_round", True),
        round_fn("last_round", False),
        encrypt_fn(),
        GCM,
        absorb_fns("aad", "the additional data"),
        absorb_fns("msg", "the encrypted message"),
        MODE,
        BLOCK,
    ]
    out = Path(__file__).resolve().parent.parent / "lib" / "cipher" / "pqc_aes256_gcm.silica"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(p.rstrip("\n") + "\n" for p in parts))
    print("wrote", out)


if __name__ == "__main__":
    main()
