#!/usr/bin/env python3
"""Generate the NUCLEO-L476RG pack's boards/STM32-L476RG_raw/lib/cipher/pqc_aes256_gcm.silica.

The module has the same name, interface, working buffers and results as lib/cipher/pqc_aes256_gcm.silica, so a
Nucleo package can use it in place of the shared one. Only its code size differs. The shared generator unrolls
each AES round into 16 single-byte operations. For Cortex-M4, the Silica compiler emits a long sequence for every
byte that a buffer reads or writes (a 64-bit index, a bounds check, spills), so the shared module is about 143 KB,
more than the 96 KB SRAM1 that the board runs a program from. Here the state and the round keys are read and
written as 32-bit words, and one column function is called for each of the four columns of a round.

Everything else (the S-box circuit, GHASH, the counter mode, the tag) is taken unchanged from the shared
generator, tools/gen_aes256_gcm.py, which this script imports.
"""
import sys
sys.dont_write_bytecode = True
from pathlib import Path

PACK = Path(__file__).resolve().parent.parent
ROOT = PACK.parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import gen_aes256_gcm as shared  # noqa: E402

CX = shared.CX

KEY_SCHEDULE = f"""// The key schedule (FIPS 197 section 5.2): 60 words of 4 bytes, the first 8 being the key. Word i is word i-8
// XOR a function of word i-1 that depends on i mod 8. A word is read and written big-endian, so its most
// significant byte is the first byte of the word in cx.
fn expand_key({CX}, i: int64) -> atom {{
    case i >= 60 of {{
        true -> :pqc_done;
        false -> expand_key(rc, cx, i + expand_word(rc, cx, i))
    }}
}}

fn expand_word({CX}, i: int64) -> int64 {{
    sequence proc[mem(normal)]
        _: atom <- write_buf_be32(cx, 4 * i, read_buf_be32(cx, 4 * i - 32) bxor schedule_term(read_buf_be32(cx, 4 * i - 4), i))
    produces
        pure 1
    end
}}

// The function of word i-1: SubWord(RotWord(w)) XOR the round constant when i mod 8 = 0, SubWord(w) when
// i mod 8 = 4, and w itself otherwise. The branch is on the position i, never on the key.
fn schedule_term(w: uint32, i: int64) -> uint32 {{
    case i % 8 of {{
        0 -> sub_word(w rotl 8) bxor (wide(round_constant(i / 8)) shl 24);
        4 -> sub_word(w);
        _: int64 -> w
    }}
}}

// The S-box applied to each byte of a word.
con_time_fn sub_word(w: uint32) -> uint32 {{
    pack(sbox(byte_of(w, 24)), sbox(byte_of(w, 16)), sbox(byte_of(w, 8)), sbox(byte_of(w, 0)))
}}

// The byte of w that starts at bit s.
con_time_fn byte_of(w: uint32, s: uint32) -> uint8 {{
    to_uint8(to_int64((w shr s) band 255))
}}

con_time_fn wide(b: uint8) -> uint32 {{
    to_uint32(to_int64(b))
}}

// Four bytes as a word, a the most significant.
con_time_fn pack(a: uint8, b: uint8, c: uint8, d: uint8) -> uint32 {{
    (((wide(a) shl 24) bor (wide(b) shl 16)) bor (wide(c) shl 8)) bor wide(d)
}}

"""

ROUNDS = f"""// One column of a round's result, before AddRoundKey: SubBytes and ShiftRows, then MixColumns unless this is
// the last round. The state is column-major (byte 4 * column + row), and ShiftRows takes row r of column c
// from column (c + r) mod 4. The branch on last is on the round number, never on the data.
fn column({CX}, at: int64, c: int64, last: boolean) -> uint32 {{
    sequence proc[mem(normal)]
        t0: uint8 <- sbox(read_buf(cx, at + 4 * c));
        t1: uint8 <- sbox(read_buf(cx, at + 4 * ((c + 1) % 4) + 1));
        t2: uint8 <- sbox(read_buf(cx, at + 4 * ((c + 2) % 4) + 2));
        t3: uint8 <- sbox(read_buf(cx, at + 4 * ((c + 3) % 4) + 3))
    produces
        pure mixed(t0, t1, t2, t3, last)
    end
}}

fn mixed(t0: uint8, t1: uint8, t2: uint8, t3: uint8, last: boolean) -> uint32 {{
    case last of {{
        true -> pack(t0, t1, t2, t3);
        false -> pack(mix(t0, t1, t2, t3), mix(t1, t2, t3, t0), mix(t2, t3, t0, t1), mix(t3, t0, t1, t2))
    }}
}}

// One round on the 16-byte block at cx[at ..] with the round key at cx[rk ..]. Every column is computed from
// the old state before any of it is written. Returns 1, the number of rounds done.
fn round({CX}, at: int64, rk: int64, last: boolean) -> int64 {{
    sequence proc[mem(normal)]
        c0: uint32 <- column(rc, cx, at, 0, last) bxor read_buf_be32(cx, rk);
        c1: uint32 <- column(rc, cx, at, 1, last) bxor read_buf_be32(cx, rk + 4);
        c2: uint32 <- column(rc, cx, at, 2, last) bxor read_buf_be32(cx, rk + 8);
        c3: uint32 <- column(rc, cx, at, 3, last) bxor read_buf_be32(cx, rk + 12);
        _: atom <- write_buf_be32(cx, at, c0);
        _: atom <- write_buf_be32(cx, at + 4, c1);
        _: atom <- write_buf_be32(cx, at + 8, c2);
        _: atom <- write_buf_be32(cx, at + 12, c3)
    produces
        pure 1
    end
}}

// AddRoundKey with round key 0, which starts the encryption of the block at cx[at ..]. Returns 1, the number of
// the first round.
fn add_first_key({CX}, at: int64) -> int64 {{
    sequence proc[mem(normal)]
        _: atom <- write_buf_be64(cx, at, read_buf_be64(cx, at) bxor read_buf_be64(cx, 0));
        _: atom <- write_buf_be64(cx, at + 8, read_buf_be64(cx, at + 8) bxor read_buf_be64(cx, 8))
    produces
        pure 1
    end
}}

// Encrypts the 16-byte block at cx[at ..] in place with the expanded key in cx[0 .. 239]: 14 rounds, the last
// without MixColumns.
fn encrypt_at({CX}, at: int64) -> atom {{
    rounds(rc, cx, at, add_first_key(rc, cx, at))
}}

fn rounds({CX}, at: int64, r: int64) -> atom {{
    case r >= 15 of {{
        true -> :pqc_done;
        false -> rounds(rc, cx, at, r + round(rc, cx, at, 16 * r, r == 14))
    }}
}}
"""


def replace_between(text, start, end, new):
    a = text.index(start)
    b = text.index(end, a)
    return text[:a] + new + text[b:]


def main():
    header = shared.HEADER.replace(
        "// GENERATED by tools/gen_aes256_gcm.py.",
        "// GENERATED by boards/STM32-L476RG_raw/tools/gen_aes256_gcm.py, the NUCLEO-L476RG pack's version of this\n"
        "// module: the same interface, written with word operations to be small enough for the board.",
    )
    if header == shared.HEADER:
        raise SystemExit("the shared header changed: update the pack generator")
    core = replace_between(shared.CORE, "// The key schedule (FIPS 197 section 5.2)", "// Rcon: x^(n-1)", KEY_SCHEDULE)
    parts = [
        header,
        core,
        shared.sbox_fn(),
        ROUNDS,
        shared.GCM,
        shared.absorb_fns("aad", "the additional data"),
        shared.absorb_fns("msg", "the encrypted message"),
        shared.MODE,
        shared.BLOCK,
    ]
    out = PACK / "lib" / "cipher" / "pqc_aes256_gcm.silica"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(p.rstrip("\n") + "\n" for p in parts))
    print("wrote", out)


if __name__ == "__main__":
    main()
