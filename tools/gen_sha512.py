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
fn {name}(rc: region(LC, normal), cx: buf(LC, normal, uint64, 40)) -> atom {{
    sequence proc[mem(normal)]
{writes}
        _: atom <- zero_words(rc, cx, 8, 40)
    produces
        pure :pqc_done
    end
}}
"""


def compress_fn():
    lines = ["        _: atom <- load_vars(rc, cx);"]
    for t in range(80):
        if t >= 16:
            lines.append("        _: atom <- schedule(rc, cx, %d);" % t)
        lines.append("        _: atom <- round(rc, cx, %d, %s);" % (t, h(K[t])))
    lines.append("        _: atom <- add_vars(rc, cx);")
    lines.append("        _: atom <- zero_words(rc, cx, 16, 32);")
    lines.append("        _: atom <- write_buf(cx, 32, 0)")
    body = "\n".join(lines)
    return f"""// Compresses the 128-byte block held in words 16..31 into the hash value (words 0..7),
// then clears the block and the block byte count.
fn compress(rc: region(LC, normal), cx: buf(LC, normal, uint64, 40)) -> atom {{
    sequence proc[mem(normal)]
{body}
    produces
        pure :pqc_done
    end
}}
"""


def final_fn(name, words, label):
    nbytes = words * 8
    stores = "\n".join(
        "        _: atom <- store_word_%d(rc, cx, ro, out, %d);" % (nbytes, i) for i in range(words)
    )
    return f"""// Finishes a {label} computation and writes the {nbytes}-byte digest to out.
fn {name}(rc: region(LC, normal), cx: buf(LC, normal, uint64, 40), ro: region(LO, normal), out: buf(LO, normal, uint8, {nbytes})) -> atom {{
    sequence
        _: atom <- pad(rc, cx);
{stores}
        _: atom <- zero_words(rc, cx, 0, 40)
    produces
        pure :pqc_done
    end
}}

// Writes hash word i of cx to out, big-endian.
fn store_word_{nbytes}(rc: region(LC, normal), cx: buf(LC, normal, uint64, 40), ro: region(LO, normal), out: buf(LO, normal, uint8, {nbytes}), i: int64) -> atom {{
    sequence proc[mem(normal)]
        w: uint64 <- read_buf(cx, i);
        _: atom <- write_buf(out, 8 * i, to_uint8(to_int64(w shr 56)));
        _: atom <- write_buf(out, 8 * i + 1, to_uint8(to_int64((w shr 48) band 255)));
        _: atom <- write_buf(out, 8 * i + 2, to_uint8(to_int64((w shr 40) band 255)));
        _: atom <- write_buf(out, 8 * i + 3, to_uint8(to_int64((w shr 32) band 255)));
        _: atom <- write_buf(out, 8 * i + 4, to_uint8(to_int64((w shr 24) band 255)));
        _: atom <- write_buf(out, 8 * i + 5, to_uint8(to_int64((w shr 16) band 255)));
        _: atom <- write_buf(out, 8 * i + 6, to_uint8(to_int64((w shr 8) band 255)));
        _: atom <- write_buf(out, 8 * i + 7, to_uint8(to_int64(w band 255)))
    produces
        pure :pqc_done
    end
}}
"""


def oneshot_fn(name, init, final, nbytes, label):
    return f"""// {label} of len bytes of msg starting at off, in one call. The digest goes to out.
fn {name}(rm: region(LM, normal), msg_n: int64, msg: buf(LM, normal, uint8, msg_n), off: int64, len: int64, ro: region(LO, normal), out: buf(LO, normal, uint8, {nbytes})) -> atom {{
    sequence proc[mem(normal)]
        LC: lifetime <- fresh_lifetime();
        rc: region(LC, normal) <- alloc_region(normal);
        cx: buf(LC, normal, uint64, 40) <- alloc_buf(rc, 40);
        _: atom <- {init}(rc, cx);
        _: atom <- update(rc, cx, rm, msg_n, msg, off, len);
        _: atom <- {final}(rc, cx, ro, out)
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
//   One call:   sha512(rm, msg_n, msg, off, len, ro, out64)   sha384(rm, msg_n, msg, off, len, ro, out48)
//   Streaming:  init512(rc, cx) or init384(rc, cx), then update(rc, cx, rm, msg_n, msg, off, len) any number
//               of times, then final512(rc, cx, ro, out64) or final384(rc, cx, ro, out48).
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
// Loops. Silica has no loop statement. Every loop over a buffer here is a function whose last act is to call
// itself, with the index advanced by the result of a leaf function that does one step and returns how far it
// went (`loop(..., i + step(..., i), stop)`). The compiler turns that self call into a jump, so the loop runs
// in constant stack however long the buffer is. A self call made from inside a sequence's `produces` is an
// ordinary call and uses stack for every step, so it is kept for short, bounded walks only.

export init512/2, init384/2, update/7, final512/4, final384/4, sha512/7, sha384/7;

"""

COMMON = """// Writes 0 to words i..stop-1 of cx.
fn zero_words(rc: region(LC, normal), cx: buf(LC, normal, uint64, 40), i: int64, stop: int64) -> atom {
    case i >= stop of {
        true -> :pqc_done;
        false -> zero_words(rc, cx, i + zero_word(rc, cx, i), stop)
    }
}

fn zero_word(rc: region(LC, normal), cx: buf(LC, normal, uint64, 40), i: int64) -> int64 {
    sequence proc[mem(normal)]
        _: atom <- write_buf(cx, i, 0)
    produces
        pure 1
    end
}

// Adds len bytes of msg, starting at off, to the computation in cx.
fn update(rc: region(LC, normal), cx: buf(LC, normal, uint64, 40), rm: region(LM, normal), msg_n: int64, msg: buf(LM, normal, uint8, msg_n), off: int64, len: int64) -> atom {
    sequence proc[mem(normal)]
        total: uint64 <- read_buf(cx, 33);
        _: atom <- write_buf(cx, 33, total + to_uint64(len))
    produces
        pure absorb(rc, cx, rm, msg_n, msg, off, off + len)
    end
}

fn absorb(rc: region(LC, normal), cx: buf(LC, normal, uint64, 40), rm: region(LM, normal), msg_n: int64, msg: buf(LM, normal, uint8, msg_n), i: int64, stop: int64) -> atom {
    case i >= stop of {
        true -> :pqc_done;
        false -> absorb(rc, cx, rm, msg_n, msg, i + put_byte(rc, cx, read_byte(rm, msg_n, msg, i)), stop)
    }
}

fn read_byte(rm: region(LM, normal), msg_n: int64, msg: buf(LM, normal, uint8, msg_n), i: int64) -> uint64 {
    sequence proc[mem(normal)]
        b: uint8 <- read_buf(msg, i)
    produces
        pure to_uint64(b)
    end
}

// Puts one byte into the current block, and compresses the block when it is full. Returns 1.
fn put_byte(rc: region(LC, normal), cx: buf(LC, normal, uint64, 40), b: uint64) -> int64 {
    sequence proc[mem(normal)]
        pos: uint64 <- read_buf(cx, 32);
        p: int64 <- to_int64(pos);
        wi: int64 <- 16 + p / 8;
        w: uint64 <- read_buf(cx, wi);
        _: atom <- write_buf(cx, wi, w bor (b shl (56 - 8 * (p % 8))));
        _: atom <- write_buf(cx, 32, pos + 1);
        _: atom <- compress_if_full(rc, cx, p + 1)
    produces
        pure 1
    end
}

fn compress_if_full(rc: region(LC, normal), cx: buf(LC, normal, uint64, 40), p: int64) -> atom {
    case p of {
        128 -> compress(rc, cx);
        _: int64 -> :pqc_done
    }
}

// Appends the padding and the 128-bit message length in bits, compressing once or twice.
fn pad(rc: region(LC, normal), cx: buf(LC, normal, uint64, 40)) -> atom {
    sequence proc[mem(normal)]
        total: uint64 <- read_buf(cx, 33);
        _: int64 <- put_byte(rc, cx, 128);
        pos: uint64 <- read_buf(cx, 32);
        _: atom <- compress_if_past(rc, cx, to_int64(pos));
        _: atom <- write_buf(cx, 30, total shr 61);
        _: atom <- write_buf(cx, 31, total shl 3);
        _: atom <- compress(rc, cx)
    produces
        pure :pqc_done
    end
}

// The length needs the last 16 bytes of a block. If the padding byte went past byte 112, that block is
// compressed first and the length goes in a block of its own.
fn compress_if_past(rc: region(LC, normal), cx: buf(LC, normal, uint64, 40), p: int64) -> atom {
    case p > 112 of {
        true -> compress(rc, cx);
        false -> :pqc_done
    }
}

// Copies H0..H7 into the working variables a..h (round 0 places variable j at word 8 + j).
fn load_vars(rc: region(LC, normal), cx: buf(LC, normal, uint64, 40)) -> atom {
    sequence proc[mem(normal)]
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
fn add_vars(rc: region(LC, normal), cx: buf(LC, normal, uint64, 40)) -> atom {
    sequence proc[mem(normal)]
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
fn schedule(rc: region(LC, normal), cx: buf(LC, normal, uint64, 40), t: int64) -> atom {
    sequence proc[mem(normal)]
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
fn round(rc: region(LC, normal), cx: buf(LC, normal, uint64, 40), t: int64, k: uint64) -> atom {
    sequence proc[mem(normal)]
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
