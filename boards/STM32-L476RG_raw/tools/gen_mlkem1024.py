#!/usr/bin/env python3
"""Generate the NUCLEO-L476RG pack's boards/STM32-L476RG_raw/lib/kem/pqc_mlkem1024.silica.

The module has the same name, interface, working buffers and results as lib/kem/pqc_mlkem1024.silica, so a Nucleo
package can use it in place of the shared one. Only its code size differs.

The shared generator writes out every step of K-PKE separately: pke_encrypt alone is 78 calls in a row, one for
each entry of the 4 x 4 matrix and each vector element. It also fills the zeta and gamma tables with 128 separate
writes each. For Cortex-M4, the Silica compiler emits about 600 bytes for each such line, so those five functions
come to about 156 KB of the module's 389 KB. Here each repeated step is written once, and repeated by tail
recursion: a function that does one step and returns 1, and a function whose last act is to call itself with the
index advanced by that result. Silica has no loops; the compiler turns that self call into a jump, so the
recursion runs in constant stack. The tables are computed on the board, 17^BitRev7(i) mod q, instead of being written out. They are public
constants, so computing them does not affect constant time.

Everything else is taken unchanged from the shared generator, tools/gen_mlkem1024.py, which this script imports.

Splitting work into more, smaller functions does not help on this board. For Cortex-M4 the compiler keeps
AArch64-style 64-bit virtual registers in memory and saves them around every function, so even a one-line function
costs about 870 bytes, and it emits the body of a tail-recursive function twice. A bit-stream ByteEncode and
ByteDecode, tried on 2026-12-09, came out larger than the shared generator's written-out groups, so those are kept.
"""
import sys

sys.dont_write_bytecode = True
from pathlib import Path  # noqa: E402

PACK = Path(__file__).resolve().parent.parent
ROOT = PACK.parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import gen_mlkem1024 as shared  # noqa: E402

SLOT, E0, AT, VT, ACC = shared.SLOT, shared.E0, shared.AT, shared.VT, shared.ACC
sub = shared.sub


def recursion(name, params, args, count, steps, what):
    """A tail-recursive function over i = 0 .. count - 1 that runs the given steps once for each i."""
    body = ";\n".join(f"        _: atom <- {s}" for s in steps)
    return f"""// {what}
fn {name}({params}, i: int64) -> atom {{
    case i >= {count} of {{
        true -> :pqc_done;
        false -> {name}({args}, i + {name}_step({args}, i))
    }}
}}

fn {name}_step({params}, i: int64) -> int64 {{
    sequence
{body}
    produces
        pure 1
    end
}}
"""


def tables():
    return sub("""// --- the tables ------------------------------------------------------------------------------------------------------

// Writes the 128 zetas, 17^BitRev7(i) mod q, the roots of unity the NTT uses.
fn fill_zetas(@W@) -> atom {
    fill_table(rw, w, @ZETA_AT@, 1, 0, 0)
}

// Writes the 128 gammas, 17^(2 BitRev7(i) + 1) mod q, which multiply two degree-one polynomials.
fn fill_gammas(@W@) -> atom {
    fill_table(rw, w, @GAMMA_AT@, 2, 1, 0)
}

// Writes 17^(times * BitRev7(i) + plus) mod q to w[at + i], for i = 0 .. 127. The values are public constants.
fn fill_table(@W@, at: int64, times: int64, plus: int64, i: int64) -> atom {
    case i >= 128 of {
        true -> :pqc_done;
        false -> fill_table(rw, w, at, times, plus, i + table_entry(rw, w, at, times, plus, i))
    }
}

fn table_entry(@W@, at: int64, times: int64, plus: int64, i: int64) -> int64 {
    sequence proc[mem(normal)]
        _: atom <- write_buf(w, at + i, to_uint16(power_of_17(times * bit_reversed(i, 7, 0) + plus, 1, 17)))
    produces
        pure 1
    end
}

// The n low bits of i in reverse order, gathered into acc.
fn bit_reversed(i: int64, n: int64, acc: int64) -> int64 {
    case n of {
        0 -> acc;
        _: int64 -> bit_reversed(i / 2, n - 1, 2 * acc + i % 2)
    }
}

// r * base^e mod q, by squaring.
fn power_of_17(e: int64, r: int64, base: int64) -> int64 {
    case e of {
        0 -> r;
        _: int64 -> power_of_17(e / 2, (r * odd_factor(base, e % 2)) % 3329, (base * base) % 3329)
    }
}

fn odd_factor(base: int64, bit: int64) -> int64 {
    case bit of {
        1 -> base;
        _: int64 -> 1
    }
}
""")


def kpke():
    W, WA = "@W@", "rw, w"
    B, BA = "@B@", "rb, b"
    EK, EKA = "@EK@", "re, ek"
    DK, DKA = "@DK@", "rk, dk"
    CT, CTA = "@CT@", "rx, ct"
    parts = ["// --- K-PKE, the public-key encryption inside ML-KEM (FIPS 203 algorithms 13, 14 and 15) ----------------------------\n"]

    # K-PKE.KeyGen. s is in slots 0 .. 3 and e in slots 4 .. 7, so noise vector element i is in slot i, with
    # counter i.
    parts.append(recursion("keygen_noise", f"{W}, {B}", f"{WA}, {BA}", 8, [
        f"sample_cbd(rw, w, {SLOT} * i, rb, b, 32, i)",
        f"ntt(rw, w, {SLOT} * i)",
    ], "s and e, sampled and transformed: element i in slot i."))
    parts.append(recursion("keygen_matrix", f"{W}, {B}", f"{WA}, {BA}", 16, [
        f"sample_ntt(rw, w, {AT}, rb, b, i % 4, i / 4)",
        f"multiply_add(rw, w, {E0} + {SLOT} * (i / 4), {AT}, {SLOT} * (i % 4), 0)",
    ], "t = A s + e, one entry of A at a time: A[i / 4][i % 4], sampled from rho, i % 4, i / 4."))
    parts.append(recursion("keygen_store", f"{W}, {EK}, {DK}", f"{WA}, {EKA}, {DKA}", 4, [
        f"pack12_1568(rw, w, {E0} + {SLOT} * i, re, ek, 384 * i, 0)",
        f"pack12_3168(rw, w, {SLOT} * i, rk, dk, 384 * i, 0)",
    ], "Element i of t into ek, and of s into the front of dk."))
    parts.append(sub(f"""// K-PKE.KeyGen. rho is at b[0 .. 31] and sigma at b[32 .. 63]. s and e are sampled and transformed; t = A s + e,
// each entry of A sampled as it is used (A[i][j] from rho, j, i); t and rho go to ek, and s to the front of dk.
fn pke_keygen(@W@, @B@, @EK@, @DK@) -> atom {{
    sequence
        _: atom <- keygen_noise(rw, w, rb, b, 0);
        _: atom <- keygen_matrix(rw, w, rb, b, 0);
        _: atom <- keygen_store(rw, w, re, ek, rk, dk, 0);
        _: atom <- b_to_1568(rb, b, 0, re, ek, 1536, 32)
    produces
        pure :pqc_done
    end
}}
"""))

    # K-PKE.Encrypt.
    parts.append(recursion("encrypt_y", f"{W}, {B}", f"{WA}, {BA}", 4, [
        f"sample_cbd(rw, w, {SLOT} * i, rb, b, 32, i)",
        f"ntt(rw, w, {SLOT} * i)",
    ], "y, sampled and transformed: element i in slot i, counter i."))
    parts.append(recursion("encrypt_e1", f"{W}, {B}", f"{WA}, {BA}", 4, [
        f"sample_cbd(rw, w, {E0} + {SLOT} * i, rb, b, 32, 4 + i)",
    ], "e1: element i in slot 4 + i, counter 4 + i."))
    parts.append(recursion("encrypt_column", f"{W}, {B}, row: int64", f"{WA}, {BA}, row", 4, [
        f"sample_ntt(rw, w, {AT}, rb, b, row, i)",
        f"multiply_add(rw, w, {ACC}, {AT}, {SLOT} * i, 0)",
    ], "Adds A[i][row] y[i] to the accumulator, for one row of A^T."))
    parts.append(recursion("encrypt_u", f"{W}, {B}, {CT}", f"{WA}, {BA}, {CTA}", 4, [
        f"zero(rw, w, {ACC}, {ACC + SLOT})",
        "encrypt_column(rw, w, rb, b, i, 0)",
        f"inv_ntt(rw, w, {ACC})",
        f"add_into(rw, w, {E0} + {SLOT} * i, {ACC}, 0)",
        f"pack11_1568(rw, w, {E0} + {SLOT} * i, rx, ct, 352 * i, 0)",
    ], "u[i] = InvNTT(row i of A^T y) + e1[i], compressed to 11 bits into ct."))
    parts.append(recursion("encrypt_t", f"{W}, {EK}", f"{WA}, {EKA}", 4, [
        f"unpack12_1568(rw, w, {AT}, re, ek, 384 * i, 0)",
        f"multiply_add(rw, w, {ACC}, {AT}, {SLOT} * i, 0)",
    ], "Adds t[i] y[i] to the accumulator, t[i] read from ek."))
    parts.append(sub(f"""// K-PKE.Encrypt of the message at b[128 .. 159] under ek, with the noise seed r at b[32 .. 63] and rho at
// b[0 .. 31], into ct. y, e1 and e2 are sampled; u = InvNTT(A^T y) + e1, compressed to 11 bits; v =
// InvNTT(t y) + e2 + the message, compressed to 5 bits.
fn pke_encrypt(@W@, @B@, @EK@, @CT@) -> atom {{
    sequence
        _: atom <- encrypt_y(rw, w, rb, b, 0);
        _: atom <- encrypt_e1(rw, w, rb, b, 0);
        _: atom <- sample_cbd(rw, w, {VT}, rb, b, 32, 8);
        _: atom <- encrypt_u(rw, w, rb, b, rx, ct, 0);
        _: atom <- zero(rw, w, {ACC}, {ACC + SLOT});
        _: atom <- encrypt_t(rw, w, re, ek, 0);
        _: atom <- inv_ntt(rw, w, {ACC});
        _: atom <- add_into(rw, w, {ACC}, {VT}, 0);
        _: atom <- unpack1_b(rw, w, {AT}, rb, b, 128, 0);
        _: atom <- add_into(rw, w, {ACC}, {AT}, 0);
        _: atom <- pack5_1568(rw, w, {ACC}, rx, ct, 1408, 0)
    produces
        pure :pqc_done
    end
}}
"""))

    # K-PKE.Decrypt.
    parts.append(recursion("decrypt_u", f"{W}, {CT}", f"{WA}, {CTA}", 4, [
        f"unpack11_1568(rw, w, {SLOT} * i, rx, ct, 352 * i, 0)",
        f"ntt(rw, w, {SLOT} * i)",
    ], "u[i] from ct, decompressed and transformed, into slot i."))
    parts.append(recursion("decrypt_s", f"{W}, {DK}", f"{WA}, {DKA}", 4, [
        f"unpack12_3168(rw, w, {AT}, rk, dk, 384 * i, 0)",
        f"multiply_add(rw, w, {ACC}, {AT}, {SLOT} * i, 0)",
    ], "Adds s[i] u[i] to the accumulator, s[i] read from dk."))
    parts.append(sub(f"""// K-PKE.Decrypt of ct with the s at the front of dk: the message v - InvNTT(s NTT(u)), rounded to bits, written
// to b[128 .. 159].
fn pke_decrypt(@W@, @B@, @DK@, @CT@) -> atom {{
    sequence
        _: atom <- decrypt_u(rw, w, rx, ct, 0);
        _: atom <- unpack5_1568(rw, w, {VT}, rx, ct, 1408, 0);
        _: atom <- zero(rw, w, {ACC}, {ACC + SLOT});
        _: atom <- decrypt_s(rw, w, rk, dk, 0);
        _: atom <- inv_ntt(rw, w, {ACC});
        _: atom <- sub_into(rw, w, {VT}, {ACC}, 0);
        _: atom <- pack1_b(rw, w, {VT}, rb, b, 128, 0)
    produces
        pure :pqc_done
    end
}}
"""))
    return sub("\n".join(parts))



def main():
    header = shared.sub(shared.HEADER)
    marker = "// GENERATED by tools/gen_mlkem1024.py."
    if marker not in header:
        raise SystemExit("the shared header changed: update the pack generator")
    header = header.replace(marker, "// GENERATED by boards/STM32-L476RG_raw/tools/gen_mlkem1024.py, the NUCLEO-L476RG pack's version of this\n"
                                    "// module: the same interface, with K-PKE written as tail recursion and the tables computed, to be small enough for\n"
                                    "// the board. Generated from tools/gen_mlkem1024.py.")
    parts = [header, sub(shared.ARITH), shared.compress_fns(), tables(), sub(shared.POLY), sub(shared.SAMPLING),
             shared.copies(), shared.packing(), kpke(), sub(shared.KEM)]
    out = PACK / "lib" / "kem" / "pqc_mlkem1024.silica"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(p.rstrip("\n") + "\n" for p in parts))
    print("wrote", out)


if __name__ == "__main__":
    main()
