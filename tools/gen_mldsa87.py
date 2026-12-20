#!/usr/bin/env python3
"""Generate lib/sig/pqc_mldsa87.silica: ML-DSA-87, the digital signature algorithm of FIPS 204.

Only the 87 parameter set is generated, the one CNSA 2.0 names: (k, l) = (8, 7), eta = 2, tau = 60,
gamma1 = 2^19, gamma2 = (q - 1) / 32, omega = 75, lambda = 256.

Computed here, and checked here, so that nothing is typed by hand:
  - the 256 zetas (1753^BitRev8(i) mod q) of the NTT;
  - the multiply-and-shift forms that stand in for divisions of secret values: reduction mod q, HighBits (the
    high part of Decompose), Power2Round and the remainder mod 5 of the eta sampler. Each is checked against
    its definition: HighBits and Power2Round for every input, the others for every input that can occur or a
    large random sample.
  - the bit packing for 10, 3, 13, 20 and 4 bits, as straight-line code for one group of coefficients, checked
    against the bit-string definition on random groups.

Run from the repository root:  python3 tools/gen_mldsa87.py
"""
import random
import re
from pathlib import Path

import gen_mlkem1024 as kem  # pack_group and unpack_group: the bit-packing expressions for one group

Q = 8380417
GAMMA2 = (Q - 1) // 32
ROOT = Path(__file__).resolve().parent.parent
LICENSE = (ROOT / "lib" / "mac" / "pqc_hmac.silica").read_text().split("-}\n")[0] + "-}\n\n"


def brv8(i):
    return int(f"{i:08b}"[::-1], 2)


ZETAS = [pow(1753, brv8(i), Q) for i in range(256)]
assert ZETAS[1] == 4808194 and pow(256, -1, Q) == 8347681

# --- the constant-time forms, checked --------------------------------------------------------------------------------
MU = (1 << 46) // Q


def _check():
    rng = random.Random(204)
    for a, b in [(Q - 1, Q - 1), (0, 0), (1, Q - 1)] + [(rng.randrange(Q), rng.randrange(Q)) for _ in range(200000)]:
        p = a * b
        r = p - (((p >> 22) * MU) >> 24) * Q
        assert 0 <= r < 3 * Q and r % Q == p % Q

    def centered(x, alpha):
        r = x % alpha
        return r - alpha if r > alpha // 2 else r

    for a in range(Q):
        r0 = centered(a, 2 * GAMMA2)
        r1 = 0 if a - r0 == Q - 1 else (a - r0) // (2 * GAMMA2)
        assert ((((a + 127) >> 7) * 1025 + (1 << 21)) >> 22) & 15 == r1
        t0 = centered(a, 1 << 13)
        assert (a + 4095) >> 13 == (a - t0) >> 13
    for b in range(15):
        assert b - ((205 * b) >> 10) * 5 == b % 5
    for d, ncoef, nbytes in ((10, 4, 5), (3, 8, 3), (13, 8, 13), (20, 4, 10), (4, 2, 1)):
        py = lambda e: e.replace(" shr ", " >> ").replace(" shl ", " << ").replace(" band ", " & ").replace(" bor ", " | ")
        for _ in range(200):
            coefs = [rng.randrange(1 << d) for _ in range(ncoef)]
            bits = [(c >> i) & 1 for c in coefs for i in range(d)]
            want = [sum(bits[8 * k + i] << i for i in range(8)) for k in range(nbytes)]
            assert [eval(py(e), {}, {f"t{j}": c for j, c in enumerate(coefs)}) for e in kem.pack_group(d, ncoef, nbytes)] == want
            assert [eval(py(e), {}, {f"c{k}": v for k, v in enumerate(want)}) for e in kem.unpack_group(d, ncoef, nbytes)] == coefs


_check()

# --- the working buffer w: slots of 256 coefficients of 32 bits, four little-endian bytes each ---------------------
SLOT = 256
WR = 7 * SLOT          # sign: the eight polynomials of w
ACC = 7 * SLOT         # keygen, verify: the sum being built (the same words; sign has w there)
TT = 16 * SLOT         # the polynomial being used
A2 = 17 * SLOT         # a second one
CC = 15 * SLOT         # the challenge c
HH = 9 * SLOT          # verify: one row of hints
T8 = 8 * SLOT          # keygen, verify: the polynomial being used
ZETA_AT = 18 * SLOT
SIGNS_AT = 19 * SLOT
W_N = 19 * SLOT + 16
# Bytes of w: four per coefficient, and 4 more, so that the 8-byte word that holds the last coefficient lies inside w.
W_BYTES = 4 * W_N + 4
B_N = 1536

SUBS = {
    "@W@": f"rw: region(LW, normal), w: buf(LW, normal, uint8, {W_BYTES})",
    "@B@": f"rb: region(LB, normal), b: buf(LB, normal, uint8, {B_N})",
    "@CX@": "rc: region(LC, normal), cx: buf(LC, normal, uint64, 32)",
    "@RO@": "ro: region(LO, normal), out_n: int64, out: buf(LO, normal, uint8, out_n)",
    "@RM@": "rm: region(LM, normal), msg_n: int64, msg: buf(LM, normal, uint8, msg_n)",
    "@PK@": "rp: region(LP, normal), pk: buf(LP, normal, uint8, 2592)",
    "@SK@": "rk: region(LK, normal), sk: buf(LK, normal, uint8, 4896)",
    "@SIG@": "rg: region(LG, normal), sig: buf(LG, normal, uint8, 4627)",
    "@SIGNED@": ":pqc_done | :pqc_mldsa_context_too_long",
    "@VERDICT@": ":pqc_mldsa_valid | :pqc_mldsa_invalid",
    "@W_N@": str(W_BYTES), "@W_COEFS@": str(W_N), "@B_N@": str(B_N), "@ZETA_AT@": str(ZETA_AT), "@SIGNS_AT@": str(SIGNS_AT),
    "@MU@": str(MU), "@WR@": str(WR), "@ACC@": str(ACC), "@TT@": str(TT), "@A2@": str(A2), "@CC@": str(CC),
    "@HH@": str(HH), "@T8@": str(T8),
}


def sub(text):
    for key, value in SUBS.items():
        text = text.replace(key, value)
    leftover = [line for line in text.split("\n") if "@" in line.replace("pqc_keccak@", "").replace("pqc_numbers@", "")]
    assert not leftover, leftover[:3]
    return text


HEADER = LICENSE + """// pqc_mldsa87: ML-DSA-87, the module-lattice digital signature algorithm of FIPS 204, at the parameter set CNSA 2.0
// names ((k, l) = (8, 7), eta = 2, gamma1 = 2^19, gamma2 = (q - 1) / 32).
//
// GENERATED by tools/gen_mldsa87.py. Do not edit by hand: change the generator and run it again.
//
// Use
//   keygen(rp, pk, rk, sk)                                    a new key pair, from the system's random source
//   sign(rk, sk, rm, msg_n, msg, context, rg, sig)            signs all msg_n bytes of msg
//   verify(rp, pk, rm, msg_n, msg, context, rg, sig)          :pqc_mldsa_valid or :pqc_mldsa_invalid
//
//   pk   the public key: a buf of 2592 bytes        sk   the private key: 4896 bytes
//   sig  the signature: 4627 bytes                   context   a string of at most 255 bytes, usually ""
//
// These are ML-DSA.Sign and ML-DSA.Verify of FIPS 204 (the "pure" form: the message is signed as it is, not a
// hash of it). The context is a public label that the signer and the verifier must both give; sign answers
// :pqc_mldsa_context_too_long, writing nothing, for one longer than 255 bytes. verify answers :pqc_mldsa_invalid
// for any signature that is not this message's under this key and context, including one that is malformed.
//
// sign is the hedged form: it mixes 32 fresh random bytes into each signature, so two signatures of one message
// differ. sign_deterministic uses 32 zero bytes instead, as FIPS 204 allows, and always gives the same
// signature; the known-answer test uses it. keygen_from_seed takes the 32 random bytes as an argument
// (ML-DSA.KeyGen_internal): it exists for that test, and FIPS 204 does not allow it to be offered to programs.
//
// Each buffer is in a region of its own. Across modules, lifetimes are matched by name: LP the public key, LK the
// private key, LG the signature, LM the message, LD the seed.
//
// Constant time. Everything computed from the private key or from the mask y goes through con_time_fn
// functions, which the compiler checks hold no branch: arithmetic mod q, the eta sampler's arithmetic, the
// pieces of Decompose and Power2Round, and the bound checks, which count the coefficients out of range with
// masks and never stop early. There is no division of a secret. A signing attempt is rejected or accepted by a
// branch on those counts, which FIPS 204's own loop makes public. The branches that remain are on positions
// and lengths, on the public matrix A and challenge c, and on which half-bytes of the secret stream the eta
// sampler rejects, as in FIPS 204's rejection sampling. Verification has no secrets.
//
// Memory. An operation allocates one working buffer of @W_N@ 32-bit words (19.5 KB) and @B_N@ bytes of scratch,
// plus what SHA-3 needs. The matrix A is never held: each entry is sampled when it is used. The private key's
// polynomials are unpacked and transformed each time they are used, and the mask y is made again when z is
// computed, to keep them out of the working buffer. This is not yet small enough for the NUCLEO-L476RG: signing
// there needs a version that also streams w.
//
// The signature buffer during signing (reviewed 2026-12-19). The response z of each attempt is packed straight
// into sig as it is computed, before its bounds are known, so between a rejected attempt and the next one sig
// holds a z that FIPS 204 says must not be released. It is not: every attempt writes all seven polynomials of z
// again, sign returns only after an accepted attempt (whose z, c~ and hints are then all that sig holds), and the
// one answer that is not :pqc_done (a context that is too long) is given before anything is written. The caller
// (:pqc_signer) reads sig only on :pqc_done, and the buffer's memory is cleared when it is released, as all
// memory is in Silica. No path gives a rejected z out.
//
// The working buffer w: polynomials of 256 coefficients, each coefficient in 0 .. q-1
//   0 .. 1791        seven polynomials: s1 (keygen), NTT(y) (sign), NTT(z) (verify)
//   1792 .. 3839     sign: the eight polynomials of w.  keygen, verify: 1792 the sum being built, 2048 the
//                    polynomial being used, 2304 a row of hints
//   3840 .. 4095     the challenge c, in the NTT domain
//   4096 .. 4607     sign: two polynomials being used
//   4608 .. 4863     the zetas          4864, 4865   the 64 sign bits of the challenge
// The scratch b
//   0 .. 31 rho    32 .. 95 rho' (keygen) or rho'' (sign)    96 .. 127 K    128 .. 191 tr    192 .. 255 mu
//   256 .. 319 the commitment hash c~    320 .. 383 a second hash    384 .. 447 staging    448, 449 kappa
//   512 .. 1535 the encoding of w1
//
// Recursion. Silica has no loops: repeated work is tail recursion, a function whose last act is to call itself,
// with the index advanced by the result of a leaf function that does one step. The compiler turns that self call
// into a jump, so the recursion runs in constant stack. The one exception is the retry of a rejected signing attempt, which is an ordinary call:
// FIPS 204 expects about four attempts.

use pqc_numbers, pqc_keccak;

export keygen/4, keygen_from_seed/6, sign/8, sign_deterministic/8, verify/8;

"""

ARITH = """// --- arithmetic mod q = 8380417 ------------------------------------------------------------------------------------

// x - q when x >= q, for x < 2q.
con_time_fn csubq(x: uint64) -> uint64 {
    x - (8380417 band (bnot con_time_lt(x, 8380417)))
}

con_time_fn addq(a: uint64, c: uint64) -> uint64 {
    csubq(a + c)
}

con_time_fn subq(a: uint64, c: uint64) -> uint64 {
    csubq((a + 8380417) - c)
}

// a * c mod q, without a division (Barrett): the quotient is estimated from the high bits of the product with
// floor(2^46 / q), to within two, and two conditional subtractions finish it.
con_time_fn mulq(a: uint64, c: uint64) -> uint64 {
    p: uint64 <- a * c;
    csubq(csubq(p - ((((p shr 22) * @MU@) shr 24) * 8380417)))
}

// HighBits: r1 of Decompose (FIPS 204 algorithm 36), for 2 * gamma2 = (q - 1) / 16, as a multiplication and a
// shift (checked for every input).
con_time_fn high_bits(a: uint64) -> uint64 {
    (((((a + 127) shr 7) * 1025) + 2097152) shr 22) band 15
}

// LowBits: r0 of Decompose, as a number mod q (a negative r0 is q + r0).
con_time_fn low_bits(a: uint64) -> uint64 {
    subq(a, high_bits(a) * 523776)
}

// Power2Round (algorithm 35) with d = 13: the high part, and the low part as a number mod q.
con_time_fn round_high(a: uint64) -> uint64 {
    (a + 4095) shr 13
}

con_time_fn round_low(a: uint64) -> uint64 {
    subq(a, round_high(a) shl 13)
}

// 1 when the coefficient x, taken between -(q-1)/2 and (q-1)/2, has absolute value >= bound; otherwise 0. x is
// in range when x < bound or x > q - bound.
con_time_fn outside(x: uint64, bound: uint64) -> uint64 {
    (bnot (con_time_lt(x, bound) bor con_time_lt(8380417 - bound, x))) band 1
}

// CoeffFromHalfByte for eta = 2 (algorithm 15), for a half-byte below 15: 2 - (h mod 5), mod q. The remainder
// is taken with a multiplication and a shift.
con_time_fn eta_coefficient(h: uint64) -> uint64 {
    subq(2, h - ((((205 * h) shr 10)) * 5))
}

// BitPack stores b - x, and BitUnpack gives b - v back: the same subtraction, for the three bounds used.
con_time_fn from_2(x: uint64) -> uint64 {
    subq(2, x)
}

con_time_fn from_4096(x: uint64) -> uint64 {
    subq(4096, x)
}

con_time_fn from_gamma1(x: uint64) -> uint64 {
    subq(524288, x)
}

// t1 * 2^13 mod q, for verification.
con_time_fn times_2_13(x: uint64) -> uint64 {
    mulq(x, 8192)
}

"""


def tables_fn():
    half = [f"        _: atom <- write_buf_le32(w, {4 * (ZETA_AT + i)}, {z});" for i, z in enumerate(ZETAS)]
    return sub(f"""// --- the table --------------------------------------------------------------------------------------------------------

// Writes the zetas, 1753^BitRev8(i) mod q, the roots of unity the NTT uses. Two functions, 128 each.
fn fill_zetas(@W@) -> atom {{
    sequence
        _: atom <- fill_zetas_low(rw, w);
        _: atom <- fill_zetas_high(rw, w)
    produces
        pure :pqc_done
    end
}}

fn fill_zetas_low(@W@) -> atom {{
    sequence proc[mem(normal)]
{chr(10).join(half[:128])[:-1]}
    produces
        pure :pqc_done
    end
}}

fn fill_zetas_high(@W@) -> atom {{
    sequence proc[mem(normal)]
{chr(10).join(half[128:])[:-1]}
    produces
        pure :pqc_done
    end
}}
""")


POLY = """// --- coefficients and polynomials ----------------------------------------------------------------------------------

// Coefficient i: bytes 4i .. 4i + 3 of w. Silica has no type conversions, so it is read as the low 32 bits of
// the little-endian word at byte 4i, a uint64 from the start.
fn coef(@W@, i: int64) -> uint64 {
    sequence proc[mem(normal)]
        x: uint64 <- read_buf_le64(w, 4 * i)
    produces
        pure x band 4294967295
    end
}

// Writes one coefficient, v below 2^32, into the low 32 bits of the word at byte 4i; the other four bytes are
// written back as they were. Returns 1, the number written.
fn set(@W@, i: int64, v: uint64) -> int64 {
    sequence proc[mem(normal)]
        x: uint64 <- read_buf_le64(w, 4 * i);
        _: atom <- write_buf_le64(w, 4 * i, (x band 18446744069414584320) bor v)
    produces
        pure 1
    end
}

fn zero(@W@, i: int64, stop: int64) -> atom {
    case i >= stop of {
        true -> :pqc_done;
        false -> zero(rw, w, i + set(rw, w, i, 0), stop)
    }
}

// dst = dst + src.
fn add_into(@W@, dst: int64, src: int64, i: int64) -> atom {
    case i >= 256 of {
        true -> :pqc_done;
        false -> add_into(rw, w, dst, src, i + set(rw, w, dst + i, addq(coef(rw, w, dst + i), coef(rw, w, src + i))))
    }
}

// dst = dst - src.
fn sub_into(@W@, dst: int64, src: int64, i: int64) -> atom {
    case i >= 256 of {
        true -> :pqc_done;
        false -> sub_into(rw, w, dst, src, i + set(rw, w, dst + i, subq(coef(rw, w, dst + i), coef(rw, w, src + i))))
    }
}

// dst = dst * src, coefficient by coefficient: the product of two polynomials in the NTT domain.
fn multiply_into(@W@, dst: int64, src: int64, i: int64) -> atom {
    case i >= 256 of {
        true -> :pqc_done;
        false -> multiply_into(rw, w, dst, src, i + set(rw, w, dst + i, mulq(coef(rw, w, dst + i), coef(rw, w, src + i))))
    }
}

// acc = acc + f * g, coefficient by coefficient.
fn multiply_add(@W@, acc: int64, f: int64, g: int64, i: int64) -> atom {
    case i >= 256 of {
        true -> :pqc_done;
        false -> multiply_add(rw, w, acc, f, g, i + set(rw, w, acc + i, addq(coef(rw, w, acc + i), mulq(coef(rw, w, f + i), coef(rw, w, g + i)))))
    }
}

// How many coefficients of the polynomial at `base` are out of range for `bound`. Every coefficient is looked
// at, whatever the others are.
fn count_outside(@W@, base: int64, bound: uint64, i: int64, count: uint64) -> uint64 {
    case i >= 256 of {
        true -> count;
        false -> count_outside(rw, w, base, bound, i + 1, count + outside(coef(rw, w, base + i), bound))
    }
}

// The same for the low bits (r0 of Decompose) of each coefficient.
fn count_low_outside(@W@, base: int64, bound: uint64, i: int64, count: uint64) -> uint64 {
    case i >= 256 of {
        true -> count;
        false -> count_low_outside(rw, w, base, bound, i + 1, count + outside(low_bits(coef(rw, w, base + i)), bound))
    }
}

// --- the number-theoretic transform (FIPS 204 algorithms 41 and 42) -------------------------------------------------

// The NTT of the polynomial at `base`, in place: eight layers, of lengths 128 down to 1.
fn ntt(@W@, base: int64) -> atom {
    ntt_layers(rw, w, base, 128)
}

fn ntt_layers(@W@, base: int64, len: int64) -> atom {
    case len < 1 of {
        true -> :pqc_done;
        false -> ntt_layers(rw, w, base, ntt_layer(rw, w, base, len))
    }
}

// One layer. Returns the length of the next one.
fn ntt_layer(@W@, base: int64, len: int64) -> int64 {
    sequence
        _: atom <- ntt_blocks(rw, w, base, len, 0)
    produces
        pure len / 2
    end
}

fn ntt_blocks(@W@, base: int64, len: int64, start: int64) -> atom {
    case start >= 256 of {
        true -> :pqc_done;
        false -> ntt_blocks(rw, w, base, len, start + ntt_block(rw, w, base, len, start))
    }
}

// One block of 2 * len coefficients, with its zeta: the layer of length len uses zetas 128/len onward, one per
// block. Returns the block's size.
fn ntt_block(@W@, base: int64, len: int64, start: int64) -> int64 {
    sequence
        _: atom <- ntt_pairs(rw, w, base + start, base + start + len, len, coef(rw, w, @ZETA_AT@ + 128 / len + start / (2 * len)))
    produces
        pure 2 * len
    end
}

fn ntt_pairs(@W@, j: int64, stop: int64, len: int64, zeta: uint64) -> atom {
    case j >= stop of {
        true -> :pqc_done;
        false -> ntt_pairs(rw, w, j + butterfly(rw, w, j, j + len, zeta), stop, len, zeta)
    }
}

// (f[i], f[k]) becomes (f[i] + zeta f[k], f[i] - zeta f[k]). Returns 1.
fn butterfly(@W@, i: int64, k: int64, zeta: uint64) -> int64 {
    sequence
        x: uint64 <- coef(rw, w, i);
        t: uint64 <- mulq(zeta, coef(rw, w, k));
        _: int64 <- set(rw, w, k, subq(x, t));
        _: int64 <- set(rw, w, i, addq(x, t))
    produces
        pure 1
    end
}

// The inverse NTT of the polynomial at `base`, in place: eight layers, of lengths 1 up to 128, then every
// coefficient times 8347681, the inverse of 256 mod q.
fn inv_ntt(@W@, base: int64) -> atom {
    sequence
        _: atom <- inv_layers(rw, w, base, 1);
        _: atom <- scale(rw, w, base, base + 256)
    produces
        pure :pqc_done
    end
}

fn inv_layers(@W@, base: int64, len: int64) -> atom {
    case len > 128 of {
        true -> :pqc_done;
        false -> inv_layers(rw, w, base, inv_layer(rw, w, base, len))
    }
}

fn inv_layer(@W@, base: int64, len: int64) -> int64 {
    sequence
        _: atom <- inv_blocks(rw, w, base, len, 0)
    produces
        pure len * 2
    end
}

fn inv_blocks(@W@, base: int64, len: int64, start: int64) -> atom {
    case start >= 256 of {
        true -> :pqc_done;
        false -> inv_blocks(rw, w, base, len, start + inv_block(rw, w, base, len, start))
    }
}

// The layer of length len uses the zetas from 256/len - 1 downward, one per block, each negated; the butterfly
// below takes the zeta itself and subtracts the other way round.
fn inv_block(@W@, base: int64, len: int64, start: int64) -> int64 {
    sequence
        _: atom <- inv_pairs(rw, w, base + start, base + start + len, len, coef(rw, w, @ZETA_AT@ + 256 / len - 1 - start / (2 * len)))
    produces
        pure 2 * len
    end
}

fn inv_pairs(@W@, j: int64, stop: int64, len: int64, zeta: uint64) -> atom {
    case j >= stop of {
        true -> :pqc_done;
        false -> inv_pairs(rw, w, j + inv_butterfly(rw, w, j, j + len, zeta), stop, len, zeta)
    }
}

// (f[i], f[k]) becomes (f[i] + f[k], zeta (f[k] - f[i])). Returns 1.
fn inv_butterfly(@W@, i: int64, k: int64, zeta: uint64) -> int64 {
    sequence
        x: uint64 <- coef(rw, w, i);
        y: uint64 <- coef(rw, w, k);
        _: int64 <- set(rw, w, i, addq(x, y));
        _: int64 <- set(rw, w, k, mulq(zeta, subq(y, x)))
    produces
        pure 1
    end
}

fn scale(@W@, i: int64, stop: int64) -> atom {
    case i >= stop of {
        true -> :pqc_done;
        false -> scale(rw, w, i + set(rw, w, i, mulq(coef(rw, w, i), 8347681)), stop)
    }
}

"""

SAMPLING = """// --- bytes of the scratch buffer -----------------------------------------------------------------------------------

fn byte_b(@B@, i: int64) -> uint8 {
    sequence proc[mem(normal)]
        v: uint8 <- read_buf(b, i)
    produces
        pure v
    end
}

fn put_b(@B@, i: int64, v: uint8) -> int64 {
    sequence proc[mem(normal)]
        _: atom <- write_buf(b, i, v)
    produces
        pure 1
    end
}

// Copies n bytes inside b.
fn move_b(@B@, from: int64, to: int64, n: int64) -> atom {
    case n of {
        0 -> :pqc_done;
        left: int64 -> move_b(rb, b, from + 1, to + put_b(rb, b, to, byte_b(rb, b, from)), left - 1)
    }
}

fn zero_b(@B@, at: int64, n: int64) -> atom {
    case n of {
        0 -> :pqc_done;
        left: int64 -> zero_b(rb, b, at + put_b(rb, b, at, 0), left - 1)
    }
}

fn put_msg(@RM@, i: int64, v: uint8) -> int64 {
    sequence proc[mem(normal)]
        _: atom <- write_buf(msg, i, v)
    produces
        pure 1
    end
}

// Copies b[from ..] to msg[i ..] up to msg[stop - 1].
fn b_to_msg(@B@, from: int64, @RM@, i: int64, stop: int64) -> atom {
    case i >= stop of {
        true -> :pqc_done;
        false -> b_to_msg(rb, b, from, rm, msg_n, msg, i + put_msg(rm, msg_n, msg, i, byte_b(rb, b, from + i)), stop)
    }
}

fn byte_out(@RO@, i: int64) -> uint8 {
    sequence proc[mem(normal)]
        v: uint8 <- read_buf(out, i)
    produces
        pure v
    end
}

// Byte i of out as a uint64: read inside the little-endian word of out around it (the last whole word when i is
// near the end) and shifted out of it, the same steps whatever the byte is.
fn byte_out_word(@RO@, i: int64) -> uint64 {
    sequence proc[mem(normal)]
        j: int64 <- case i + 8 <= out_n of { true -> i; false -> out_n - 8 };
        v: uint64 <- read_buf_le64(out, j);
        sh: int64 <- 8 * (i - j)
    produces
        pure (v shr sh) band 255
    end
}

fn out_to_b(@RO@, @B@, to: int64, i: int64) -> atom {
    case i >= out_n of {
        true -> :pqc_done;
        false -> out_to_b(ro, out_n, out, rb, b, to, i + put_b(rb, b, to + i, byte_out(ro, out_n, out, i)))
    }
}

// --- SHAKE256 over pieces --------------------------------------------------------------------------------------------
// pqc_keccak names its regions LC (the working state), LM (the message) and LO (the output), and Silica matches
// those names across modules. The functions here carry those names.

// Absorbs b[from .. from + len - 1].
fn absorb_b(@CX@, @B@, from: int64, len: int64) -> atom {
    sequence proc[mem(normal)]
        LM: lifetime <- fresh_lifetime();
        rm: region(LM, normal) <- alloc_region(normal);
        msg_n: int64 <- len;
        msg: buf(LM, normal, uint8, msg_n) <- alloc_buf(rm, msg_n);
        _: atom <- b_to_msg(rb, b, from, rm, msg_n, msg, 0, len);
        _: atom <- pqc_keccak@update(rc, cx, rm, msg_n, msg, 0, len);
        _: atom <- zeroize(rm, msg)
    produces
        pure :pqc_done
    end
}

// Ends absorbing and writes `len` bytes of output to b[to ..].
fn squeeze_to_b(@CX@, @B@, to: int64, len: int64) -> atom {
    sequence proc[mem(normal)]
        LO: lifetime <- fresh_lifetime();
        ro: region(LO, normal) <- alloc_region(normal);
        out_n: int64 <- len;
        out: buf(LO, normal, uint8, out_n) <- alloc_buf(ro, out_n);
        _: atom <- pqc_keccak@finish_shake(rc, cx);
        _: atom <- pqc_keccak@squeeze(rc, cx, ro, out_n, out, 0, len);
        _: atom <- pqc_keccak@clear(rc, cx);
        _: atom <- out_to_b(ro, out_n, out, rb, b, to, 0);
        _: atom <- zeroize(ro, out)
    produces
        pure :pqc_done
    end
}

// H(b[from .. from + len - 1], out_len), written to b[to ..].
fn hash_b(@B@, from: int64, len: int64, to: int64, out_len: int64) -> atom {
    sequence proc[mem(normal)]
        LC: lifetime <- fresh_lifetime();
        rc: region(LC, normal) <- alloc_region(normal);
        cx: buf(LC, normal, uint64, 32) <- alloc_buf(rc, 32);
        _: atom <- pqc_keccak@init_shake256(rc, cx);
        _: atom <- absorb_b(rc, cx, rb, b, from, len);
        _: atom <- squeeze_to_b(rc, cx, rb, b, to, out_len)
    produces
        pure :pqc_done
    end
}

fn absorb_2592(@CX@, rm: region(LM, normal), msg: buf(LM, normal, uint8, 2592), off: int64, len: int64) -> atom {
    pqc_keccak@update_2592(rc, cx, rm, msg, off, len)
}

// tr = H(pk, 64), written to b[128 .. 191].
fn hash_pk(@PK@, @B@) -> atom {
    sequence proc[mem(normal)]
        LC: lifetime <- fresh_lifetime();
        rc: region(LC, normal) <- alloc_region(normal);
        cx: buf(LC, normal, uint64, 32) <- alloc_buf(rc, 32);
        _: atom <- pqc_keccak@init_shake256(rc, cx);
        _: atom <- absorb_2592(rc, cx, rp, pk, 0, 2592);
        _: atom <- squeeze_to_b(rc, cx, rb, b, 128, 64)
    produces
        pure :pqc_done
    end
}

// Absorbs the two bytes that frame a pure-ML-DSA message, 0 and the context's length, and the context.
fn absorb_context(@CX@, context: string) -> atom {
    sequence proc[mem(normal)]
        LM: lifetime <- fresh_lifetime();
        rm: region(LM, normal) <- alloc_region(normal);
        msg_n: int64 <- 2 + length_bytes(context);
        msg: buf(LM, normal, uint8, msg_n) <- alloc_buf(rm, msg_n);
        _: atom <- write_buf(msg, 1, pqc_numbers@u8_of(length_bytes(context)));
        _: atom <- context_to_msg(context, rm, msg_n, msg, 0);
        _: atom <- pqc_keccak@update(rc, cx, rm, msg_n, msg, 0, msg_n)
    produces
        pure :pqc_done
    end
}

fn context_to_msg(context: string, @RM@, i: int64) -> atom {
    case i >= length_bytes(context) of {
        true -> :pqc_done;
        false -> context_to_msg(context, rm, msg_n, msg, i + context_byte(context, rm, msg_n, msg, i))
    }
}

fn context_byte(context: string, @RM@, i: int64) -> int64 {
    sequence proc[mem(normal), transport]
        _: atom <- write_buf(msg, 2 + i, pqc_numbers@u8_of(byte_at(context, i)))
    produces
        pure 1
    end
}

// mu = H(tr, 0, the context's length, the context, the message; 64), with tr at b[128 .. 191], written to
// b[192 .. 255]. The message is absorbed where it is, however long it is.
fn hash_mu(@B@, @RM@, context: string) -> atom {
    sequence proc[mem(normal)]
        LC: lifetime <- fresh_lifetime();
        rc: region(LC, normal) <- alloc_region(normal);
        cx: buf(LC, normal, uint64, 32) <- alloc_buf(rc, 32);
        _: atom <- pqc_keccak@init_shake256(rc, cx);
        _: atom <- absorb_b(rc, cx, rb, b, 128, 64);
        _: atom <- absorb_context(rc, cx, context);
        _: atom <- pqc_keccak@update(rc, cx, rm, msg_n, msg, 0, msg_n);
        _: atom <- squeeze_to_b(rc, cx, rb, b, 192, 64)
    produces
        pure :pqc_done
    end
}

// The commitment hash H(mu, w1Encode(w1); 64), with mu at b[192 .. 255] and the encoding at b[512 .. 1535],
// written to b[to ..].
fn hash_commitment(@B@, to: int64) -> atom {
    sequence proc[mem(normal)]
        LC: lifetime <- fresh_lifetime();
        rc: region(LC, normal) <- alloc_region(normal);
        cx: buf(LC, normal, uint64, 32) <- alloc_buf(rc, 32);
        _: atom <- pqc_keccak@init_shake256(rc, cx);
        _: atom <- absorb_b(rc, cx, rb, b, 192, 64);
        _: atom <- absorb_b(rc, cx, rb, b, 512, 1024);
        _: atom <- squeeze_to_b(rc, cx, rb, b, to, 64)
    produces
        pure :pqc_done
    end
}

// --- sampling (FIPS 204 algorithms 29 to 34) -----------------------------------------------------------------------

// RejNTTPoly: the matrix entry A[row][column], made from rho (b[0 .. 31]), written at `base`. SHAKE128 of rho,
// column, row gives a stream; every three bytes give a 23-bit number, and those below q are taken until there
// are 256. All of this is public.
fn expand_a(@W@, base: int64, @B@, row: int64, column: int64) -> atom {
    sequence proc[mem(normal)]
        LM: lifetime <- fresh_lifetime();
        rm: region(LM, normal) <- alloc_region(normal);
        msg_n: int64 <- 34;
        msg: buf(LM, normal, uint8, msg_n) <- alloc_buf(rm, msg_n);
        _: atom <- b_to_msg(rb, b, 0, rm, msg_n, msg, 0, 32);
        _: atom <- write_buf(msg, 32, pqc_numbers@u8_of(column));
        _: atom <- write_buf(msg, 33, pqc_numbers@u8_of(row));
        LC: lifetime <- fresh_lifetime();
        rc: region(LC, normal) <- alloc_region(normal);
        cx: buf(LC, normal, uint64, 32) <- alloc_buf(rc, 32);
        _: atom <- pqc_keccak@init_shake128(rc, cx);
        _: atom <- pqc_keccak@update(rc, cx, rm, msg_n, msg, 0, 34);
        _: atom <- pqc_keccak@finish_shake(rc, cx);
        LO: lifetime <- fresh_lifetime();
        ro: region(LO, normal) <- alloc_region(normal);
        out_n: int64 <- 168;
        out: buf(LO, normal, uint8, out_n) <- alloc_buf(ro, out_n);
        _: atom <- a_fill(rw, w, rc, cx, ro, out_n, out, base)
    produces
        pure :pqc_done
    end
}

// Squeezes 168 bytes and takes coefficients from them, from position `at` of w, until the polynomial that
// `at` is in is full. A polynomial starts at a multiple of 256, and `at` is always inside one that is not full.
fn a_fill(@W@, @CX@, @RO@, at: int64) -> atom {
    sequence
        _: atom <- pqc_keccak@squeeze(rc, cx, ro, out_n, out, 0, 168);
        stop: int64 <- (at / 256 + 1) * 256;
        reached: int64 <- a_parse(rw, w, ro, out_n, out, 0, at, stop)
    produces
        pure case reached == stop of {
            true -> :pqc_done;
            false -> a_fill(rw, w, rc, cx, ro, out_n, out, reached)
        }
    end
}

fn a_parse(@W@, @RO@, pos: int64, at: int64, stop: int64) -> int64 {
    case pos >= 168 or at >= stop of {
        true -> at;
        false -> a_parse(rw, w, ro, out_n, out, pos + 3, a_triple(rw, w, ro, out_n, out, pos, at), stop)
    }
}

// CoeffFromThreeBytes: the top bit of the third byte is dropped. Returns the next position.
fn a_triple(@W@, @RO@, pos: int64, at: int64) -> int64 {
    sequence proc[mem(normal)]
        j: int64 <- case pos + 8 <= out_n of { true -> pos; false -> out_n - 8 };
        v: uint64 <- read_buf_le64(out, j);
        sh: int64 <- 8 * (pos - j)
    produces
        pure take_below_q(rw, w, at, (v shr sh) band 8388607)
    end
}

fn take_below_q(@W@, at: int64, z: uint64) -> int64 {
    case z < 8380417 of {
        true -> at + set(rw, w, at, z);
        false -> at
    }
}

// RejBoundedPoly: a polynomial of s1 or s2, made from rho' (b[32 .. 95]) and an index, written at `base`.
// SHAKE256 of rho', index gives a stream; each half-byte below 15 gives one coefficient between -2 and 2.
fn sample_eta(@W@, base: int64, @B@, index: int64) -> atom {
    sequence proc[mem(normal)]
        LM: lifetime <- fresh_lifetime();
        rm: region(LM, normal) <- alloc_region(normal);
        msg_n: int64 <- 66;
        msg: buf(LM, normal, uint8, msg_n) <- alloc_buf(rm, msg_n);
        _: atom <- b_to_msg(rb, b, 32, rm, msg_n, msg, 0, 64);
        _: atom <- write_buf(msg, 64, pqc_numbers@u8_of(index % 256));
        _: atom <- write_buf(msg, 65, pqc_numbers@u8_of(index / 256));
        LC: lifetime <- fresh_lifetime();
        rc: region(LC, normal) <- alloc_region(normal);
        cx: buf(LC, normal, uint64, 32) <- alloc_buf(rc, 32);
        _: atom <- pqc_keccak@init_shake256(rc, cx);
        _: atom <- pqc_keccak@update(rc, cx, rm, msg_n, msg, 0, 66);
        _: atom <- pqc_keccak@finish_shake(rc, cx);
        LO: lifetime <- fresh_lifetime();
        ro: region(LO, normal) <- alloc_region(normal);
        out_n: int64 <- 136;
        out: buf(LO, normal, uint8, out_n) <- alloc_buf(ro, out_n);
        _: atom <- eta_fill(rw, w, rc, cx, ro, out_n, out, base);
        _: atom <- pqc_keccak@clear(rc, cx);
        _: atom <- zeroize(ro, out);
        _: atom <- zeroize(rm, msg)
    produces
        pure :pqc_done
    end
}

fn eta_fill(@W@, @CX@, @RO@, at: int64) -> atom {
    sequence
        _: atom <- pqc_keccak@squeeze(rc, cx, ro, out_n, out, 0, 136);
        stop: int64 <- (at / 256 + 1) * 256;
        reached: int64 <- eta_parse(rw, w, ro, out_n, out, 0, at, stop)
    produces
        pure case reached == stop of {
            true -> :pqc_done;
            false -> eta_fill(rw, w, rc, cx, ro, out_n, out, reached)
        }
    end
}

fn eta_parse(@W@, @RO@, pos: int64, at: int64, stop: int64) -> int64 {
    case pos >= 136 or at >= stop of {
        true -> at;
        false -> eta_parse(rw, w, ro, out_n, out, pos + 1, eta_byte(rw, w, byte_out_word(ro, out_n, out, pos), at, stop), stop)
    }
}

// The two half-bytes of one byte, the low one first. Returns the next position.
fn eta_byte(@W@, v: uint64, at: int64, stop: int64) -> int64 {
    eta_half(rw, w, (v shr 4) band 15, eta_half(rw, w, v band 15, at, stop), stop)
}

fn eta_half(@W@, half: uint64, at: int64, stop: int64) -> int64 {
    case half < 15 and at < stop of {
        true -> at + set(rw, w, at, eta_coefficient(half));
        false -> at
    }
}

// ExpandMask: one polynomial of the mask y, made from rho'' (b[32 .. 95]) and a counter, written at `base`.
// SHAKE256 of rho'', counter gives 640 bytes, which are unpacked 20 bits to a coefficient.
fn expand_mask(@W@, base: int64, @B@, counter: int64) -> atom {
    sequence proc[mem(normal)]
        LM: lifetime <- fresh_lifetime();
        rm: region(LM, normal) <- alloc_region(normal);
        msg_n: int64 <- 66;
        msg: buf(LM, normal, uint8, msg_n) <- alloc_buf(rm, msg_n);
        _: atom <- b_to_msg(rb, b, 32, rm, msg_n, msg, 0, 64);
        _: atom <- write_buf(msg, 64, pqc_numbers@u8_of(counter % 256));
        _: atom <- write_buf(msg, 65, pqc_numbers@u8_of(counter / 256));
        LO: lifetime <- fresh_lifetime();
        ro: region(LO, normal) <- alloc_region(normal);
        out_n: int64 <- 640;
        out: buf(LO, normal, uint8, out_n) <- alloc_buf(ro, out_n);
        _: atom <- pqc_keccak@shake256(rm, msg_n, msg, 0, 66, ro, out_n, out);
        _: atom <- unpack20_out(rw, w, base, ro, out_n, out, 0, 0);
        _: atom <- zeroize(ro, out);
        _: atom <- zeroize(rm, msg)
    produces
        pure :pqc_done
    end
}

// SampleInBall: the challenge c, with 60 coefficients that are 1 or -1 and the rest 0, made from the
// commitment hash at b[256 .. 319], written at @CC@. The hash is public: it is part of the signature.
// The stream is read through a 137-byte buffer: out[0] is the position of the next unread byte, and out[1 ..
// 136] are 136 bytes of SHAKE256 output, squeezed again each time they are used up.
fn sample_in_ball(@W@, @B@) -> atom {
    sequence proc[mem(normal)]
        LC: lifetime <- fresh_lifetime();
        rc: region(LC, normal) <- alloc_region(normal);
        cx: buf(LC, normal, uint64, 32) <- alloc_buf(rc, 32);
        _: atom <- pqc_keccak@init_shake256(rc, cx);
        _: atom <- absorb_b(rc, cx, rb, b, 256, 64);
        _: atom <- pqc_keccak@finish_shake(rc, cx);
        LO: lifetime <- fresh_lifetime();
        ro: region(LO, normal) <- alloc_region(normal);
        out_n: int64 <- 137;
        out: buf(LO, normal, uint8, out_n) <- alloc_buf(ro, out_n);
        _: atom <- refill(rc, cx, ro, out_n, out);
        _: int64 <- set(rw, w, @SIGNS_AT@, sign_word(ro, out_n, out, 1));
        _: int64 <- set(rw, w, @SIGNS_AT@ + 1, sign_word(ro, out_n, out, 5));
        _: atom <- write_buf(out, 0, 9);
        _: atom <- zero(rw, w, @CC@, @CC@ + 256);
        _: atom <- ball(rw, w, rc, cx, ro, out_n, out, 196)
    produces
        pure :pqc_done
    end
}

fn refill(@CX@, @RO@) -> atom {
    sequence proc[mem(normal)]
        _: atom <- pqc_keccak@squeeze(rc, cx, ro, out_n, out, 1, 136);
        _: atom <- write_buf(out, 0, 1)
    produces
        pure :pqc_done
    end
}

// Four bytes of the stream from out[at], as a little-endian number: half of the 64 sign bits.
fn sign_word(@RO@, at: int64) -> uint64 {
    sequence proc[mem(normal)]
        v: uint64 <- read_buf_le64(out, at)
    produces
        pure v band 4294967295
    end
}

// For i from 256 - tau to 255: a byte j <= i is drawn, c[i] takes c[j], and c[j] becomes 1 or -1 by the next
// sign bit.
fn ball(@W@, @CX@, @RO@, i: int64) -> atom {
    case i >= 256 of {
        true -> :pqc_done;
        false -> ball(rw, w, rc, cx, ro, out_n, out, i + place(rw, w, i, draw(rc, cx, ro, out_n, out, i)))
    }
}

// The next byte of the stream that is not above i.
fn draw(@CX@, @RO@, i: int64) -> int64 {
    draw_from(rc, cx, ro, out_n, out, i, next_byte(rc, cx, ro, out_n, out))
}

fn draw_from(@CX@, @RO@, i: int64, j: int64) -> int64 {
    case j > i of {
        true -> draw_from(rc, cx, ro, out_n, out, i, next_byte(rc, cx, ro, out_n, out));
        false -> j
    }
}

fn next_byte(@CX@, @RO@) -> int64 {
    sequence proc[mem(normal)]
        p: uint8 <- read_buf(out, 0);
        pos: int64 <- pqc_numbers@int_of_u8(p);
        v: uint8 <- read_buf(out, pos);
        _: atom <- write_buf(out, 0, pqc_numbers@u8_of(pos + 1));
        _: atom <- refill_if_used(rc, cx, ro, out_n, out, pos + 1)
    produces
        pure pqc_numbers@int_of_u8(v)
    end
}

fn refill_if_used(@CX@, @RO@, pos: int64) -> atom {
    case pos > 136 of {
        true -> refill(rc, cx, ro, out_n, out);
        false -> :pqc_done
    }
}

// c[i] = c[j]; c[j] = 1 or q - 1 by sign bit i - 196. Returns 1.
fn place(@W@, i: int64, j: int64) -> int64 {
    sequence
        moved: uint64 <- coef(rw, w, @CC@ + j);
        _: int64 <- set(rw, w, @CC@ + i, moved);
        _: int64 <- set(rw, w, @CC@ + j, signed_one(sign_bit(rw, w, i - 196)))
    produces
        pure 1
    end
}

fn sign_bit(@W@, k: int64) -> uint64 {
    case k < 32 of {
        true -> (coef(rw, w, @SIGNS_AT@) shr k) band 1;
        false -> (coef(rw, w, @SIGNS_AT@ + 1) shr (k - 32)) band 1
    }
}

fn signed_one(bit: uint64) -> uint64 {
    case bit of {
        0 -> 1;
        _: uint64 -> 8380416
    }
}

"""


def big(n):
    return f"r{n}: region(L{n}, normal), o{n}: buf(L{n}, normal, uint8, {n})", f"r{n}, o{n}", f"o{n}"


W_SIG = f"rw: region(LW, normal), w: buf(LW, normal, uint8, {W_BYTES})"


def size_of(buf_sig):
    return re.search(r"uint8, (\w+)\)$", buf_sig).group(1)


def word_fns(buf_sig, buf_name):
    """Bytes of a packed buffer as words: Silica has no type conversions, so packed bytes are read and written as
    parts of the little-endian 8-byte word around them (the last whole word near the end of the buffer), as uint64,
    with the same steps whatever the bytes are."""
    size = size_of(buf_sig)
    last = str(int(size) - 8) if size.isdigit() else f"{size} - 8"
    return f"""// Up to 8 bytes at {buf_name}[bi ..] as a uint64, the first in the low byte; the bytes beyond them are not cleared.
fn bytes_{buf_name}({buf_sig}, bi: int64) -> uint64 {{
    sequence proc[mem(normal)]
        j: int64 <- case bi + 8 <= {size} of {{ true -> bi; false -> {last} }};
        v: uint64 <- read_buf_le64({buf_name}, j);
        sh: int64 <- 8 * (bi - j)
    produces
        pure v shr sh
    end
}}

// Writes the n bytes of v (n from 1 to 8; mask is 2^(8n) - 1) to {buf_name}[bi ..]; the other bytes of the word
// are written back as they were. Returns 1.
fn put_bytes_{buf_name}({buf_sig}, bi: int64, v: uint64, mask: uint64) -> int64 {{
    sequence proc[mem(normal)]
        j: int64 <- case bi + 8 <= {size} of {{ true -> bi; false -> {last} }};
        x: uint64 <- read_buf_le64({buf_name}, j);
        sh: int64 <- 8 * (bi - j);
        _: atom <- write_buf_le64({buf_name}, j, (x band (bnot (mask shl sh))) bor (v shl sh))
    produces
        pure 1
    end
}}
"""


def pack_fns(d, ncoef, nbytes, transform, buf_sig, buf_args, buf_name, suffix, what):
    ts = "\n".join(f"        t{j}: uint64 <- {transform.format(f'coef(rw, w, ci + {j})' if j else 'coef(rw, w, ci)')};" for j in range(ncoef))
    exprs = kem.pack_group(d, ncoef, nbytes)
    writes = []
    for first in range(0, nbytes, 8):
        last = min(first + 8, nbytes)
        mask = (1 << (8 * (last - first))) - 1
        writes.append(f"        _: int64 <- put_bytes_{buf_name}({buf_args}, bi{' + %d' % first if first else ''}, {kem.word_of(exprs, first, last)}, {mask})")
    writes = ";\n".join(writes)
    return f"""// {what}
fn pack{suffix}({W_SIG}, base: int64, {buf_sig}, at: int64, g: int64) -> atom {{
    case g >= {256 // ncoef} of {{
        true -> :pqc_done;
        false -> pack{suffix}(rw, w, base, {buf_args}, at, g + pack{suffix}_group(rw, w, base + {ncoef} * g, {buf_args}, at + {nbytes} * g))
    }}
}}

fn pack{suffix}_group({W_SIG}, ci: int64, {buf_sig}, bi: int64) -> int64 {{
    sequence
{ts}
{writes}
    produces
        pure 1
    end
}}
"""


def unpack_fns(d, ncoef, nbytes, transform, buf_sig, buf_args, buf_name, suffix, what):
    words = "\n".join(f"        v{q}: uint64 <- bytes_{buf_name}({buf_args}, bi{' + %d' % (8 * q) if q else ''});" for q in range((nbytes + 7) // 8))
    cs = "\n".join(f"        c{k}: uint64 <- " + (f"v{k // 8} band 255;" if k % 8 == 0 else f"(v{k // 8} shr {8 * (k % 8)}) band 255;") for k in range(nbytes))
    writes = ";\n".join(
        f"        _: int64 <- set(rw, w, ci{' + %d' % j if j else ''}, {transform.format(e)})" for j, e in enumerate(kem.unpack_group(d, ncoef, nbytes))
    )
    return f"""// {what}
fn unpack{suffix}({W_SIG}, base: int64, {buf_sig}, at: int64, g: int64) -> atom {{
    case g >= {256 // ncoef} of {{
        true -> :pqc_done;
        false -> unpack{suffix}(rw, w, base, {buf_args}, at, g + unpack{suffix}_group(rw, w, base + {ncoef} * g, {buf_args}, at + {nbytes} * g))
    }}
}}

fn unpack{suffix}_group({W_SIG}, ci: int64, {buf_sig}, bi: int64) -> int64 {{
    sequence
{words}
{cs}
{writes}
    produces
        pure 1
    end
}}
"""


def copy_fn(name, src_sig, src_args, src_buf, dst_sig, dst_args, dst_buf, what):
    return f"""// {what}
fn {name}({src_sig}, from: int64, {dst_sig}, to: int64, n: int64) -> atom {{
    case n of {{
        0 -> :pqc_done;
        left: int64 -> {name}({src_args}, from + 1, {dst_args}, to + {name}_byte({src_args}, from, {dst_args}, to), left - 1)
    }}
}}

fn {name}_byte({src_sig}, from: int64, {dst_sig}, to: int64) -> int64 {{
    sequence proc[mem(normal)]
        _: atom <- write_buf({dst_buf}, to, read_buf({src_buf}, from))
    produces
        pure 1
    end
}}
"""


def packing_and_copies():
    pk, pka, pkn = big(2592)
    sk, ska, skn = big(4896)
    sg, sga, sgn = big(4627)
    sb, ab, nb = f"rb: region(LB, normal), b: buf(LB, normal, uint8, {B_N})", "rb, b", "b"
    so, ao, no = "ro: region(LO, normal), out_n: int64, out: buf(LO, normal, uint8, out_n)", "ro, out_n, out", "out"
    out = ["// --- BitPack and BitUnpack (FIPS 204 algorithms 16 to 19) -----------------------------------------------------------\n"]
    out += [word_fns(pk, pkn), word_fns(sk, skn), word_fns(sg, sgn), word_fns(so, no), word_fns(sb, nb)]
    out.append(pack_fns(10, 4, 5, "{}", pk, pka, pkn, "10_pk", "SimpleBitPack of t1, 10 bits a coefficient, into 320 bytes of the public key."))
    out.append(unpack_fns(10, 4, 5, "times_2_13({})", pk, pka, pkn, "10_pk", "t1 from the public key, each coefficient times 2^13, as verification uses it."))
    out.append(pack_fns(3, 8, 3, "from_2({})", sk, ska, skn, "3_sk", "BitPack of a polynomial of s1 or s2 (2 - coefficient, 3 bits) into 96 bytes of the private key."))
    out.append(unpack_fns(3, 8, 3, "from_2({})", sk, ska, skn, "3_sk", "A polynomial of s1 or s2 from the private key."))
    out.append(pack_fns(13, 8, 13, "from_4096({})", sk, ska, skn, "13_sk", "BitPack of a polynomial of t0 (4096 - coefficient, 13 bits) into 416 bytes of the private key."))
    out.append(unpack_fns(13, 8, 13, "from_4096({})", sk, ska, skn, "13_sk", "A polynomial of t0 from the private key."))
    out.append(pack_fns(20, 4, 10, "from_gamma1({})", sg, sga, sgn, "20_sig", "BitPack of a polynomial of z (gamma1 - coefficient, 20 bits) into 640 bytes of the signature."))
    out.append(unpack_fns(20, 4, 10, "from_gamma1({})", sg, sga, sgn, "20_sig", "A polynomial of z from the signature."))
    # The mask is unpacked from a buffer whose size is a name, so its functions carry one more parameter.
    mask = unpack_fns(20, 4, 10, "from_gamma1({})", so, ao, no, "20_out", "A polynomial of the mask y from 640 bytes of SHAKE256 output.")
    out.append(mask)
    out.append(pack_fns(4, 2, 1, "high_bits({})", sb, ab, nb, "4_high", "w1Encode of HighBits of a polynomial of w, 4 bits a coefficient, into 128 bytes of the scratch."))
    out.append(pack_fns(4, 2, 1, "{}", sb, ab, nb, "4_plain", "w1Encode of a polynomial that already holds w1, into 128 bytes of the scratch."))
    out.append("// --- copies between the kinds of buffer ----------------------------------------------------------------------------\n")
    for n in (2592, 4896, 4627, 32):
        s, a, name = big(n)
        out.append(copy_fn(f"b_to_{n}", sb, ab, nb, s, a, name, f"Copies n bytes from the scratch to a buffer of {n} bytes."))
        out.append(copy_fn(f"b_from_{n}", s, a, name, sb, ab, nb, f"Copies n bytes from a buffer of {n} bytes to the scratch."))
    return "\n".join(out)


def lines(items):
    return ";\n".join(items)


def flows():
    kg = []
    for s in range(7):
        kg += [f"        _: atom <- sample_eta(rw, w, {SLOT * s}, rb, b, {s})",
               f"        _: atom <- pack3_sk(rw, w, {SLOT * s}, rk, sk, {128 + 96 * s}, 0)",
               f"        _: atom <- ntt(rw, w, {SLOT * s})"]
    for r in range(8):
        kg.append(f"        _: atom <- keygen_row_sum(rw, w, rb, b, {r})")
        kg += [f"        _: atom <- sample_eta(rw, w, {T8}, rb, b, {7 + r})",
               f"        _: atom <- pack3_sk(rw, w, {T8}, rk, sk, {800 + 96 * r}, 0)",
               f"        _: atom <- add_into(rw, w, {ACC}, {T8}, 0)",
               f"        _: atom <- split_rounded(rw, w, 0)",
               f"        _: atom <- pack10_pk(rw, w, {ACC}, rp, pk, {32 + 320 * r}, 0)",
               f"        _: atom <- pack13_sk(rw, w, {T8}, rk, sk, {1568 + 416 * r}, 0)"]

    return sub(f"""// --- key generation (FIPS 204 algorithm 6) -------------------------------------------------------------------------

// acc (at @ACC@) = the sum over the columns of A[row][column] * s1[column], in the NTT domain, then
// transformed back: row `row` of A s1.
fn keygen_row_sum(@W@, @B@, row: int64) -> atom {{
    sequence
        _: atom <- zero(rw, w, @ACC@, @ACC@ + 256);
        _: atom <- row_terms(rw, w, rb, b, @ACC@, row, 0);
        _: atom <- inv_ntt(rw, w, @ACC@)
    produces
        pure :pqc_done
    end
}}

// Adds A[row][column] * (the polynomial in slot `column`) to the polynomial at `acc`, for column 0 to 6. The
// matrix entry is sampled into @T8@ each time. The slot used for it is free in keygen and verify; sign uses
// row_terms_sign, whose spare slot is elsewhere.
fn row_terms(@W@, @B@, acc: int64, row: int64, column: int64) -> atom {{
    case column >= 7 of {{
        true -> :pqc_done;
        false -> row_terms(rw, w, rb, b, acc, row, column + row_term(rw, w, rb, b, acc, row, column))
    }}
}}

fn row_term(@W@, @B@, acc: int64, row: int64, column: int64) -> int64 {{
    sequence
        _: atom <- expand_a(rw, w, @T8@, rb, b, row, column);
        _: atom <- multiply_add(rw, w, acc, @T8@, 256 * column, 0)
    produces
        pure 1
    end
}}

fn row_terms_sign(@W@, @B@, acc: int64, row: int64, column: int64) -> atom {{
    case column >= 7 of {{
        true -> :pqc_done;
        false -> row_terms_sign(rw, w, rb, b, acc, row, column + row_term_sign(rw, w, rb, b, acc, row, column))
    }}
}}

fn row_term_sign(@W@, @B@, acc: int64, row: int64, column: int64) -> int64 {{
    sequence
        _: atom <- expand_a(rw, w, @TT@, rb, b, row, column);
        _: atom <- multiply_add(rw, w, acc, @TT@, 256 * column, 0)
    produces
        pure 1
    end
}}

// Power2Round of the polynomial at @ACC@: the high parts stay there (t1) and the low parts go to @T8@ (t0).
fn split_rounded(@W@, i: int64) -> atom {{
    case i >= 256 of {{
        true -> :pqc_done;
        false -> split_rounded(rw, w, i + split_one(rw, w, i))
    }}
}}

fn split_one(@W@, i: int64) -> int64 {{
    sequence
        x: uint64 <- coef(rw, w, @ACC@ + i);
        _: int64 <- set(rw, w, @T8@ + i, round_low(x));
        _: int64 <- set(rw, w, @ACC@ + i, round_high(x))
    produces
        pure 1
    end
}}

// ML-DSA.KeyGen_internal from the 32-byte seed xi. H(xi, k, l; 128) gives rho, rho' and K. s1 and s2 are
// sampled; t = A s1 + s2, a row at a time; t is split into t1, which goes to the public key, and t0, which goes
// to the private key with s1, s2, K and tr = H(pk).
fn keygen_from_seed(rd: region(LD, normal), seed: buf(LD, normal, uint8, 32), @PK@, @SK@) -> atom {{
    sequence proc[mem(normal)]
        LW: lifetime <- fresh_lifetime();
        rw: region(LW, normal) <- alloc_region(normal);
        w: buf(LW, normal, uint8, @W_N@) <- alloc_buf(rw, @W_N@);
        LB: lifetime <- fresh_lifetime();
        rb: region(LB, normal) <- alloc_region(normal);
        b: buf(LB, normal, uint8, @B_N@) <- alloc_buf(rb, @B_N@);
        _: atom <- fill_zetas(rw, w);
        _: atom <- b_from_32(rd, seed, 0, rb, b, 384, 32);
        _: atom <- write_buf(b, 416, 8);
        _: atom <- write_buf(b, 417, 7);
        _: atom <- hash_b(rb, b, 384, 34, 0, 128);
        _: atom <- b_to_2592(rb, b, 0, rp, pk, 0, 32);
        _: atom <- b_to_4896(rb, b, 0, rk, sk, 0, 32);
        _: atom <- b_to_4896(rb, b, 96, rk, sk, 32, 32);
        _: atom <- keygen_polynomials(rw, w, rb, b, rp, pk, rk, sk);
        _: atom <- hash_pk(rp, pk, rb, b);
        _: atom <- b_to_4896(rb, b, 128, rk, sk, 64, 64);
        _: atom <- zeroize(rw, w);
        _: atom <- zeroize(rb, b)
    produces
        pure :pqc_done
    end
}}

fn keygen_polynomials(@W@, @B@, @PK@, @SK@) -> atom {{
    sequence
{lines(kg)}
    produces
        pure :pqc_done
    end
}}

// ML-DSA.KeyGen: a new key pair from 32 bytes of the system's random source.
fn keygen(@PK@, @SK@) -> atom {{
    sequence proc[mem(normal), entropy]
        LD: lifetime <- fresh_lifetime();
        rd: region(LD, normal) <- alloc_region(normal);
        seed: buf(LD, normal, uint8, 32) <- alloc_buf(rd, 32);
        _: atom <- random_bytes(rd, seed, 32);
        _: atom <- keygen_from_seed(rd, seed, rp, pk, rk, sk);
        _: atom <- zeroize(rd, seed)
    produces
        pure :pqc_done
    end
}}
""")


SIGN = """// --- signing (FIPS 204 algorithms 2 and 7) --------------------------------------------------------------------------

// ML-DSA.Sign, hedged: 32 fresh random bytes go into each signature.
fn sign(@SK@, @RM@, context: string, @SIG@) -> @SIGNED@ {
    case length_bytes(context) > 255 of {
        true -> :pqc_mldsa_context_too_long;
        false -> sign_hedged(rk, sk, rm, msg_n, msg, context, rg, sig)
    }
}

// ML-DSA.Sign_internal with 32 random bytes as rnd. The bytes are drawn into the front of the scratch and
// moved to its staging area, b[384 .. 415], before anything else uses the scratch.
fn sign_hedged(@SK@, @RM@, context: string, @SIG@) -> @SIGNED@ {
    sequence proc[mem(normal), entropy]
        LW: lifetime <- fresh_lifetime();
        rw: region(LW, normal) <- alloc_region(normal);
        w: buf(LW, normal, uint8, @W_N@) <- alloc_buf(rw, @W_N@);
        LB: lifetime <- fresh_lifetime();
        rb: region(LB, normal) <- alloc_region(normal);
        b: buf(LB, normal, uint8, @B_N@) <- alloc_buf(rb, @B_N@);
        _: atom <- random_bytes(rb, b, 32);
        _: atom <- move_b(rb, b, 0, 384, 32);
        _: atom <- fill_zetas(rw, w);
        _: atom <- prepare(rb, b, rk, sk, rm, msg_n, msg, context);
        _: atom <- attempts(rw, w, rb, b, rk, sk, rg, sig);
        _: atom <- zeroize(rw, w);
        _: atom <- zeroize(rb, b)
    produces
        pure :pqc_done
    end
}

// ML-DSA.Sign, deterministic: the 32 bytes are zero, and a message always gets the same signature.
fn sign_deterministic(@SK@, @RM@, context: string, @SIG@) -> @SIGNED@ {
    case length_bytes(context) > 255 of {
        true -> :pqc_mldsa_context_too_long;
        false -> sign_zero(rk, sk, rm, msg_n, msg, context, rg, sig)
    }
}

// ML-DSA.Sign_internal with rnd all zero: the staging area of a new scratch is zero already.
fn sign_zero(@SK@, @RM@, context: string, @SIG@) -> @SIGNED@ {
    sequence proc[mem(normal)]
        LW: lifetime <- fresh_lifetime();
        rw: region(LW, normal) <- alloc_region(normal);
        w: buf(LW, normal, uint8, @W_N@) <- alloc_buf(rw, @W_N@);
        LB: lifetime <- fresh_lifetime();
        rb: region(LB, normal) <- alloc_region(normal);
        b: buf(LB, normal, uint8, @B_N@) <- alloc_buf(rb, @B_N@);
        _: atom <- fill_zetas(rw, w);
        _: atom <- prepare(rb, b, rk, sk, rm, msg_n, msg, context);
        _: atom <- attempts(rw, w, rb, b, rk, sk, rg, sig);
        _: atom <- zeroize(rw, w);
        _: atom <- zeroize(rb, b)
    produces
        pure :pqc_done
    end
}
"""

SIGN2 = """
// The two halves of ML-DSA.Sign_internal: prepare puts rho, K, tr, mu and rho'' in the scratch, and attempts
// makes signatures from the scratch until one is accepted.

// rho, K and tr from the private key; mu = H(tr, the framed message); rho'' = H(K, rnd, mu; 64), with rnd
// staged at b[384 .. 415]; kappa = 0.
fn prepare(@B@, @SK@, @RM@, context: string) -> atom {
    sequence proc[mem(normal)]
        _: atom <- b_from_4896(rk, sk, 0, rb, b, 0, 32);
        _: atom <- b_from_4896(rk, sk, 32, rb, b, 96, 32);
        _: atom <- b_from_4896(rk, sk, 64, rb, b, 128, 64);
        _: atom <- hash_mu(rb, b, rm, msg_n, msg, context);
        LC: lifetime <- fresh_lifetime();
        rc: region(LC, normal) <- alloc_region(normal);
        cx: buf(LC, normal, uint64, 32) <- alloc_buf(rc, 32);
        _: atom <- pqc_keccak@init_shake256(rc, cx);
        _: atom <- absorb_b(rc, cx, rb, b, 96, 32);
        _: atom <- absorb_b(rc, cx, rb, b, 384, 32);
        _: atom <- absorb_b(rc, cx, rb, b, 192, 64);
        _: atom <- squeeze_to_b(rc, cx, rb, b, 32, 64);
        _: atom <- write_buf(b, 448, 0);
        _: atom <- write_buf(b, 449, 0)
    produces
        pure :pqc_done
    end
}

// kappa, the counter of the masks, is kept at b[448 .. 449] between attempts.
fn kappa(@B@) -> int64 {
    pqc_numbers@int_of_u8(byte_b(rb, b, 448)) + 256 * pqc_numbers@int_of_u8(byte_b(rb, b, 449))
}

fn add_to_kappa(@B@, n: int64) -> atom {
    sequence proc[mem(normal)]
        next: int64 <- kappa(rb, b) + n;
        _: atom <- write_buf(b, 448, pqc_numbers@u8_of(next % 256));
        _: atom <- write_buf(b, 449, pqc_numbers@u8_of(next / 256))
    produces
        pure :pqc_done
    end
}

// Attempts until one is accepted. A rejected attempt is followed by an ordinary call, not a jump: FIPS 204
// expects about four attempts for ML-DSA-87.
fn attempts(@W@, @B@, @SK@, @SIG@) -> atom {
    sequence
        accepted: boolean <- attempt(rw, w, rb, b, rk, sk, rg, sig);
        _: atom <- add_to_kappa(rb, b, 7)
    produces
        pure case accepted of {
            true -> :pqc_done;
            false -> attempts(rw, w, rb, b, rk, sk, rg, sig)
        }
    end
}

// One pass of the loop of algorithm 7. The mask y is expanded and transformed; w = A y; the commitment hash
// c~ and the challenge c follow from w1 = HighBits(w). Then z = y + c s1, a polynomial at a time, and r = w - c s2 are computed and
// their bounds counted; if any coefficient is out of range the attempt is rejected there. Only then are c t0
// and the hints computed, as in FIPS 204, because the hints of a rejected attempt would say something about
// the private key.
fn attempt(@W@, @B@, @SK@, @SIG@) -> boolean {
    sequence
        _: atom <- masks(rw, w, rb, b, 0);
        _: atom <- commitment_rows(rw, w, rb, b, 0);
        _: atom <- hash_commitment(rb, b, 256);
        _: atom <- sample_in_ball(rw, w, rb, b);
        _: atom <- ntt(rw, w, @CC@);
@RESPONSES@
        outside_r: uint64 <- low_parts(rw, w, rk, sk, 0, 0)
    produces
        pure case ((((((z0 + z1) + z2) + z3) + z4) + z5) + z6) + outside_r of {
            0 -> hinted(rw, w, rb, b, rk, sk, rg, sig);
            _: uint64 -> false
        }
    end
}

// NTT(y), seven polynomials, from rho'' and kappa.
fn masks(@W@, @B@, s: int64) -> atom {
    case s >= 7 of {
        true -> :pqc_done;
        false -> masks(rw, w, rb, b, s + mask(rw, w, rb, b, s))
    }
}

fn mask(@W@, @B@, s: int64) -> int64 {
    sequence
        _: atom <- expand_mask(rw, w, 256 * s, rb, b, kappa(rb, b) + s);
        _: atom <- ntt(rw, w, 256 * s)
    produces
        pure 1
    end
}

// w = InvNTT(A NTT(y)), eight polynomials at @WR@, and the encoding of HighBits(w) at b[512 ..].
fn commitment_rows(@W@, @B@, r: int64) -> atom {
    case r >= 8 of {
        true -> :pqc_done;
        false -> commitment_rows(rw, w, rb, b, r + commitment_row(rw, w, rb, b, r))
    }
}

fn commitment_row(@W@, @B@, r: int64) -> int64 {
    sequence
        _: atom <- zero(rw, w, @WR@ + 256 * r, @WR@ + 256 * r + 256);
        _: atom <- row_terms_sign(rw, w, rb, b, @WR@ + 256 * r, r, 0);
        _: atom <- inv_ntt(rw, w, @WR@ + 256 * r);
        _: atom <- pack4_high(rw, w, @WR@ + 256 * r, rb, b, 512 + 128 * r, 0)
    produces
        pure 1
    end
}

// c times a polynomial of s1 or s2: the polynomial is unpacked from the private key at `at` and transformed,
// multiplied by c, and transformed back. The product is at @TT@.
fn c_times_secret(@W@, @SK@, at: int64) -> atom {
    sequence
        _: atom <- unpack3_sk(rw, w, @TT@, rk, sk, at, 0);
        _: atom <- ntt(rw, w, @TT@);
        _: atom <- multiply_into(rw, w, @TT@, @CC@, 0);
        _: atom <- inv_ntt(rw, w, @TT@)
    produces
        pure :pqc_done
    end
}

// z[s] = y[s] + c s1[s], with c s1[s] at @TT@: y[s] is expanded again and added, z[s] is packed into the
// signature, and the coefficients out of range for gamma1 - beta are counted. Returns the count.
fn masked_response(@W@, @B@, @SIG@, s: int64) -> uint64 {
    sequence
        _: atom <- expand_mask(rw, w, @A2@, rb, b, kappa(rb, b) + s);
        _: atom <- add_into(rw, w, @TT@, @A2@, 0);
        _: atom <- pack20_sig(rw, w, @TT@, rg, sig, 64 + 640 * s, 0)
    produces
        pure count_outside(rw, w, @TT@, 524168, 0, 0)
    end
}

// r = w - c s2, in place of w, a polynomial at a time, and the count of the low bits out of range for
// gamma2 - beta.
fn low_parts(@W@, @SK@, r: int64, count: uint64) -> uint64 {
    case r >= 8 of {
        true -> count;
        false -> low_parts(rw, w, rk, sk, r + 1, count + low_part(rw, w, rk, sk, r))
    }
}

fn low_part(@W@, @SK@, r: int64) -> uint64 {
    sequence
        _: atom <- c_times_secret(rw, w, rk, sk, 800 + 96 * r);
        _: atom <- sub_into(rw, w, @WR@ + 256 * r, @TT@, 0)
    produces
        pure count_low_outside(rw, w, @WR@ + 256 * r, 261768, 0, 0)
    end
}

// The last part of an attempt that has passed the first two checks: c t0 and the hints. The attempt is
// accepted when no coefficient of c t0 reaches gamma2 and there are at most omega = 75 hints. The commitment
// hash is then copied to the front of the signature.
fn hinted(@W@, @B@, @SK@, @SIG@) -> boolean {
    sequence
        _: atom <- zero_hints(rg, sig, 4544);
        result: { hints: int64, outside: uint64 } <- hint_rows(rw, w, rk, sk, rg, sig, 0, { hints: 0, outside: 0 })
    produces
        pure case result.outside == 0 and result.hints <= 75 of {
            true -> accepted(rb, b, rg, sig);
            false -> false
        }
    end
}

fn accepted(@B@, @SIG@) -> boolean {
    sequence
        _: atom <- b_to_4627(rb, b, 256, rg, sig, 0, 64)
    produces
        pure true
    end
}

fn zero_hints(@SIG@, i: int64) -> atom {
    case i >= 4627 of {
        true -> :pqc_done;
        false -> zero_hints(rg, sig, i + put_sig(rg, sig, i, 0))
    }
}

fn put_sig(@SIG@, i: int64, v: uint8) -> int64 {
    sequence proc[mem(normal)]
        _: atom <- write_buf(sig, i, v)
    produces
        pure 1
    end
}

// For each row: c t0[r] at @TT@, its count out of range for gamma2, and the hints of the row, written into the
// signature as HintBitPack does: the positions of the hints, then, at byte 4619 + r, how many hints there are
// up to and including this row. `so_far` carries the number of hints and the count.
fn hint_rows(@W@, @SK@, @SIG@, r: int64, so_far: { hints: int64, outside: uint64 }) -> { hints: int64, outside: uint64 } {
    case r >= 8 of {
        true -> so_far;
        false -> hint_rows(rw, w, rk, sk, rg, sig, r + 1, hint_row(rw, w, rk, sk, rg, sig, r, so_far))
    }
}

fn hint_row(@W@, @SK@, @SIG@, r: int64, so_far: { hints: int64, outside: uint64 }) -> { hints: int64, outside: uint64 } {
    sequence
        _: atom <- unpack13_sk(rw, w, @TT@, rk, sk, 1568 + 416 * r, 0);
        _: atom <- ntt(rw, w, @TT@);
        _: atom <- multiply_into(rw, w, @TT@, @CC@, 0);
        _: atom <- inv_ntt(rw, w, @TT@);
        hints: int64 <- hints_of(rw, w, @WR@ + 256 * r, rg, sig, 0, so_far.hints);
        _: int64 <- put_sig(rg, sig, 4619 + r, pqc_numbers@u8_of(smaller(hints, 255)))
    produces
        pure { hints: hints, outside: so_far.outside + count_outside(rw, w, @TT@, 261888, 0, 0) }
    end
}

fn smaller(a: int64, c: int64) -> int64 {
    case a < c of {
        true -> a;
        false -> c
    }
}

// MakeHint for each coefficient j of a row: with r = w - c s2 at `row` and c t0 at @TT@, the hint is 1 when
// HighBits(r + c t0) differs from HighBits(r). Its position is written while there is room for it. Returns the
// number of hints so far.
fn hints_of(@W@, row: int64, @SIG@, j: int64, hints: int64) -> int64 {
    case j >= 256 of {
        true -> hints;
        false -> hints_of(rw, w, row, rg, sig, j + 1, hints + hint(rw, w, row, rg, sig, j, hints))
    }
}

fn hint(@W@, row: int64, @SIG@, j: int64, hints: int64) -> int64 {
    case high_bits(addq(coef(rw, w, row + j), coef(rw, w, @TT@ + j))) == high_bits(coef(rw, w, row + j)) of {
        true -> 0;
        false -> noted(rg, sig, j, hints)
    }
}

fn noted(@SIG@, j: int64, hints: int64) -> int64 {
    case hints < 75 of {
        true -> put_sig(rg, sig, 4544 + hints, pqc_numbers@u8_of(j));
        false -> 1
    }
}

"""

VERIFY = """// --- verification (FIPS 204 algorithms 3 and 8) ---------------------------------------------------------------------

// ML-DSA.Verify. Nothing here is secret.
fn verify(@PK@, @RM@, context: string, @SIG@) -> @VERDICT@ {
    case length_bytes(context) > 255 of {
        true -> :pqc_mldsa_invalid;
        false -> case hints_are_valid(rg, sig, 0, 0) of {
            false -> :pqc_mldsa_invalid;
            true -> verified(rp, pk, rm, msg_n, msg, context, rg, sig)
        }
    }
}

fn sig_byte(@SIG@, i: int64) -> int64 {
    sequence proc[mem(normal)]
        v: uint8 <- read_buf(sig, i)
    produces
        pure pqc_numbers@int_of_u8(v)
    end
}

// The checks of HintBitUnpack (algorithm 21): for each row, the running count at byte 4619 + row is not below
// the last one and not above 75; the positions of a row are in increasing order; and the unused positions are 0.
fn hints_are_valid(@SIG@, row: int64, first: int64) -> boolean {
    case row >= 8 of {
        true -> rest_is_zero(rg, sig, first);
        false -> case sig_byte(rg, sig, 4619 + row) < first or sig_byte(rg, sig, 4619 + row) > 75 of {
            true -> false;
            false -> case increasing(rg, sig, first + 1, sig_byte(rg, sig, 4619 + row)) of {
                false -> false;
                true -> hints_are_valid(rg, sig, row + 1, sig_byte(rg, sig, 4619 + row))
            }
        }
    }
}

// The positions from index i (the second of a row) to stop - 1 are each above the one before.
fn increasing(@SIG@, i: int64, stop: int64) -> boolean {
    case i >= stop of {
        true -> true;
        false -> case sig_byte(rg, sig, 4544 + i - 1) >= sig_byte(rg, sig, 4544 + i) of {
            true -> false;
            false -> increasing(rg, sig, i + 1, stop)
        }
    }
}

fn rest_is_zero(@SIG@, i: int64) -> boolean {
    case i >= 75 of {
        true -> true;
        false -> case sig_byte(rg, sig, 4544 + i) of {
            0 -> rest_is_zero(rg, sig, i + 1);
            _: int64 -> false
        }
    }
}

fn verified(@PK@, @RM@, context: string, @SIG@) -> @VERDICT@ {
    sequence proc[mem(normal)]
        LW: lifetime <- fresh_lifetime();
        rw: region(LW, normal) <- alloc_region(normal);
        w: buf(LW, normal, uint8, @W_N@) <- alloc_buf(rw, @W_N@);
        LB: lifetime <- fresh_lifetime();
        rb: region(LB, normal) <- alloc_region(normal);
        b: buf(LB, normal, uint8, @B_N@) <- alloc_buf(rb, @B_N@);
        _: atom <- fill_zetas(rw, w);
        _: atom <- b_from_2592(rp, pk, 0, rb, b, 0, 32);
        _: atom <- hash_pk(rp, pk, rb, b);
        _: atom <- hash_mu(rb, b, rm, msg_n, msg, context);
        _: atom <- b_from_4627(rg, sig, 0, rb, b, 256, 64);
        outside_z: uint64 <- responses(rw, w, rg, sig, 0, 0);
        _: atom <- sample_in_ball(rw, w, rb, b);
        _: atom <- ntt(rw, w, @CC@);
        _: atom <- verify_rows(rw, w, rb, b, rp, pk, rg, sig);
        _: atom <- hash_commitment(rb, b, 320);
        differing: int64 <- differences(rb, b, 0, 0)
    produces
        pure verdict(outside_z == 0 and differing == 0)
    end
}

fn verdict(valid: boolean) -> @VERDICT@ {
    case valid of {
        true -> :pqc_mldsa_valid;
        false -> :pqc_mldsa_invalid
    }
}

// z from the signature, seven polynomials, with the count out of range for gamma1 - beta, then transformed.
fn responses(@W@, @SIG@, s: int64, count: uint64) -> uint64 {
    case s >= 7 of {
        true -> count;
        false -> responses(rw, w, rg, sig, s + 1, count + one_response(rw, w, rg, sig, s))
    }
}

fn one_response(@W@, @SIG@, s: int64) -> uint64 {
    sequence
        _: atom <- unpack20_sig(rw, w, 256 * s, rg, sig, 64 + 640 * s, 0);
        outside_here: uint64 <- count_outside(rw, w, 256 * s, 524168, 0, 0);
        _: atom <- ntt(rw, w, 256 * s)
    produces
        pure outside_here
    end
}

// The eight rows. A row is done in two functions because one would need nine parameters.
fn verify_rows(@W@, @B@, @PK@, @SIG@) -> atom {
    sequence
@ROWS@
    produces
        pure :pqc_done
    end
}

// w'approx for a row: InvNTT(A[row] NTT(z) - NTT(c) NTT(t1[row] 2^13)), at @ACC@.
fn approximate_row(@W@, @B@, @PK@, row: int64) -> atom {
    sequence
        _: atom <- zero(rw, w, @ACC@, @ACC@ + 256);
        _: atom <- row_terms(rw, w, rb, b, @ACC@, row, 0);
        _: atom <- unpack10_pk(rw, w, @T8@, rp, pk, 32 + 320 * row, 0);
        _: atom <- ntt(rw, w, @T8@);
        _: atom <- multiply_into(rw, w, @T8@, @CC@, 0);
        _: atom <- sub_into(rw, w, @ACC@, @T8@, 0);
        _: atom <- inv_ntt(rw, w, @ACC@)
    produces
        pure :pqc_done
    end
}

// w1' for a row: the row's hints are marked in the polynomial at @HH@, UseHint is applied to each coefficient,
// and the result is encoded at b[512 + 128 row ..].
fn hinted_row(@W@, @B@, @SIG@, row: int64) -> atom {
    sequence
        _: atom <- zero(rw, w, @HH@, @HH@ + 256);
        _: atom <- mark_hints(rw, w, rg, sig, first_hint(rg, sig, row), sig_byte(rg, sig, 4619 + row));
        _: atom <- use_hints(rw, w, 0);
        _: atom <- pack4_plain(rw, w, @ACC@, rb, b, 512 + 128 * row, 0)
    produces
        pure :pqc_done
    end
}

// Where a row's positions start: at the running count of the row before.
fn first_hint(@SIG@, row: int64) -> int64 {
    case row of {
        0 -> 0;
        r: int64 -> sig_byte(rg, sig, 4619 + r - 1)
    }
}

fn mark_hints(@W@, @SIG@, i: int64, stop: int64) -> atom {
    case i >= stop of {
        true -> :pqc_done;
        false -> mark_hints(rw, w, rg, sig, i + set(rw, w, @HH@ + sig_byte(rg, sig, 4544 + i), 1), stop)
    }
}

fn use_hints(@W@, j: int64) -> atom {
    case j >= 256 of {
        true -> :pqc_done;
        false -> use_hints(rw, w, j + set(rw, w, @ACC@ + j, use_hint(coef(rw, w, @HH@ + j), coef(rw, w, @ACC@ + j))))
    }
}

// UseHint (algorithm 40): r1 as it is, or moved up or down by one, mod 16, by the sign of r0. r0 is positive
// when, as a number mod q, it is between 1 and (q - 1) / 2.
fn use_hint(hint: uint64, r: uint64) -> uint64 {
    case hint of {
        0 -> high_bits(r);
        _: uint64 -> case low_bits(r) > 0 and low_bits(r) <= 4190208 of {
            true -> (high_bits(r) + 1) band 15;
            false -> (high_bits(r) + 15) band 15
        }
    }
}

// How many of the 64 bytes at b[256 ..] (the commitment hash from the signature) differ from those at
// b[320 ..] (the one computed).
fn differences(@B@, i: int64, count: int64) -> int64 {
    case i >= 64 of {
        true -> count;
        false -> differences(rb, b, i + 1, count + differs(byte_b(rb, b, 256 + i), byte_b(rb, b, 320 + i)))
    }
}

fn differs(x: uint8, y: uint8) -> int64 {
    case x == y of {
        true -> 0;
        false -> 1
    }
}
"""


def main():
    rows = lines(
        [line for r in range(8) for line in (f"        _: atom <- approximate_row(rw, w, rb, b, rp, pk, {r})", f"        _: atom <- hinted_row(rw, w, rb, b, rg, sig, {r})")]
    )
    responses = "\n".join(
        f"        _: atom <- c_times_secret(rw, w, rk, sk, {128 + 96 * i});\n        z{i}: uint64 <- masked_response(rw, w, rb, b, rg, sig, {i});" for i in range(7)
    )
    parts = [sub(HEADER), sub(ARITH), tables_fn(), sub(POLY), sub(SAMPLING), packing_and_copies(), flows(),
             sub(SIGN), sub(SIGN2.replace("@RESPONSES@", responses)), sub(VERIFY.replace("@ROWS@", rows))]
    out = ROOT / "lib" / "sig" / "pqc_mldsa87.silica"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(p.rstrip("\n") + "\n" for p in parts))
    print("wrote", out)


if __name__ == "__main__":
    main()
