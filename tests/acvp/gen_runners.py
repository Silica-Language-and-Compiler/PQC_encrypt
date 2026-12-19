#!/usr/bin/env python3
"""Write the Silica programs that run NIST's test vectors: tests/acvp_*/acvp_*_runner.silica.

The vectors are in tests/acvp/vectors, written by tools/fetch_acvp.py. A runner holds each case's inputs as hex
string literals and prints one line a case: its name and what the extension computed. tests/acvp/expected.py prints
the same lines from NIST's expected results, and `make` compares the two.

    python3 tests/acvp/gen_runners.py            every runner
    python3 tests/acvp/gen_runners.py acvp_aes   one
"""
import sys

sys.dont_write_bytecode = True
from silica_kit import alloc, buffer, vectors, write_test  # noqa: E402


CX = "rc: region(LC, normal), cx: buf(LC, normal, uint8, 288)"
KEY = "rk: region(LK, normal), key: buf(LK, normal, uint8, 32)"
BLOCKS = "rb: region(LB, normal), block: buf(LB, normal, uint8, 16), before: buf(LB, normal, uint8, 16)"


def acvp_aes():
    ecb, gcm = vectors("aes_ecb"), vectors("aes_gcm")
    body = "\n".join(buffer(s) for s in (32, 16, 12, "aad_n", "msg_n")) + f"""
// One block: AES-256 of pt under key.
fn ecb(id: string, key_hex: string, pt_hex: string) -> atom {{
    sequence proc[mem(normal)]
{alloc("LC", "rc", "cx", 288)}{alloc("LK", "rk", "key", 32)}{alloc("LB", "rb", "block", 16)}        _: atom <- load_32(rk, key, key_hex, 32, 0);
        _: atom <- load_16(rb, block, pt_hex, 16, 0);
        _: atom <- pqc_aes256_gcm@block_key(rc, cx, rk, key);
        _: atom <- pqc_aes256_gcm@block_encrypt(rc, cx, rb, block);
        _: atom <- pqc_aes256_gcm@block_wipe(rc, cx);
        _: atom <- line("ecb", id);
        _: atom <- show_16(rb, block, 16, 0);
        _: atom <- end_line()
    produces
        pure :pqc_done
    end
}}

// The Monte Carlo test for a 256-bit key: 100 rounds, each of 1000 encryptions that feed one another, and then
// a new key: the old one xor the last two ciphertexts. A line is the last ciphertext of a round.
fn ecb_mct(key_hex: string, pt_hex: string) -> atom {{
    sequence proc[mem(normal)]
{alloc("LC", "rc", "cx", 288)}{alloc("LK", "rk", "key", 32)}{alloc("LB", "rb", "block", 16)}        before: buf(LB, normal, uint8, 16) <- alloc_buf(rb, 16);
        _: atom <- load_32(rk, key, key_hex, 32, 0);
        _: atom <- load_16(rb, block, pt_hex, 16, 0)
    produces
        pure mct_rounds(rc, cx, rk, key, rb, block, before, 0)
    end
}}

fn mct_rounds({CX}, {KEY}, {BLOCKS}, round: int64) -> atom {{
    case round >= 100 of {{
        true -> :pqc_done;
        false -> mct_rounds(rc, cx, rk, key, rb, block, before, round + mct_round(rc, cx, rk, key, rb, block, before, round))
    }}
}}

fn mct_round({CX}, {KEY}, {BLOCKS}, round: int64) -> int64 {{
    sequence proc[device_io]
        _: atom <- pqc_aes256_gcm@block_key(rc, cx, rk, key);
        _: atom <- mct_encryptions(rc, cx, rb, block, before, 1000);
        print("ecb_mct ");
        _: atom <- print_int64(round);
        print(" ");
        _: atom <- show_16(rb, block, 16, 0);
        println("");
        _: atom <- mct_new_key(rk, key, rb, block, before, 0)
    produces
        pure 1
    end
}}

fn mct_encryptions({CX}, {BLOCKS}, left: int64) -> atom {{
    case left of {{
        0 -> :pqc_done;
        n: int64 -> mct_encryptions(rc, cx, rb, block, before, n - mct_encryption(rc, cx, rb, block, before))
    }}
}}

fn mct_encryption({CX}, {BLOCKS}) -> int64 {{
    sequence
        _: atom <- copy_block(rb, block, before, 0);
        _: atom <- pqc_aes256_gcm@block_encrypt(rc, cx, rb, block)
    produces
        pure 1
    end
}}

fn copy_block(r: region(L, normal), from: buf(L, normal, uint8, 16), to: buf(L, normal, uint8, 16), i: int64) -> atom {{
    case i >= 16 of {{
        true -> :pqc_done;
        false -> copy_block(r, from, to, i + put_16(r, to, i, get_16(r, from, i)))
    }}
}}

fn mct_new_key({KEY}, {BLOCKS}, i: int64) -> atom {{
    case i >= 16 of {{
        true -> :pqc_done;
        false -> mct_new_key(rk, key, rb, block, before, i + mct_key_bytes(rk, key, rb, block, before, i))
    }}
}}

fn mct_key_bytes({KEY}, {BLOCKS}, i: int64) -> int64 {{
    sequence
        _: int64 <- put_32(rk, key, i, xor(get_32(rk, key, i), get_16(rb, before, i)));
        _: int64 <- put_32(rk, key, 16 + i, xor(get_32(rk, key, 16 + i), get_16(rb, block, i)))
    produces
        pure 1
    end
}}

fn xor(a: int64, b: int64) -> int64 {{
    wide_a: uint64 <- pqc_numbers@u64_of(a);
    wide_b: uint64 <- pqc_numbers@u64_of(b);
    pqc_numbers@int_of_u64(wide_a bxor wide_b)
}}

// AES-256-GCM encryption: the ciphertext and the tag.
fn gcm_seal(id: string, key_hex: string, iv_hex: string, aad_hex: string, pt_hex: string) -> atom {{
    sequence proc[mem(normal)]
{GCM_SETUP}        _: atom <- load_msg(rm, msg_n, msg, pt_hex, msg_n, 0);
        _: atom <- pqc_aes256_gcm@start(rc, cx, gx, rk, key, rn, nonce);
        _: atom <- pqc_aes256_gcm@aad(rc, cx, gx, ra, aad_n, aad);
        _: atom <- pqc_aes256_gcm@seal(rc, cx, gx, rm, msg_n, msg, rt, tag);
        _: atom <- pqc_aes256_gcm@wipe(rc, cx, gx);
        _: atom <- line("gcm_seal", id);
        _: atom <- show_msg(rm, msg_n, msg, msg_n, 0);
        _: atom <- line("", "");
        _: atom <- show_16(rt, tag, 16, 0);
        _: atom <- end_line()
    produces
        pure :pqc_done
    end
}}

// AES-256-GCM decryption: the answer, and the plaintext when the tag is right.
fn gcm_open(id: string, key_hex: string, iv_hex: string, aad_hex: string, pt_hex: string, tag_hex: string) -> atom {{
    sequence proc[mem(normal)]
{GCM_SETUP}        _: atom <- load_msg(rm, msg_n, msg, pt_hex, msg_n, 0);
        _: atom <- load_16(rt, tag, tag_hex, 16, 0);
        _: atom <- pqc_aes256_gcm@start(rc, cx, gx, rk, key, rn, nonce);
        _: atom <- pqc_aes256_gcm@aad(rc, cx, gx, ra, aad_n, aad);
        answer: :pqc_done | :pqc_gcm_tag_mismatch | :pqc_gcm_message_too_long <- pqc_aes256_gcm@open(rc, cx, gx, rm, msg_n, msg, rt, tag);
        _: atom <- pqc_aes256_gcm@wipe(rc, cx, gx);
        _: atom <- line("gcm_open", id);
        _: atom <- opened(answer, rm, msg_n, msg);
        _: atom <- end_line()
    produces
        pure :pqc_done
    end
}}

fn opened(answer: :pqc_done | :pqc_gcm_tag_mismatch | :pqc_gcm_message_too_long, rm: region(LM, normal), msg_n: int64, msg: buf(LM, normal, uint8, msg_n)) -> atom {{
    case answer of {{
        :pqc_done -> {{
            sequence proc[device_io]
                print("pqc_done ");
                _: atom <- show_msg(rm, msg_n, msg, msg_n, 0)
            produces
                pure :pqc_done
            end
        }};
        :pqc_gcm_tag_mismatch -> {{
            sequence proc[device_io]
                print("pqc_gcm_tag_mismatch")
            produces
                pure :pqc_done
            end
        }};
        :pqc_gcm_message_too_long -> {{
            sequence proc[device_io]
                print("pqc_gcm_message_too_long")
            produces
                pure :pqc_done
            end
        }}
    }}
}}
"""
    # A message of several blocks is several single blocks in ECB mode: block k of case 7 is case 7.k here.
    calls = [f'ecb("{c["id"]}.{k // 32}", "{c["key"]}", "{c["pt"][k:k + 32]}")' for c in ecb["aft"] for k in range(0, len(c["pt"]), 32)]
    calls += [f'ecb_mct("{c["key"]}", "{c["pt"]}")' for c in ecb["mct"]]
    calls += [f'gcm_seal("{c["id"]}", "{c["key"]}", "{c["iv"]}", "{c["aad"]}", "{c["pt"]}")' for c in gcm["encrypt"]]
    calls += [f'gcm_open("{c["id"]}", "{c["key"]}", "{c["iv"]}", "{c["aad"]}", "{c["ct"]}", "{c["tag"]}")' for c in gcm["decrypt"]]
    return write_test("acvp_aes", "NIST's test vectors for AES-256: single blocks and the Monte Carlo test (ACVP), and AES-256-GCM (CAVP).",
                      ["pqc_aes256_gcm"], ["../../lib/cipher/pqc_aes256_gcm.silica"], body, calls)


GCM_SETUP = (alloc("LC", "rc", "cx", 288) + "        gx: buf(LC, normal, uint64, 10) <- alloc_buf(rc, 10);\n" + alloc("LK", "rk", "key", 32)
             + alloc("LN", "rn", "nonce", 12) + "        aad_n: int64 <- length_bytes(aad_hex) / 2;\n" + alloc("LA", "ra", "aad", "aad_n")
             + "        msg_n: int64 <- length_bytes(pt_hex) / 2;\n" + alloc("LM", "rm", "msg", "msg_n") + alloc("LT", "rt", "tag", 16)
             + "        _: atom <- load_32(rk, key, key_hex, 32, 0);\n        _: atom <- load_12(rn, nonce, iv_hex, 12, 0);\n"
             + "        _: atom <- load_aad(ra, aad_n, aad, aad_hex, aad_n, 0);\n")

def monte_carlo(name, digest, seed_bytes, version):
    """The Monte Carlo test of one hash. t holds the last three digests; each step hashes a message made from them.

    In the standard form the message is the three digests. In the alternate form it is the three cut or padded with
    zeros to the length of the first seed, and in the first round the three start as that seed, so the first three
    messages are the seed itself: one hash gives all three digests, and 997 steps remain.
    """
    alternate = version == "alternate"
    msg_n = seed_bytes if alternate else 3 * digest
    copied = min(msg_n, 3 * digest)
    MSG = "rm: region(LM, normal), msg_n: int64, msg: buf(LM, normal, uint8, msg_n)"
    T = f"rt: region(LT, normal), t: buf(LT, normal, uint8, {3 * digest})"
    OUT = f"ro: region(LO, normal), out: buf(LO, normal, uint8, {digest})"
    ALL, ARGS = f"{MSG}, {T}, {OUT}", "rm, msg_n, msg, rt, t, ro, out"
    if alternate:
        first = f"""        _: atom <- load_msg(rm, msg_n, msg, seed_hex, msg_n, 0);
        _: atom <- pqc_sha512@{name}(rm, msg_n, msg, 0, msg_n, ro, out);
        _: atom <- {name}_clear(rm, msg_n, msg, 0);
"""
    else:
        first = f"        _: atom <- load_{digest}(ro, out, seed_hex, {digest}, 0);\n"
    return f"""
// The Monte Carlo test of {name} ({version} form): 100 rounds of 1000 hashes. A line is the last digest of a round.
fn {name}_mct(seed_hex: string) -> atom {{
    sequence proc[mem(normal)]
        msg_n: int64 <- {msg_n};
{alloc("LM", "rm", "msg", "msg_n")}{alloc("LT", "rt", "t", 3 * digest)}{alloc("LO", "ro", "out", digest)}{first}        _: atom <- {name}_three(rt, t, ro, out, 0)
    produces
        pure {name}_rounds({ARGS}, 0)
    end
}}

fn {name}_rounds({ALL}, round: int64) -> atom {{
    case round >= 100 of {{
        true -> :pqc_done;
        false -> {name}_rounds({ARGS}, round + {name}_round({ARGS}, round))
    }}
}}

fn {name}_round({ALL}, round: int64) -> int64 {{
    sequence proc[device_io]
        _: atom <- {name}_steps({ARGS}, {name}_count(round));
        print("{name}_mct ");
        _: atom <- print_int64(round);
        print(" ");
        _: atom <- show_{digest}(ro, out, {digest}, 0);
        println("");
        _: atom <- {name}_three(rt, t, ro, out, 0)
    produces
        pure 1
    end
}}

fn {name}_count(round: int64) -> int64 {{
    case round of {{
        0 -> {997 if alternate else 1000};
        _: int64 -> 1000
    }}
}}

fn {name}_steps({ALL}, left: int64) -> atom {{
    case left of {{
        0 -> :pqc_done;
        n: int64 -> {name}_steps({ARGS}, n - {name}_step({ARGS}))
    }}
}}

fn {name}_step({ALL}) -> int64 {{
    sequence
        _: atom <- {name}_message(rm, msg_n, msg, rt, t, 0);
        _: atom <- pqc_sha512@{name}(rm, msg_n, msg, 0, msg_n, ro, out);
        _: atom <- {name}_shift(rt, t, 0);
        _: atom <- {name}_last(rt, t, ro, out, 0)
    produces
        pure 1
    end
}}

// msg = the first {copied} bytes of t; what is left of msg stays zero.
fn {name}_message({MSG}, {T}, i: int64) -> atom {{
    case i >= {copied} of {{
        true -> :pqc_done;
        false -> {name}_message(rm, msg_n, msg, rt, t, i + put_msg(rm, msg_n, msg, i, get_{3 * digest}(rt, t, i)))
    }}
}}

fn {name}_clear({MSG}, i: int64) -> atom {{
    case i >= msg_n of {{
        true -> :pqc_done;
        false -> {name}_clear(rm, msg_n, msg, i + put_msg(rm, msg_n, msg, i, 0))
    }}
}}

// The second and third digests of t become its first and second.
fn {name}_shift({T}, i: int64) -> atom {{
    case i >= {2 * digest} of {{
        true -> :pqc_done;
        false -> {name}_shift(rt, t, i + put_{3 * digest}(rt, t, i, get_{3 * digest}(rt, t, i + {digest})))
    }}
}}

// out becomes the third digest of t.
fn {name}_last({T}, {OUT}, i: int64) -> atom {{
    case i >= {digest} of {{
        true -> :pqc_done;
        false -> {name}_last(rt, t, ro, out, i + put_{3 * digest}(rt, t, {2 * digest} + i, get_{digest}(ro, out, i)))
    }}
}}

// out becomes all three digests of t.
fn {name}_three({T}, {OUT}, i: int64) -> atom {{
    case i >= {digest} of {{
        true -> :pqc_done;
        false -> {name}_three(rt, t, ro, out, i + {name}_three_bytes(rt, t, i, get_{digest}(ro, out, i)))
    }}
}}

fn {name}_three_bytes({T}, i: int64, v: int64) -> int64 {{
    sequence
        _: int64 <- put_{3 * digest}(rt, t, i, v);
        _: int64 <- put_{3 * digest}(rt, t, {digest} + i, v);
        _: int64 <- put_{3 * digest}(rt, t, {2 * digest} + i, v)
    produces
        pure 1
    end
}}
"""


def acvp_hash():
    body = "\n".join(buffer(s) for s in (48, 64, 144, 192, "msg_n", "key_n"))
    calls = []
    for name, digest in (("sha384", 48), ("sha512", 64)):
        v = vectors(name)
        body += f"""
// {name} of a message.
fn {name}(id: string, msg_hex: string) -> atom {{
    sequence proc[mem(normal)]
        msg_n: int64 <- length_bytes(msg_hex) / 2;
{alloc("LM", "rm", "msg", "msg_n")}{alloc("LO", "ro", "out", digest)}        _: atom <- load_msg(rm, msg_n, msg, msg_hex, msg_n, 0);
        _: atom <- pqc_sha512@{name}(rm, msg_n, msg, 0, msg_n, ro, out);
        _: atom <- line("{name}", id);
        _: atom <- show_{digest}(ro, out, {digest}, 0);
        _: atom <- end_line()
    produces
        pure :pqc_done
    end
}}

// HMAC with {name}: the first mac_n bytes of the tag, which is how NIST's cases give it.
fn hmac_{name}(id: string, key_hex: string, msg_hex: string, mac_n: int64) -> atom {{
    sequence proc[mem(normal)]
        key_n: int64 <- length_bytes(key_hex) / 2;
{alloc("LK", "rk", "key", "key_n")}        msg_n: int64 <- length_bytes(msg_hex) / 2;
{alloc("LM", "rm", "msg", "msg_n")}{alloc("LO", "ro", "out", digest)}        _: atom <- load_key(rk, key_n, key, key_hex, key_n, 0);
        _: atom <- load_msg(rm, msg_n, msg, msg_hex, msg_n, 0);
        _: atom <- pqc_hmac@hmac_{name}(rk, key_n, key, rm, msg_n, msg, ro, out);
        _: atom <- line("hmac_{name}", id);
        _: atom <- show_{digest}(ro, out, mac_n, 0);
        _: atom <- end_line()
    produces
        pure :pqc_done
    end
}}
"""
        for m in v["mct"]:
            body += monte_carlo(name, digest, len(m["seed"]) // 2, m["version"])
        calls += [f'{name}("{c["id"]}", "{c["msg"]}")' for c in v["aft"]]
        calls += [f'{name}_mct("{m["seed"]}")' for m in v["mct"]]
        calls += [f'hmac_{name}("{c["id"]}", "{c["key"]}", "{c["msg"]}", {len(c["mac"]) // 2})' for c in vectors("hmac_" + name)["cases"]]
    return write_test("acvp_hash", "NIST's ACVP test vectors for SHA-384 and SHA-512 (messages and the Monte Carlo test) and for HMAC with each.",
                      ["pqc_sha512", "pqc_hmac"], ["../../lib/hash/pqc_sha512.silica", "../../lib/mac/pqc_hmac.silica"], body, calls)


ANSWER = """
fn answer_is(answer: atom) -> atom {
    sequence proc[device_io]
        print(atom_name(answer))
    produces
        pure :pqc_done
    end
}

fn space() -> atom {
    sequence proc[device_io]
        print(" ")
    produces
        pure :pqc_done
    end
}
"""


def acvp_mlkem():
    v = vectors("mlkem1024")
    body = "\n".join(buffer(s) for s in (64, 32, 1568, 3168)) + ANSWER + f"""
// ML-KEM.KeyGen_internal(d, z): the encapsulation key and the decapsulation key.
fn keygen(id: string, seed_hex: string) -> atom {{
    sequence proc[mem(normal)]
{alloc("LD", "rd", "seed", 64)}{alloc("LE", "re", "ek", 1568)}{alloc("LK", "rk", "dk", 3168)}        _: atom <- load_64(rd, seed, seed_hex, 64, 0);
        _: atom <- pqc_mlkem1024@keygen_from_seed(rd, seed, re, ek, rk, dk);
        _: atom <- line("mlkem_keygen", id);
        _: atom <- show_1568(re, ek, 1568, 0);
        _: atom <- space();
        _: atom <- show_3168(rk, dk, 3168, 0);
        _: atom <- end_line()
    produces
        pure :pqc_done
    end
}}

// ML-KEM.Encaps_internal(ek, m): the answer, the ciphertext and the shared secret. For a key that fails the
// check of FIPS 203 section 7.2 the answer says so and both are left zero.
fn encap(what: string, id: string, ek_hex: string, m_hex: string, shown: int64) -> atom {{
    sequence proc[mem(normal)]
{alloc("LE", "re", "ek", 1568)}{alloc("LM", "rm", "m", 32)}{alloc("LX", "rx", "ct", 1568)}{alloc("LS", "rs", "ss", 32)}        _: atom <- load_1568(re, ek, ek_hex, 1568, 0);
        _: atom <- load_32(rm, m, m_hex, length_bytes(m_hex) / 2, 0);
        answer: :pqc_done | :pqc_mlkem_bad_encapsulation_key <- pqc_mlkem1024@encaps_from_seed(re, ek, rm, m, rx, ct, rs, ss);
        _: atom <- line(what, id);
        _: atom <- answer_is(answer);
        _: atom <- space();
        _: atom <- show_1568(rx, ct, 1568 * shown, 0);
        _: atom <- space();
        _: atom <- show_32(rs, ss, 32 * shown, 0);
        _: atom <- end_line()
    produces
        pure :pqc_done
    end
}}

// ML-KEM.Decaps(dk, c): the answer and the shared secret. For a key that fails the check of section 7.3 the
// answer says so.
fn decap(what: string, id: string, dk_hex: string, c_hex: string, shown: int64) -> atom {{
    sequence proc[mem(normal)]
{alloc("LK", "rk", "dk", 3168)}{alloc("LX", "rx", "ct", 1568)}{alloc("LS", "rs", "ss", 32)}        _: atom <- load_3168(rk, dk, dk_hex, 3168, 0);
        _: atom <- load_1568(rx, ct, c_hex, length_bytes(c_hex) / 2, 0);
        answer: :pqc_done | :pqc_mlkem_bad_decapsulation_key <- pqc_mlkem1024@decaps(rk, dk, rx, ct, rs, ss);
        _: atom <- line(what, id);
        _: atom <- answer_is(answer);
        _: atom <- space();
        _: atom <- show_32(rs, ss, 32 * shown, 0);
        _: atom <- end_line()
    produces
        pure :pqc_done
    end
}}
"""
    calls = [f'keygen("{c["id"]}", "{c["d"]}{c["z"]}")' for c in v["keygen"]]
    calls += [f'encap("mlkem_encap", "{c["id"]}", "{c["ek"]}", "{c["m"]}", 1)' for c in v["encap"]]
    calls += [f'decap("mlkem_decap", "{c["id"]}", "{c["dk"]}", "{c["c"]}", 1)' for c in v["decap"]]
    # The key checks are the first step of encapsulation and decapsulation: a zero message or ciphertext is enough.
    calls += [f'encap("mlkem_ek_check", "{c["id"]}", "{c["ek"]}", "", 0)' for c in v["ek_check"]]
    calls += [f'decap("mlkem_dk_check", "{c["id"]}", "{c["dk"]}", "", 0)' for c in v["dk_check"]]
    return write_test("acvp_mlkem", "NIST's ACVP test vectors for ML-KEM-1024: key generation, encapsulation, decapsulation and the two key checks.",
                      ["pqc_mlkem1024"], ["../../lib/hash/pqc_keccak.silica", "../../lib/kem/pqc_mlkem1024.silica"], body, calls, per=10)


def acvp_mldsa():
    v = vectors("mldsa87")
    body = "\n".join(buffer(s) for s in (32, 2592, 4896, 4627, "msg_n")) + ANSWER + f"""
// The bytes a hex string spells, as a string: the context of a signature is one.
fn bytes_from_hex(text: string) -> string {{
    sequence proc[mem(normal), transport]
        none: List[int64, mem(normal)] <- empty[int64, mem(normal)]();
        out: string <- bytes_of(hex_list(text, length_bytes(text) / 2, none))
    produces
        pure out
    end
}}

fn hex_list(text: string, left: int64, after: List[int64, mem(normal)]) -> List[int64, mem(normal)] {{
    case left of {{
        0 -> after;
        n: int64 -> hex_list(text, n - 1, with_byte(hex_at(text, n - 1), after))
    }}
}}

fn with_byte(v: int64, after: List[int64, mem(normal)]) -> List[int64, mem(normal)] {{
    sequence proc[mem(normal)]
        longer: List[int64, mem(normal)] <- prepend[int64, mem(normal)](v, after)
    produces
        pure longer
    end
}}

// ML-DSA.KeyGen_internal(seed): the public key and the private key.
fn keygen(id: string, seed_hex: string) -> atom {{
    sequence proc[mem(normal)]
{alloc("LD", "rd", "seed", 32)}{alloc("LP", "rp", "pk", 2592)}{alloc("LK", "rk", "sk", 4896)}        _: atom <- load_32(rd, seed, seed_hex, 32, 0);
        _: atom <- pqc_mldsa87@keygen_from_seed(rd, seed, rp, pk, rk, sk);
        _: atom <- line("mldsa_keygen", id);
        _: atom <- show_2592(rp, pk, 2592, 0);
        _: atom <- space();
        _: atom <- show_4896(rk, sk, 4896, 0);
        _: atom <- end_line()
    produces
        pure :pqc_done
    end
}}

// ML-DSA.Sign, deterministic, with a context: the signature.
fn siggen(id: string, sk_hex: string, msg_hex: string, context_hex: string) -> atom {{
    sequence proc[mem(normal)]
{alloc("LK", "rk", "sk", 4896)}        msg_n: int64 <- length_bytes(msg_hex) / 2;
{alloc("LM", "rm", "msg", "msg_n")}{alloc("LG", "rg", "sig", 4627)}        _: atom <- load_4896(rk, sk, sk_hex, 4896, 0);
        _: atom <- load_msg(rm, msg_n, msg, msg_hex, msg_n, 0);
        answer: :pqc_done | :pqc_mldsa_context_too_long <- pqc_mldsa87@sign_deterministic(rk, sk, rm, msg_n, msg, bytes_from_hex(context_hex), rg, sig);
        _: atom <- line("mldsa_siggen", id);
        _: atom <- answer_is(answer);
        _: atom <- space();
        _: atom <- show_4627(rg, sig, 4627, 0);
        _: atom <- end_line()
    produces
        pure :pqc_done
    end
}}

// ML-DSA.Verify with a context: the verdict.
fn sigver(id: string, pk_hex: string, msg_hex: string, context_hex: string, sig_hex: string) -> atom {{
    sequence proc[mem(normal)]
{alloc("LP", "rp", "pk", 2592)}        msg_n: int64 <- length_bytes(msg_hex) / 2;
{alloc("LM", "rm", "msg", "msg_n")}{alloc("LG", "rg", "sig", 4627)}        _: atom <- load_2592(rp, pk, pk_hex, 2592, 0);
        _: atom <- load_msg(rm, msg_n, msg, msg_hex, msg_n, 0);
        _: atom <- load_4627(rg, sig, sig_hex, 4627, 0);
        answer: :pqc_mldsa_valid | :pqc_mldsa_invalid <- pqc_mldsa87@verify(rp, pk, rm, msg_n, msg, bytes_from_hex(context_hex), rg, sig);
        _: atom <- line("mldsa_sigver", id);
        _: atom <- answer_is(answer);
        _: atom <- end_line()
    produces
        pure :pqc_done
    end
}}
"""
    calls = [f'keygen("{c["id"]}", "{c["seed"]}")' for c in v["keygen"]]
    calls += [f'siggen("{c["id"]}", "{c["sk"]}", "{c["message"]}", "{c["context"]}")' for c in v["siggen"]]
    calls += [f'sigver("{c["id"]}", "{c["pk"]}", "{c["message"]}", "{c["context"]}", "{c["signature"]}")' for c in v["sigver"]]
    return write_test("acvp_mldsa", "NIST's ACVP test vectors for ML-DSA-87: key generation, deterministic signing and verification, with contexts.",
                      ["pqc_mldsa87"], ["../../lib/hash/pqc_keccak.silica", "../../lib/sig/pqc_mldsa87.silica"], body, calls, per=10)


def acvp_lms():
    v = vectors("lms")
    body = "\n".join(buffer(s) for s in (52, "sig_n", "msg_n")) + f"""
// Verification of an LMS signature. NIST's cases are single LMS trees; pqc_lms takes HSS keys and signatures, so
// each case is given as the HSS form of one level: the key after the level count 1, and the signature after the
// count 0 of signed public keys (RFC 8554, section 6).
fn sigver(id: string, pub_hex: string, msg_hex: string, sig_hex: string) -> atom {{
    sequence proc[mem(normal)]
{alloc("LP", "rp", "pub", 52)}        sig_n: int64 <- length_bytes(sig_hex) / 2;
{alloc("LS", "rs", "sig", "sig_n")}        msg_n: int64 <- length_bytes(msg_hex) / 2;
{alloc("LM", "rm", "msg", "msg_n")}        _: atom <- load_52(rp, pub, pub_hex, 52, 0);
        _: atom <- load_sig(rs, sig_n, sig, sig_hex, sig_n, 0);
        _: atom <- load_msg(rm, msg_n, msg, msg_hex, msg_n, 0);
        _: atom <- line("lms_sigver", id);
        _: atom <- verdict(pqc_lms@verify_n24(rp, pub, rs, sig_n, sig, rm, msg_n, msg));
        _: atom <- end_line()
    produces
        pure :pqc_done
    end
}}

fn verdict(ok: boolean) -> atom {{
    sequence proc[device_io]
        _: atom <- print_boolean(ok)
    produces
        pure :pqc_done
    end
}}
"""
    calls = [f'sigver("{c["id"]}", "00000001{c["pub"]}", "{c["message"]}", "00000000{c["signature"]}")' for c in v["cases"]]
    return write_test("acvp_lms", "NIST's ACVP test vectors for LMS signature verification (SHA-256/192).",
                      ["pqc_lms"], ["../../lib/hash/pqc_sha256.silica", "../../lib/sig/pqc_lms.silica"], body, calls, per=10)


RUNNERS = {"acvp_aes": acvp_aes, "acvp_hash": acvp_hash, "acvp_mlkem": acvp_mlkem, "acvp_mldsa": acvp_mldsa, "acvp_lms": acvp_lms}



def main():
    for name in sys.argv[1:] or RUNNERS:
        print(f"{name}: {RUNNERS[name]()} cases")


if __name__ == "__main__":
    main()
