#!/usr/bin/env python3
"""Print the lines a generated ACVP runner must print, from NIST's expected results in tests/acvp/vectors.

    python3 tests/acvp/expected.py acvp_aes
"""
import sys

sys.dont_write_bytecode = True
from silica_kit import vectors  # noqa: E402


def acvp_aes():
    ecb, gcm = vectors("aes_ecb"), vectors("aes_gcm")
    for c in ecb["aft"]:
        for k in range(0, len(c["ct"]), 32):
            print(f'ecb {c["id"]}.{k // 32} {c["ct"][k:k + 32]}')
    for c in ecb["mct"]:
        for k, r in enumerate(c["results"]):
            print(f'ecb_mct {k} {r["ct"]}')
    for c in gcm["encrypt"]:
        print(f'gcm_seal {c["id"]} {c["ct"]}  {c["tag"]}')
    for c in gcm["decrypt"]:
        print(f'gcm_open {c["id"]} ' + ("pqc_gcm_tag_mismatch" if c["fail"] else f'pqc_done {c["pt"]}'))


def acvp_hash():
    for name in ("sha384", "sha512"):
        v = vectors(name)
        for c in v["aft"]:
            print(f'{name} {c["id"]} {c["md"]}')
        for m in v["mct"]:
            for k, md in enumerate(m["results"]):
                print(f"{name}_mct {k} {md}")
        for c in vectors("hmac_" + name)["cases"]:
            print(f'hmac_{name} {c["id"]} {c["mac"]}')


def acvp_mlkem():
    v = vectors("mlkem1024")
    for c in v["keygen"]:
        print(f'mlkem_keygen {c["id"]} {c["ek"]} {c["dk"]}')
    for c in v["encap"]:
        print(f'mlkem_encap {c["id"]} pqc_done {c["c"]} {c["k"]}')
    for c in v["decap"]:
        print(f'mlkem_decap {c["id"]} pqc_done {c["k"]}')
    for c in v["ek_check"]:
        print(f'mlkem_ek_check {c["id"]} ' + ("pqc_done" if c["passed"] else "pqc_mlkem_bad_encapsulation_key") + "  ")
    for c in v["dk_check"]:
        print(f'mlkem_dk_check {c["id"]} ' + ("pqc_done" if c["passed"] else "pqc_mlkem_bad_decapsulation_key") + " ")


def acvp_mldsa():
    v = vectors("mldsa87")
    for c in v["keygen"]:
        print(f'mldsa_keygen {c["id"]} {c["pk"]} {c["sk"]}')
    for c in v["siggen"]:
        print(f'mldsa_siggen {c["id"]} pqc_done {c["signature"]}')
    for c in v["sigver"]:
        print(f'mldsa_sigver {c["id"]} ' + ("pqc_mldsa_valid" if c["passed"] else "pqc_mldsa_invalid"))


def acvp_lms():
    for c in vectors("lms")["cases"]:
        print(f'lms_sigver {c["id"]} ' + ("true" if c["passed"] else "false"))


TESTS = {"acvp_aes": acvp_aes, "acvp_hash": acvp_hash, "acvp_mlkem": acvp_mlkem, "acvp_mldsa": acvp_mldsa, "acvp_lms": acvp_lms}

if __name__ == "__main__":
    TESTS[sys.argv[1]]()
