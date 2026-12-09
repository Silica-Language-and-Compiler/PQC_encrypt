#!/usr/bin/env python3
"""Print the lines tests/key_actor_kat must print.

The keys never leave the actors, so they are worked out here: HKDF from RFC 5869 with Python's hmac module,
and AES-256-GCM from the reference in tests/aes_gcm_kat/expected.py.
"""
import hashlib
import hmac
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("aes_ref", Path(__file__).resolve().parent.parent / "aes_gcm_kat" / "expected.py")
aes = importlib.util.module_from_spec(spec)
spec.loader.exec_module(aes)


def pattern(n, m, a):
    return bytes((m * i + a) % 256 for i in range(n))


def extract(name, salt, ikm):
    return hmac.new(salt or bytes(hashlib.new(name).digest_size), ikm, name).digest()


def expand(name, prk, info, length):
    okm, block, i = b"", b"", 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([i]), name).digest()
        okm += block
        i += 1
    return okm[:length]


def sealed(key, nonce, aad, plaintext):
    ciphertext, tag = aes.seal(key, nonce, aad, plaintext)
    return ciphertext + tag


def main():
    secret, salt, nonce = pattern(22, 3, 9), pattern(13, 11, 2), pattern(12, 9, 7)
    prk384 = extract("sha384", salt, secret)
    okm = expand("sha384", prk384, pattern(10, 13, 4), 48)
    tag = hmac.new(okm, pattern(50, 7, 3), "sha384").digest()
    key4 = expand("sha384", prk384, pattern(12, 13, 4), 32)
    box = sealed(key4, nonce, pattern(20, 11, 2), pattern(100, 7, 3))
    prk512 = extract("sha512", salt, secret)
    key6 = expand("sha512", prk512, pattern(12, 13, 4), 32)
    lines = [
        ("pqc_keep_secret", "pqc_done", 1, b""),
        ("pqc_hkdf_extract_sha384", "pqc_done", 2, b""),
        ("pqc_hkdf_expand_sha384", "pqc_done", 3, b""),
        ("pqc_hmac_sha384", "pqc_done", 3, tag),
        ("pqc_hmac_verify_sha384", "pqc_done", 3, b""),
        ("pqc_hmac_verify_sha384", "pqc_hmac_tag_mismatch", 3, b""),
        ("pqc_derive_cipher_key_sha384", "pqc_done", 4, b""),
        ("pqc_aes256_gcm_seal", "pqc_done", 4, box),
        ("pqc_aes256_gcm_open", "pqc_done", 4, pattern(100, 7, 3)),
        ("pqc_aes256_gcm_open", "pqc_gcm_tag_mismatch", 4, b""),
        ("pqc_aes256_gcm_seal", "pqc_unknown_key", 0, b""),
        ("pqc_aes256_gcm_seal", "pqc_bad_nonce_length", 0, b""),
        ("pqc_aes256_gcm_open", "pqc_data_too_short", 0, b""),
        ("pqc_forget_key", "pqc_done", 4, b""),
        ("pqc_aes256_gcm_seal", "pqc_unknown_key", 0, b""),
        ("pqc_hkdf_expand_sha384", "pqc_hkdf_output_too_long", 0, b""),
        ("pqc_hkdf_expand_sha384", "pqc_bad_key_length", 0, b""),
        ("pqc_not_an_operation", "pqc_unknown_operation", 0, b""),
        ("pqc_forget_key", "pqc_done", 3, b""),
        ("pqc_hmac_sha384", "pqc_unknown_key", 0, b""),
        ("pqc_hkdf_extract_sha512", "pqc_done", 5, b""),
        ("pqc_derive_cipher_key_sha512", "pqc_done", 6, b""),
        ("pqc_aes256_gcm_seal", "pqc_done", 6, sealed(key6, nonce, b"", pattern(33, 7, 3))),
        ("pqc_cipher_keep_key", "pqc_done", -1, b""),
        ("pqc_aes256_gcm_seal", "pqc_done", -1, sealed(pattern(32, 5, 1), nonce, pattern(7, 11, 2), pattern(33, 7, 3))),
    ]
    for number, (op, answer, key_id, data) in enumerate(lines, start=1):
        print(f"{number} {op} {answer} key={key_id} {data.hex()}")


if __name__ == "__main__":
    main()
