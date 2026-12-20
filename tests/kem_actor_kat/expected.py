#!/usr/bin/env python3
"""Print the lines tests/kem_actor_kat must print.

The key pair and the encapsulation come from the system's random source, so keys, ciphertexts and tags differ
on every run, and the test prints only their lengths. What is fixed is who answers, with which answer and which
handle, and the plaintext that comes out at the end, which must be the one that went in.
"""


def pattern(n, m, a):
    return bytes((m * i + a) % 256 for i in range(n))


LINES = [
    ("pqc_mlkem_keygen", "pqc_kem", "pqc_done", 1, "1568 bytes"),
    ("pqc_mlkem_encaps", "pqc_key_deriver", "pqc_done", 1, "1568 bytes"),
    ("pqc_mlkem_decaps", "pqc_key_deriver", "pqc_done", 2, "0 bytes"),
    ("pqc_hkdf_extract_sha384", "pqc_key_deriver", "pqc_done", 3, "0 bytes"),
    ("pqc_derive_mac_key_sha384", "pqc_key_deriver", "pqc_done", 4, "0 bytes"),
    ("pqc_hkdf_extract_sha384", "pqc_key_deriver", "pqc_done", 5, "0 bytes"),
    ("pqc_derive_mac_key_sha384", "pqc_key_deriver", "pqc_done", 6, "0 bytes"),
    ("pqc_hmac_sha384", "pqc_key_deriver", "pqc_done", 4, "48 bytes"),
    ("pqc_hmac_verify_sha384", "pqc_key_deriver", "pqc_done", 6, "0 bytes"),
    ("pqc_derive_cipher_key_sha384", "pqc_key_deriver", "pqc_done", 7, "0 bytes"),
    ("pqc_derive_cipher_key_sha384", "pqc_key_deriver", "pqc_done", 8, "0 bytes"),
    ("pqc_aes256_gcm_seal", "pqc_cipher", "pqc_done", 7, "116 bytes"),
    ("pqc_aes256_gcm_open", "pqc_cipher", "pqc_done", 8, pattern(100, 7, 3).hex()),
    ("pqc_mlkem_decaps", "pqc_kem", "pqc_bad_ciphertext_length", 0, "0 bytes"),
    ("pqc_mlkem_encaps", "pqc_kem", "pqc_bad_key_length", 0, "0 bytes"),
    ("pqc_mlkem_encaps", "pqc_kem", "pqc_mlkem_bad_encapsulation_key", 0, "0 bytes"),
    ("pqc_mlkem_decaps", "pqc_kem", "pqc_unknown_key", 0, "0 bytes"),
    ("pqc_mlkem_decaps", "pqc_key_deriver", "pqc_done", 9, "0 bytes"),
    ("pqc_hkdf_extract_sha384", "pqc_key_deriver", "pqc_done", 10, "0 bytes"),
    ("pqc_derive_mac_key_sha384", "pqc_key_deriver", "pqc_done", 11, "0 bytes"),
    ("pqc_hmac_verify_sha384", "pqc_key_deriver", "pqc_hmac_tag_mismatch", 11, "0 bytes"),
    ("pqc_forget_key", "pqc_kem", "pqc_done", 1, "0 bytes"),
    ("pqc_mlkem_decaps", "pqc_kem", "pqc_unknown_key", 0, "0 bytes"),
    ("pqc_not_an_operation", "pqc_kem", "pqc_unknown_operation", 0, "0 bytes"),
]


def main():
    for number, (op, who, answer, key_id, data) in enumerate(LINES, start=1):
        print(f"{number} {op} from {who}: {answer} key={key_id} {data}")


if __name__ == "__main__":
    main()
