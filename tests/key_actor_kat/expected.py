#!/usr/bin/env python3
"""Print the lines tests/key_actor_kat must print.

No request gives the extension a secret, so nothing the actors compute from their secrets can be worked out
here: the test starts from a random shared secret that the extension keeps under two handles, and shows that
the two chains of derivation from it agree. What is fixed is the answer to each request, the handle it names,
the length of what comes back, and the plaintext of each message opened. The known answers of HMAC, HKDF and
AES-256-GCM are checked in mac_kdf_kat, aes_gcm_kat and the acvp tests, where the bytes can be given.
"""


def pattern(n, m, a):
    return bytes((m * i + a) % 256 for i in range(n))


def sealed(length, count):
    return f"sealed {length + 16} bytes, nonce 12 bytes, count {count:08x}"


# A secret is used only for what it was made for (lib/actors/pqc_key_deriver.silica).
WRONG = "pqc_wrong_key_purpose"

LINES = [
    ("pqc_mlkem_keygen", "pqc_done", 1, 1568),
    ("pqc_mlkem_encaps", "pqc_done", 1, 1568),
    ("pqc_mlkem_decaps", "pqc_done", 2, 0),
    ("pqc_hkdf_extract_sha384", "pqc_done", 3, 0),
    ("pqc_hkdf_extract_sha384", "pqc_done", 4, 0),
    ("pqc_hkdf_expand_sha384", "pqc_done", 5, 0),
    ("pqc_hkdf_expand_sha384", "pqc_done", 6, 0),
    ("pqc_derive_mac_key_sha384", "pqc_done", 7, 0),
    ("pqc_derive_mac_key_sha384", "pqc_done", 8, 0),
    ("pqc_hmac_sha384", "pqc_done", 7, 48),
    ("pqc_hmac_verify_sha384", "pqc_done", 8, 0),
    ("pqc_hmac_verify_sha384", "pqc_hmac_tag_mismatch", 8, 0),
    ("pqc_derive_cipher_key_sha384", "pqc_done", 9, 0),
    ("pqc_derive_cipher_key_sha384", "pqc_done", 10, 0),
    ("pqc_aes256_gcm_seal", "pqc_done", 9, sealed(100, 0)),
    ("pqc_aes256_gcm_open", "pqc_done", 10, pattern(100, 7, 3)),
    ("pqc_aes256_gcm_open", "pqc_gcm_tag_mismatch", 10, b""),
    ("pqc_aes256_gcm_seal", "pqc_done", 9, sealed(100, 1)),
    ("pqc_aes256_gcm_seal", "pqc_unknown_key", 0, 0),
    ("pqc_aes256_gcm_seal", "pqc_seal_takes_no_nonce", 0, 0),
    ("pqc_aes256_gcm_open", "pqc_bad_nonce_length", 0, b""),
    ("pqc_aes256_gcm_open", "pqc_data_too_short", 0, b""),
    ("pqc_forget_key", "pqc_done", 9, 0),
    ("pqc_aes256_gcm_seal", "pqc_unknown_key", 0, 0),
    ("pqc_hkdf_expand_sha384", "pqc_hkdf_output_too_long", 0, 0),
    ("pqc_hkdf_expand_sha512", "pqc_bad_key_length", 0, 0),
    ("pqc_not_an_operation", "pqc_unknown_operation", 0, 0),
    ("pqc_keep_secret", "pqc_unknown_operation", 0, 0),
    ("pqc_cipher_keep_key", "pqc_unknown_operation", 0, 0),
    # The purposes. 30 is the request that once gave a program a cipher key: a tag from a PRK.
    ("pqc_hmac_sha384", WRONG, 0, 0),
    ("pqc_hmac_verify_sha384", WRONG, 0, 0),
    ("pqc_hmac_sha384", WRONG, 0, 0),
    ("pqc_hmac_sha384", WRONG, 0, 0),
    ("pqc_hkdf_expand_sha384", WRONG, 0, 0),
    ("pqc_hkdf_expand_sha384", WRONG, 0, 0),
    ("pqc_derive_cipher_key_sha384", WRONG, 0, 0),
    ("pqc_derive_mac_key_sha384", WRONG, 0, 0),
    ("pqc_hkdf_extract_sha384", WRONG, 0, 0),
    ("pqc_hkdf_extract_sha384", WRONG, 0, 0),
    ("pqc_hkdf_expand_sha384", "pqc_length_out_of_range", 0, 0),
    ("pqc_hkdf_expand_sha384", "pqc_done", 11, 0),
    ("pqc_hmac_sha512", "pqc_bad_key_length", 0, 0),
    ("pqc_hkdf_extract_sha384", "pqc_done", 12, 0),
    ("pqc_hkdf_extract_sha384", "pqc_done", 13, 0),
    ("pqc_derive_mac_key_sha384", "pqc_done", 14, 0),
    ("pqc_derive_mac_key_sha384", "pqc_done", 15, 0),
    ("pqc_hmac_sha384", "pqc_done", 14, 48),
    ("pqc_hmac_verify_sha384", "pqc_done", 15, 0),
    ("pqc_forget_key", "pqc_done", 7, 0),
    ("pqc_hmac_sha384", "pqc_unknown_key", 0, 0),
    ("pqc_hkdf_extract_sha512", "pqc_done", 16, 0),
    ("pqc_hkdf_extract_sha512", "pqc_done", 17, 0),
    ("pqc_derive_cipher_key_sha512", "pqc_done", 18, 0),
    ("pqc_derive_cipher_key_sha512", "pqc_done", 19, 0),
    ("pqc_aes256_gcm_seal", "pqc_done", 18, sealed(33, 0)),
    ("pqc_aes256_gcm_open", "pqc_done", 19, pattern(33, 7, 3)),
    ("pqc_derive_mac_key_sha512", "pqc_done", 20, 0),
    ("pqc_derive_mac_key_sha512", "pqc_done", 21, 0),
    ("pqc_hmac_sha512", "pqc_done", 20, 64),
    ("pqc_hmac_verify_sha512", "pqc_done", 21, 0),
    ("pqc_mlkem_decaps", "pqc_unknown_operation", 0, 0),
    ("pqc_cipher_keep_key", "pqc_unknown_operation", 0, 0),
    ("pqc_aes256_gcm_seal", "pqc_unknown_key", 0, 0),
    ("pqc_hmac_sha384", "pqc_unknown_key", 0, 0),
    ("pqc_hmac_sha384", "pqc_unknown_key", 0, 0),
    ("pqc_forget_key", "pqc_unknown_key", 0, 0),
]
assert len(LINES) == 66


def main():
    for number, (op, answer, key_id, data) in enumerate(LINES, start=1):
        shown = data.hex() if isinstance(data, bytes) else data if isinstance(data, str) else f"{data} bytes"
        print(f"{number} {op} {answer} key={key_id} {shown}")


if __name__ == "__main__":
    main()
