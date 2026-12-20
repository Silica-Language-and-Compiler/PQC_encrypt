#!/usr/bin/env python3
"""Print the lines tests/key_store_kat must print: its first run on a new store, its second run on the store the
first left, its third run on the store the second left (empty) with a platform that does not destroy a KEK, and its
fourth run on the store the third left (key_store_kat_runner.silica says what each request shows)."""

FIRST = [
    (1, "pqc_session_identity", "pqc_unknown_key", 0, 0),
    (2, "pqc_session_new_identity", "pqc_done", 1, 1568),
    (3, "pqc_session_new_identity", "pqc_done", 2, 1568),
    (4, "pqc_session_new_identity", "pqc_done", 3, 1568),
    (5, "pqc_forget_key", "pqc_done", 1, 0),
    (6, "pqc_session_identity", "pqc_unknown_key", 0, 0),
    (7, "pqc_session_identity", "pqc_done", 2, 1568),
    (8, "pqc_handshake_start_kk", "pqc_done", "2^32 or more", 3152),
    (9, "pqc_mldsa_keygen", "pqc_done", 1, 2592),
    (10, "pqc_mldsa_keygen", "pqc_done", 2, 2592),
    (11, "pqc_forget_key", "pqc_done", 1, 0),
    (12, "pqc_mldsa_sign", "pqc_done", 2, 4627),
    (13, "pqc_mldsa_sign", "pqc_unknown_key", 0, 0),
]
SECOND = [
    (1, "pqc_session_identity", "pqc_done", 2, 1568),
    (102, "pqc_session_identity", "pqc_unknown_key", 0, 0),
    (103, "pqc_session_identity", "pqc_done", 3, 1568),
    (104, "pqc_session_new_identity", "pqc_done", 4, 1568),
    (105, "pqc_forget_key", "pqc_done", 2, 0),
    (106, "pqc_forget_key", "pqc_done", 3, 0),
    (107, "pqc_forget_key", "pqc_done", 4, 0),
    (108, "pqc_session_identity", "pqc_unknown_key", 0, 0),
    (109, "pqc_mldsa_sign", "pqc_unknown_key", 0, 0),
    (110, "pqc_mldsa_sign", "pqc_done", 2, 4627),
    (111, "pqc_mldsa_keygen", "pqc_done", 3, 2592),
    (112, "pqc_forget_key", "pqc_done", 2, 0),
    (113, "pqc_forget_key", "pqc_done", 3, 0),
    (114, "pqc_mldsa_sign", "pqc_unknown_key", 0, 0),
]

# The third run: the store is empty again, so the first run's requests, but the platform fails every destroy of a
# KEK that exists (PQC_KEK_TEST_KEEP, make key_store_kat). The forget of identity 1 is not answered pqc_done; the
# identity is gone from :pqc_session all the same; and the store is out of use, so the signer's new key pairs
# are refused and it has no key to forget or sign with.
THIRD = [
    (1, "pqc_session_identity", "pqc_unknown_key", 0, 0),
    (2, "pqc_session_new_identity", "pqc_done", 1, 1568),
    (3, "pqc_session_new_identity", "pqc_done", 2, 1568),
    (4, "pqc_session_new_identity", "pqc_done", 3, 1568),
    (5, "pqc_forget_key", "pqc_key_store_not_erased", 0, 0),
    (6, "pqc_session_identity", "pqc_unknown_key", 0, 0),
    (7, "pqc_session_identity", "pqc_done", 2, 1568),
    (8, "pqc_handshake_start_kk", "pqc_done", "2^32 or more", 3152),
    (9, "pqc_mldsa_keygen", "pqc_key_store_unavailable", 0, 0),
    (10, "pqc_mldsa_keygen", "pqc_key_store_unavailable", 0, 0),
    (11, "pqc_forget_key", "pqc_unknown_key", 0, 0),
    (12, "pqc_mldsa_sign", "pqc_unknown_key", 0, 0),
    (13, "pqc_mldsa_sign", "pqc_unknown_key", 0, 0),
]
# The fourth run: the platform destroys KEKs again. The store destroys the KEK the third run left before anything
# else, and is in use: identity 1 is still gone, 2 and 3 are there (the second run's requests), forgets are
# answered pqc_done again, and the signer, which kept nothing in the third run, numbers a new key pair from 1.
FOURTH = [
    (1, "pqc_session_identity", "pqc_done", 2, 1568),
    (102, "pqc_session_identity", "pqc_unknown_key", 0, 0),
    (103, "pqc_session_identity", "pqc_done", 3, 1568),
    (104, "pqc_session_new_identity", "pqc_done", 4, 1568),
    (105, "pqc_forget_key", "pqc_done", 2, 0),
    (106, "pqc_forget_key", "pqc_done", 3, 0),
    (107, "pqc_forget_key", "pqc_done", 4, 0),
    (108, "pqc_session_identity", "pqc_unknown_key", 0, 0),
    (109, "pqc_mldsa_sign", "pqc_unknown_key", 0, 0),
    (110, "pqc_mldsa_sign", "pqc_unknown_key", 0, 0),
    (111, "pqc_mldsa_keygen", "pqc_done", 1, 2592),
    (112, "pqc_forget_key", "pqc_unknown_key", 0, 0),
    (113, "pqc_forget_key", "pqc_unknown_key", 0, 0),
    (114, "pqc_mldsa_sign", "pqc_unknown_key", 0, 0),
]

for request, op, answer, handle, data in FIRST + SECOND + THIRD + FOURTH:
    actor = "pqc_signer" if 9 <= request % 100 <= 14 else "pqc_session"
    print(f"{request} {op} from {actor}: {answer} handle={handle} data={data} bytes")
