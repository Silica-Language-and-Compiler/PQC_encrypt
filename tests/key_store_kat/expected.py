#!/usr/bin/env python3
"""Print the lines tests/key_store_kat must print in its nine runs on one store (run.sh; key_store_kat_runner.silica
says what each request shows):

  1  on a new store
  2  on the store the first left, with a record taken out of the file (tamper.py drop): refused
  3  on the store the first left, with the count in its seal changed (tamper.py count): refused
  4  on the store the first left
  5  on the store the fourth left (empty), with a platform that does not destroy a KEK
  6  on the store the fifth left
  7  on the store the sixth left, made the file v0.2 would have written, with no seal (tamper.py unseal): refused
  8  on that file again, as a program built to seal such a store: it is read, and sealed
  9  on the store the eighth left, as any program: it has its seal
"""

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
    (110, "pqc_mldsa_sign", "pqc_done", 2, 4627),
    (111, "pqc_mldsa_keygen", "pqc_done", 3, 2592),
    (112, "pqc_forget_key", "pqc_done", 2, 0),
    (113, "pqc_forget_key", "pqc_done", 3, 0),
    (114, "pqc_mldsa_sign", "pqc_unknown_key", 0, 0),
]

# A store that is refused: the owner of its records could not get them back, so the first request is answered
# pqc_key_store_unavailable, and the program ends. Nothing is read from a log whose seal does not agree with it.
REFUSED = [
    (1, "pqc_session_identity", "pqc_key_store_unavailable", 0, 0),
]

# The fifth run: the store is empty again, so the first run's requests, but the platform fails every destroy of a
# KEK that exists (PQC_KEK_TEST_KEEP, make key_store_kat). The forget of identity 1 is not answered pqc_done; the
# identity is gone from :pqc_session all the same; and the store is out of use, so the signer's new key pairs
# are refused and it has no key to forget or sign with.
FIFTH = [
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
# The sixth run: the platform destroys KEKs again. The store destroys the KEK the fifth run left before anything
# else, and is in use: identity 1 is still gone, 2 and 3 are there (the fourth run's requests), forgets are
# answered pqc_done again, and the signer, which kept nothing in the fifth run, numbers a new key pair from 1.
SIXTH = [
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

# The eighth run: the sixth left no identity and signer key 1, in a store that now has no seal. A program built to
# seal it reads it: the first run's requests, and the signer, which was given key 1 back, numbers its new key
# pairs 2 and 3, forgets 1 and signs with 2.
EIGHTH = [
    (1, "pqc_session_identity", "pqc_unknown_key", 0, 0),
    (2, "pqc_session_new_identity", "pqc_done", 1, 1568),
    (3, "pqc_session_new_identity", "pqc_done", 2, 1568),
    (4, "pqc_session_new_identity", "pqc_done", 3, 1568),
    (5, "pqc_forget_key", "pqc_done", 1, 0),
    (6, "pqc_session_identity", "pqc_unknown_key", 0, 0),
    (7, "pqc_session_identity", "pqc_done", 2, 1568),
    (8, "pqc_handshake_start_kk", "pqc_done", "2^32 or more", 3152),
    (9, "pqc_mldsa_keygen", "pqc_done", 2, 2592),
    (10, "pqc_mldsa_keygen", "pqc_done", 3, 2592),
    (11, "pqc_forget_key", "pqc_done", 1, 0),
    (12, "pqc_mldsa_sign", "pqc_done", 2, 4627),
    (13, "pqc_mldsa_sign", "pqc_unknown_key", 0, 0),
]
# The ninth run: a program that is not built to seal a store reads the one the eighth left, so it has its seal.
# Identities 2 and 3 and signer keys 2 and 3 are there (the fourth run's requests); the new key pair is 4.
NINTH = [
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
    (111, "pqc_mldsa_keygen", "pqc_done", 4, 2592),
    (112, "pqc_forget_key", "pqc_done", 2, 0),
    (113, "pqc_forget_key", "pqc_done", 3, 0),
    (114, "pqc_mldsa_sign", "pqc_unknown_key", 0, 0),
]

RUNS = FIRST + REFUSED + REFUSED + FOURTH + FIFTH + SIXTH + REFUSED + EIGHTH + NINTH
for request, op, answer, handle, data in RUNS:
    actor = "pqc_signer" if 9 <= request % 100 <= 14 else "pqc_session"
    print(f"{request} {op} from {actor}: {answer} handle={handle} data={data} bytes")
