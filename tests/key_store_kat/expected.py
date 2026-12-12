#!/usr/bin/env python3
"""Print the lines tests/key_store_kat must print: its first run on a new store, then its second run on the store
the first left (key_store_kat_runner.silica says what each request shows)."""

FIRST = [
    (1, "pqc_handshake_start_kk", "pqc_unknown_key", 0, 0),
    (2, "pqc_session_new_identity", "pqc_done", 1, 1568),
    (3, "pqc_session_new_identity", "pqc_done", 2, 1568),
    (4, "pqc_session_new_identity", "pqc_done", 3, 1568),
    (5, "pqc_forget_key", "pqc_done", 1, 0),
    (6, "pqc_handshake_start_kk", "pqc_unknown_key", 0, 0),
    (7, "pqc_handshake_start_kk", "pqc_bad_key_length", 0, 0),
    (8, "pqc_handshake_start_kk", "pqc_done", 4, 3152),
    (9, "pqc_mldsa_keygen", "pqc_done", 1, 2592),
    (10, "pqc_mldsa_keygen", "pqc_done", 2, 2592),
    (11, "pqc_forget_key", "pqc_done", 1, 0),
    (12, "pqc_mldsa_sign", "pqc_done", 2, 4627),
    (13, "pqc_mldsa_sign", "pqc_unknown_key", 0, 0),
]
SECOND = [
    (1, "pqc_handshake_start_kk", "pqc_bad_key_length", 0, 0),
    (102, "pqc_handshake_start_kk", "pqc_unknown_key", 0, 0),
    (103, "pqc_handshake_start_kk", "pqc_bad_key_length", 0, 0),
    (104, "pqc_session_new_identity", "pqc_done", 4, 1568),
    (105, "pqc_forget_key", "pqc_done", 2, 0),
    (106, "pqc_forget_key", "pqc_done", 3, 0),
    (107, "pqc_forget_key", "pqc_done", 4, 0),
    (108, "pqc_handshake_start_kk", "pqc_unknown_key", 0, 0),
    (109, "pqc_mldsa_sign", "pqc_unknown_key", 0, 0),
    (110, "pqc_mldsa_sign", "pqc_done", 2, 4627),
    (111, "pqc_mldsa_keygen", "pqc_done", 3, 2592),
    (112, "pqc_forget_key", "pqc_done", 2, 0),
    (113, "pqc_forget_key", "pqc_done", 3, 0),
    (114, "pqc_mldsa_sign", "pqc_unknown_key", 0, 0),
]

for request, op, answer, handle, data in FIRST + SECOND:
    actor = "pqc_signer" if 9 <= request % 100 <= 14 else "pqc_session"
    print(f"{request} {op} from {actor}: {answer} handle={handle} data={data} bytes")
