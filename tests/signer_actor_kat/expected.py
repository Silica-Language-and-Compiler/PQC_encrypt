#!/usr/bin/env python3
"""Print the lines tests/signer_actor_kat must print.

The key pair and the signatures come from the system's random source, so they differ on every run and the test
prints only their lengths. What is fixed is who answers, with which answer and which handle.
"""

LINES = [
    ("pqc_mldsa_keygen", "pqc_done", 1, 2592),
    ("pqc_mldsa_sign", "pqc_done", 1, 4627),
    ("pqc_mldsa_verify", "pqc_mldsa_valid", 0, 0),
    ("pqc_mldsa_verify", "pqc_mldsa_invalid", 0, 0),
    ("pqc_mldsa_verify", "pqc_mldsa_invalid", 0, 0),
    ("pqc_mldsa_sign", "pqc_done", 1, 4627),
    ("pqc_mldsa_verify", "pqc_mldsa_valid", 0, 0),
    ("pqc_mldsa_verify", "pqc_mldsa_invalid", 0, 0),
    ("pqc_mldsa_sign", "pqc_unknown_key", 0, 0),
    ("pqc_mldsa_verify", "pqc_data_too_short", 0, 0),
    ("pqc_mldsa_verify", "pqc_bad_key_length", 0, 0),
    ("pqc_mldsa_sign", "pqc_mldsa_context_too_long", 1, 0),
    ("pqc_forget_key", "pqc_done", 1, 0),
    ("pqc_mldsa_sign", "pqc_unknown_key", 0, 0),
    ("pqc_not_an_operation", "pqc_unknown_operation", 0, 0),
]


def main():
    for number, (op, answer, key_id, length) in enumerate(LINES, start=1):
        print(f"{number} {op} from pqc_signer: {answer} key={key_id} {length} bytes")


if __name__ == "__main__":
    main()
