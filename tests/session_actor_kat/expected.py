#!/usr/bin/env python3
"""Print the lines tests/session_actor_kat must print.

The keys and the random bytes of every handshake come from the system's random source, so the messages differ
on every run and the test prints only their lengths. What is fixed is the answer to each request, the handle,
the lengths, and the payloads and plaintexts that come out, which must be the ones that went in. That the bytes
of a handshake are right is what tests/pqnoise_kat checks, against a reference, with fixed random bytes.
"""

KK_1, IK_1, MSG_2, TAG = 3136, 4720, 3152, 16
UNAUTH = "pqc_done_initiator_unauthenticated"
MISMATCH = "pqc_gcm_tag_mismatch"
TURN = "pqc_noise_out_of_turn"


def pattern(n, m, a):
    return bytes((m * i + a) % 256 for i in range(n))


def size(n):
    return f"{n} bytes"


P1, P2 = pattern(20, 7, 3), pattern(9, 5, 6)
T1, T2, R1, R2 = pattern(30, 3, 1), pattern(30, 3, 2), pattern(12, 9, 1), pattern(12, 9, 2)
NEW, START_KK, START_IK = "pqc_session_new_identity", "pqc_handshake_start_kk", "pqc_handshake_start_ik"
ACCEPT_KK, ACCEPT_IK, ANSWER, FINISH = "pqc_handshake_accept_kk", "pqc_handshake_accept_ik", "pqc_handshake_answer", "pqc_handshake_finish"
SEAL, OPEN, FORGET = "pqc_session_seal", "pqc_session_open", "pqc_forget_key"
CHECK = "pqc_session_check_peer_key"
IDENTITY = "pqc_session_identity"


def refused(op, why):
    """An answer that is an atom and nothing else: a refusal, or the verdict of a check."""
    return (op, why, 0, size(0), 0, 0, "")


# (operation, answer, handle, data, bytes of key, bytes of info, the test's own checks)
LINES = [
    (NEW, "pqc_done", 1, size(1568), 0, 0, ""),
    (NEW, "pqc_done", 2, size(1568), 0, 0, ""),
    (NEW, "pqc_done", 3, size(1568), 0, 0, ""),
    # pqKK between A and B
    (START_KK, "pqc_done", 4, size(KK_1 + 20 + TAG), 0, 0, ""),
    (ACCEPT_KK, UNAUTH, 5, P1.hex(), 0, 0, ""),
    (ANSWER, UNAUTH, 5, size(MSG_2 + 9 + TAG), 0, 64, ""),
    (FINISH, "pqc_done", 4, P2.hex(), 0, 64, " same handshake hash true"),
    (SEAL, UNAUTH, 5, size(12 + TAG), 0, 0, ""),
    (OPEN, "pqc_done", 4, R1.hex(), 0, 0, ""),
    (SEAL, "pqc_done", 4, size(30 + TAG), 0, 0, ""),
    (SEAL, "pqc_done", 4, size(30 + TAG), 0, 0, ""),
    refused(OPEN, MISMATCH),             # the second message first
    refused(OPEN, MISMATCH),             # the first, altered
    (OPEN, "pqc_done", 5, T1.hex(), 0, 0, ""),
    refused(OPEN, MISMATCH),             # the first again
    (OPEN, "pqc_done", 5, T2.hex(), 0, 0, ""),
    (SEAL, "pqc_done", 5, size(12 + TAG), 0, 0, ""),
    (OPEN, "pqc_done", 4, R2.hex(), 0, 0, ""),
    refused(OPEN, "pqc_data_too_short"),
    refused(SEAL, "pqc_noise_message_too_long"),
    refused(SEAL, TURN),                 # an identity is not a session
    refused(FINISH, TURN),               # a session is not a handshake
    refused(ANSWER, "pqc_unknown_key"),
    refused(START_KK, "pqc_bad_key_length"),
    refused(START_KK, "pqc_mlkem_bad_encapsulation_key"),
    refused(ACCEPT_KK, "pqc_noise_bad_message_length"),
    refused(ACCEPT_KK, MISMATCH),        # message 1 altered
    refused(ACCEPT_KK, MISMATCH),        # the wrong initiator key
    refused(ACCEPT_KK, MISMATCH),        # another prologue
    (ACCEPT_KK, UNAUTH, 6, size(20), 0, 0, ""),          # message 1 a second time
    (ANSWER, UNAUTH, 6, size(MSG_2 + TAG), 0, 64, ""),
    refused(OPEN, MISMATCH),             # a transport message of the first session
    (START_KK, "pqc_done", 7, size(KK_1 + TAG), 0, 0, ""),
    refused(FINISH, MISMATCH),           # an old message 2
    (FORGET, "pqc_done", 7, size(0), 0, 0, ""),          # that handshake is still there, and is forgotten
    (START_KK, "pqc_done", 8, size(KK_1 + TAG), 0, 0, ""),
    refused(ANSWER, TURN),               # the initiator's side does not answer
    refused(SEAL, TURN),                 # a handshake is not a session
    (ACCEPT_KK, UNAUTH, 9, size(0), 0, 0, ""),
    refused(FINISH, TURN),               # the responder's side does not finish
    (ANSWER, UNAUTH, 9, size(MSG_2 + TAG), 0, 64, ""),
    (FINISH, "pqc_done", 8, size(0), 0, 64, ""),
    # pqIK between A and B
    (START_IK, "pqc_done", 10, size(IK_1 + 20 + TAG), 0, 0, ""),
    (ACCEPT_IK, UNAUTH, 11, P1.hex(), 1568, 0, " is A's key true"),
    (ANSWER, UNAUTH, 11, size(MSG_2 + 9 + TAG), 0, 64, ""),
    (FINISH, "pqc_done", 10, P2.hex(), 0, 64, " same handshake hash true"),
    (SEAL, "pqc_done", 10, size(30 + TAG), 0, 0, ""),
    refused(OPEN, MISMATCH),             # altered
    (OPEN, "pqc_done", 11, T1.hex(), 0, 0, ""),
    refused(OPEN, MISMATCH),             # again
    (SEAL, "pqc_done", 11, size(12 + TAG), 0, 0, ""),
    (OPEN, "pqc_done", 10, R2.hex(), 0, 0, ""),
    refused(ACCEPT_IK, MISMATCH),        # message 1 altered inside the encrypted key
    refused(ACCEPT_KK, MISMATCH),        # a pqIK message read as pqKK
    (START_IK, "pqc_done", 12, size(IK_1 + TAG), 0, 0, ""),
    (ACCEPT_IK, UNAUTH, 13, size(0), 1568, 0, " is A's key false is C's key true"),
    (START_IK, "pqc_done", 14, size(IK_1 + TAG), 0, 0, ""),
    refused(ACCEPT_IK, MISMATCH),        # made for another responder
    (FORGET, "pqc_done", 10, size(0), 0, 0, ""),
    refused(SEAL, "pqc_unknown_key"),
    (FORGET, "pqc_done", 1, size(0), 0, 0, ""),
    refused(START_KK, "pqc_unknown_key"),
    refused(FORGET, "pqc_unknown_key"),
    refused("pqc_not_an_operation", "pqc_unknown_operation"),
    # the longest message Noise allows
    (SEAL, "pqc_done", 4, size(65535), 0, 0, ""),
    (OPEN, "pqc_done", 5, size(65519), 0, 0, ""),
    # a session ended: what was sealed for it before cannot be opened after
    (SEAL, "pqc_done", 5, size(12 + TAG), 0, 0, ""),
    (FORGET, "pqc_done", 4, size(0), 0, 0, ""),
    refused(OPEN, "pqc_unknown_key"),
    (FORGET, "pqc_done", 5, size(0), 0, 0, ""),
    refused(SEAL, "pqc_unknown_key"),
    # a handshake abandoned
    (FORGET, "pqc_done", 14, size(0), 0, 0, ""),
    refused(FINISH, "pqc_unknown_key"),
    # a peer's key checked on its own
    refused(CHECK, "pqc_done"),
    refused(CHECK, "pqc_mlkem_bad_encapsulation_key"),
    refused(CHECK, "pqc_bad_key_length"),
    # an identity found again by its handle
    (IDENTITY, "pqc_done", 2, size(1568), 0, 0, " is B's key true"),
    refused(IDENTITY, "pqc_unknown_key"),  # A, forgotten
    refused(IDENTITY, "pqc_unknown_key"),  # a session
    refused(IDENTITY, "pqc_unknown_key"),  # nothing
]


def main():
    for number, (op, answer, handle, data, key, info, checks) in enumerate(LINES, start=1):
        print(f"{number} {op} from pqc_session: {answer} handle={handle} data={data} key={size(key)} info={size(info)}{checks}")


if __name__ == "__main__":
    main()
