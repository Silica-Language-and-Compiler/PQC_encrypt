#!/usr/bin/env python3
"""Print the lines tests/session_board_kat must print: those of tests/session_actor_kat, with the three differences
of a board's script (tests/session_board_kat/make.py).

WRITTEN by tests/session_board_kat/make.py. Do not edit by hand.
"""
import importlib.util
import sys
from pathlib import Path

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("session_actor_kat_expected", Path(__file__).resolve().parent.parent / "session_actor_kat" / "expected.py")
reference = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reference)


def lines():
    host = list(reference.LINES)
    # Request 20: 1,000 bytes that nobody sealed do not open.
    assert host[19] == reference.refused(reference.SEAL, "pqc_noise_message_too_long")
    host[19] = reference.refused(reference.OPEN, reference.MISMATCH)
    # The long message: 2,000 bytes of plaintext.
    assert host[64] == (reference.SEAL, "pqc_done", 4, reference.size(65535), 0, 0, "") and host[65] == (reference.OPEN, "pqc_done", 5, reference.size(65519), 0, 0, "")
    host[64] = (reference.SEAL, "pqc_done", 4, reference.size(2000 + reference.TAG), 0, 0, "")
    host[65] = (reference.OPEN, "pqc_done", 5, reference.size(2000), 0, 0, "")
    # The two unfinished handshakes that are not used again, forgotten after request 56.
    forgotten = [(reference.FORGET, "pqc_done", handle, reference.size(0), 0, 0, "") for handle in (12, 13)]
    return host[:56] + forgotten + host[56:]


def main():
    for number, (op, answer, handle, data, key, info, checks) in enumerate(lines(), start=1):
        print(f"{number} {op} from pqc_session: {answer} handle={handle} data={data} key={reference.size(key)} info={reference.size(info)}{checks}")


if __name__ == "__main__":
    main()
