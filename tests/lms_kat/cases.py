"""The cases of tests/lms_kat: the published HSS/LMS test vectors, signatures made here for the parameter sets they
do not cover, and the changes made to each. expected.py and gen_runner.py both read them from here.
"""
import json
import struct
from pathlib import Path

import lms_ref

HERE = Path(__file__).resolve().parent


def rfc_cases():
    """RFC 8554 Appendix F and RFC 9858 Appendix A, as published."""
    v = json.loads((HERE / "rfc_vectors.json").read_text())
    return [(name, bytes.fromhex(c["Public Key"]), bytes.fromhex(c["Message"]), bytes.fromhex(c["Signature"]))
            for name, c in v.items()]


def made_cases():
    """Signatures made with lms_ref from fixed seeds, for the Winternitz widths and depth the vectors do not cover."""
    out = []
    msg = b"PQC_encrypt: an LMS test message.\n"
    for name, lms_type, ots_type in (
        ("made_n32_w1_h5", 5, 1),
        ("made_n32_w2_h5", 5, 2),
        ("made_n24_w1_h5", 10, 5),
        ("made_n24_w2_h5", 10, 6),
    ):
        key = lms_ref.LmsKey(lms_type, ots_type, bytes(range(16)), bytes(range(32, 64)))
        pub, sig = lms_ref.hss_sign([key], [7], msg)
        out.append((name, pub, msg, sig))
    keys = [lms_ref.LmsKey(10, 7, bytes([16 * k + i for i in range(16)]), bytes([k] * 24)) for k in (1, 2, 3)]
    pub, sig = lms_ref.hss_sign(keys, [3, 30, 17], msg)
    out.append(("made_n24_w4_l3", pub, msg, sig))
    return out


# The changes made to each case: (name, function of (pub, msg, sig) giving a new (pub, msg, sig)).
def _flip(b, i):
    b = bytearray(b)
    b[i] ^= 1
    return bytes(b)


MUTATIONS = [
    ("as_published", lambda p, m, s: (p, m, s)),
    ("message_changed", lambda p, m, s: (p, _flip(m, len(m) - 1), s)),
    ("signature_changed", lambda p, m, s: (p, m, _flip(s, len(s) // 2))),
    ("last_path_byte_changed", lambda p, m, s: (p, m, _flip(s, len(s) - 1))),
    ("public_key_changed", lambda p, m, s: (_flip(p, 10), m, s)),
    ("signature_one_byte_short", lambda p, m, s: (p, m, s[:-1])),
    ("signature_one_byte_long", lambda p, m, s: (p, m, s + b"\x00")),
    ("levels_wrong", lambda p, m, s: (p, m, struct.pack(">I", struct.unpack(">I", s[:4])[0] + 1) + s[4:])),
]


def all_cases():
    return rfc_cases() + made_cases()


def expected_lines():
    """What tests/lms_kat must print: one line per case and change. SHAKE256 is not supported by pqc_lms yet, so
    its signatures are expected to be refused."""
    lines = []
    for name, pub, msg, sig in all_cases():
        for mname, f in MUTATIONS:
            p, m, s = f(pub, msg, sig)
            ok = lms_ref.hss_verify(m, p, s, families=("sha256",))
            lines.append(f"{name} {mname} {'true' if ok else 'false'}")
    return lines
