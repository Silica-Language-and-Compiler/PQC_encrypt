#!/usr/bin/env python3
"""Print the lines tests/lms_kat must print.

The reference is lms_ref.py, a plain HSS/LMS verifier written here from RFC 8554 and RFC 9858, so the test needs
nothing outside Python's standard library. `python3 expected.py --self-check` checks the reference itself: it must
accept every published test vector of both RFCs (the SHAKE256 one included), accept the signatures it makes, and
refuse each of them after any of the changes the test makes.
"""
import sys

sys.dont_write_bytecode = True
import cases  # noqa: E402
import lms_ref  # noqa: E402


def self_check():
    failures = 0
    for name, pub, msg, sig in cases.all_cases():
        if not lms_ref.hss_verify(msg, pub, sig):
            print(f"FAIL {name}: the reference refuses it")
            failures += 1
        for mname, f in cases.MUTATIONS[1:]:
            p, m, s = f(pub, msg, sig)
            if lms_ref.hss_verify(m, p, s):
                print(f"FAIL {name} {mname}: the reference accepts it")
                failures += 1
    print("self-check:", "PASS" if failures == 0 else f"{failures} failures")
    return failures == 0


if __name__ == "__main__":
    if "--self-check" in sys.argv:
        sys.exit(0 if self_check() else 1)
    print("\n".join(cases.expected_lines()))
