#!/usr/bin/env python3
"""Print the lines tests/actor_kat must print, computed with Python's hashlib."""
import hashlib

LENGTHS = [0, 1, 3, 55, 56, 63, 64, 71, 72, 73, 111, 112, 113, 127, 128, 129, 135, 136, 137, 167, 168, 169, 239, 240, 255, 256, 1000]
PATTERN = bytes((7 * i + 3) % 256 for i in range(1000))
OPS = ["sha384", "sha512"]


def digest(op, message):
    return hashlib.new(op, message).hexdigest()


def main(long_length=1_000_000):
    # main says this before the runner starts: the root has a new identity after restart_child.
    print("the extension's root was restarted and its groups attached again: true")
    for n in LENGTHS:
        for op in OPS:
            print(f"pqc_{op} p{n} {digest(op, PATTERN[:n])}")
    long_message = b"a" * long_length
    for op in OPS:
        print(f"pqc_{op} a{long_length} {digest(op, long_message)}")
    print("pqc_not_a_hash p7 pqc_unknown_operation")
    print("pqc_sha256 p7 pqc_unknown_operation")


if __name__ == "__main__":
    main()
