#!/usr/bin/env python3
"""Print the lines tests/actor_kat must print, computed with Python's hashlib."""
import hashlib

LENGTHS = [0, 1, 3, 55, 56, 63, 64, 71, 72, 73, 111, 112, 113, 127, 128, 129, 135, 136, 137, 167, 168, 169, 239, 240, 255, 256, 1000]
PATTERN = bytes((7 * i + 3) % 256 for i in range(1000))
OPS = ["sha256", "sha384", "sha512", "sha3_256", "sha3_512", "shake128", "shake256"]
LONG_OPS = ["sha256", "sha384", "sha512", "sha3_256", "shake256"]
SHAKE_BYTES = 200


def digest(op, message):
    if op.startswith("shake"):
        return hashlib.new("shake_" + op[5:], message).hexdigest(SHAKE_BYTES)
    return hashlib.new(op, message).hexdigest()


def main():
    # main says this before the runner starts: the root has a new identity after restart_child.
    print("the extension's root was restarted and its groups attached again: true")
    for n in LENGTHS:
        for op in OPS:
            print(f"pqc_{op} p{n} {digest(op, PATTERN[:n])}")
    million = b"a" * 1_000_000
    for op in LONG_OPS:
        print(f"pqc_{op} a1000000 {digest(op, million)}")
    print("pqc_not_a_hash p7 pqc_unknown_operation")
    print("pqc_shake128 p7 pqc_length_out_of_range")


if __name__ == "__main__":
    main()
