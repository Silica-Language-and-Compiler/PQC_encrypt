#!/usr/bin/env python3
"""Print the lines tests/hash_kat/main.silica must print, computed with Python's hashlib."""
import hashlib

LENGTHS = [0, 1, 3, 55, 56, 63, 64, 71, 72, 73, 111, 112, 113, 127, 128, 129, 135, 136, 137, 167, 168, 169, 239, 240, 255, 256, 1000]
PATTERN = bytes((7 * i + 3) % 256 for i in range(1000))
ALGORITHMS = ["sha256", "sha512", "sha384", "sha3_256", "sha3_512"]
SHAKES = ["shake_128", "shake_256"]
SHAKE_BYTES = 200


def main():
    for n in LENGTHS:
        for name in ALGORITHMS:
            print(f"{name} p{n} {hashlib.new(name, PATTERN[:n]).hexdigest()}")
        for name in SHAKES:
            print(f"{name.replace('_', '')} p{n} {hashlib.new(name, PATTERN[:n]).hexdigest(SHAKE_BYTES)}")
    million = b"a" * 1_000_000
    for name in ["sha256", "sha512", "sha384", "sha3_256"]:
        print(f"{name} a1000000 {hashlib.new(name, million).hexdigest()}")
    print(f"shake256 a1000000 {hashlib.shake_256(million).hexdigest(SHAKE_BYTES)}")


if __name__ == "__main__":
    main()
