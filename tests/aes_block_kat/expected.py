#!/usr/bin/env python3
"""Print the lines tests/aes_block_kat must print: AES-256 one block at a time (block_key, block_encrypt, block_wipe).

The reference is the plain AES-256 of tests/aes_gcm_kat/expected.py, written from FIPS 197. `python3 expected.py
--self-check` checks it against the FIPS 197 example and, when the `cryptography` package is installed, compares
every block of the test with that package's AES-256.

The cases:
  c3        the FIPS 197 example (appendix C.3)
  vartxt i  the key all zeros, the block i leading one bits, i = 1 .. 128 (the VarTxt test of NIST's AESAVS)
  varkey i  the block all zeros, the key i leading one bits, i = 1 .. 256 (AESAVS VarKey)
  pattern i 32 patterned keys and blocks, each with its own key schedule
  multi i   16 blocks under one key schedule
  mct i     the Monte Carlo test of AESAVS for ECB: 10 rounds of 1000 chained encryptions, the key changed between
            rounds by the last two ciphertexts
  switch    key A, then key B, then key A again on one working buffer: the third must equal the first
  wipe      after block_wipe every byte of the working buffer is zero
  gcm       GCM on the same working buffers after they were used for blocks
"""
import importlib.util
import sys
from pathlib import Path

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("aes_ref", Path(__file__).resolve().parent.parent / "aes_gcm_kat" / "expected.py")
aes = importlib.util.module_from_spec(spec)
spec.loader.exec_module(aes)


def lead(n, i):
    """n bytes whose first i bits are one and the rest zero."""
    return bytes(0xFF if i >= 8 * (k + 1) else (0 if i <= 8 * k else (0xFF << (8 - (i - 8 * k))) & 0xFF) for k in range(n))


def pattern(n, m, a):
    return bytes((m * i + a) % 256 for i in range(n))


def E(key, block):
    return aes.encrypt_block(aes.expand_key(key), block)


def blocks():
    """(label, key, plaintext, ciphertext) for every block the test encrypts, in order."""
    out = [("c3", bytes(range(32)), bytes(17 * j for j in range(16)))]
    out += [(f"vartxt {i}", bytes(32), lead(16, i)) for i in range(1, 129)]
    out += [(f"varkey {i}", lead(32, i), bytes(16)) for i in range(1, 257)]
    out += [(f"pattern {i}", pattern(32, 2 * i + 1, 7 * i), pattern(16, 3, 13 * i)) for i in range(32)]
    out += [(f"multi {i}", pattern(32, 5, 1), pattern(16, 1, 16 * i)) for i in range(16)]
    return [(label, k, p, E(k, p)) for label, k, p in out]


def mct():
    """The AESAVS Monte Carlo test for ECB: the ciphertext of each round, and the key of the next."""
    key, pt = pattern(32, 7, 3), pattern(16, 11, 5)
    lines = []
    for i in range(10):
        rk = aes.expand_key(key)
        prev, ct = None, pt
        for _ in range(1000):
            prev, ct = ct, aes.encrypt_block(rk, ct)
        lines.append(f"mct {i} {ct.hex()}")
        key = bytes(a ^ b for a, b in zip(key, prev + ct))
        pt = ct
    return lines


def main():
    for label, _, _, ct in blocks():
        print(f"{label} {ct.hex()}")
    for line in mct():
        print(line)
    a, b, p = pattern(32, 3, 9), pattern(32, 13, 2), pattern(16, 17, 4)
    print(f"switch a {E(a, p).hex()}")
    print(f"switch b {E(b, p).hex()}")
    print(f"switch a again {E(a, p).hex()}")
    print("wipe zero true")
    ct, tag = aes.seal(pattern(32, 19, 6), pattern(12, 23, 8), b"", pattern(32, 29, 10))
    print(f"gcm {ct.hex()} {tag.hex()}")


def self_check():
    aes.self_check()
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError:
        print("the cryptography package is not installed, so the blocks were not compared with it")
        return
    count = 0
    for label, key, pt, ct in blocks():
        enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        assert enc.update(pt) + enc.finalize() == ct, label
        count += 1
    print(f"all {count} blocks match the cryptography package's AES-256")


if __name__ == "__main__":
    self_check() if "--self-check" in sys.argv else main()
