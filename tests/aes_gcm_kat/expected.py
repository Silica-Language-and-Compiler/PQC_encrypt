#!/usr/bin/env python3
"""Print the lines tests/aes_gcm_kat must print.

The reference is a plain AES-256-GCM written here from FIPS 197 and SP 800-38D, so the test needs nothing
outside Python's standard library. It is table-based and not constant time: it is a reference, not a cipher to
use. `python3 expected.py --self-check` checks it against the FIPS 197 example and, when the `cryptography`
package is installed, against that package on every case of the test.
"""
import sys

CASES = [(0, 0), (0, 16), (13, 1), (20, 15), (16, 32), (7, 33), (64, 100), (0, 1000)]


def gf_mul(a, b):
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        a = (a << 1) ^ (0x11B if a & 0x80 else 0)
        b >>= 1
    return r


def make_sbox():
    box = []
    for x in range(256):
        inv = 0 if x == 0 else next(y for y in range(1, 256) if gf_mul(x, y) == 1)
        out = 0
        for i in range(8):
            bit = inv >> i ^ inv >> (i + 4) % 8 ^ inv >> (i + 5) % 8 ^ inv >> (i + 6) % 8 ^ inv >> (i + 7) % 8 ^ 0x63 >> i
            out |= (bit & 1) << i
        box.append(out)
    return box


SBOX = make_sbox()


def expand_key(key):
    w = [list(key[4 * i:4 * i + 4]) for i in range(8)]
    rcon = 1
    for i in range(8, 60):
        t = list(w[i - 1])
        if i % 8 == 0:
            t = [SBOX[t[1]] ^ rcon, SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]]
            rcon = gf_mul(rcon, 2)
        elif i % 8 == 4:
            t = [SBOX[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - 8], t)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(15)]


def encrypt_block(round_keys, block):
    s = [b ^ k for b, k in zip(block, round_keys[0])]
    for r in range(1, 15):
        s = [SBOX[b] for b in s]
        s = [s[4 * ((c + row) % 4) + row] for c in range(4) for row in range(4)]
        if r < 14:
            mixed = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                mixed += [gf_mul(a[i], 2) ^ gf_mul(a[(i + 1) % 4], 3) ^ a[(i + 2) % 4] ^ a[(i + 3) % 4] for i in range(4)]
            s = mixed
        s = [b ^ k for b, k in zip(s, round_keys[r])]
    return bytes(s)


def ghash_mul(x, h):
    z, v = 0, h
    for i in range(128):
        if x >> (127 - i) & 1:
            z ^= v
        v = (v >> 1) ^ (0xE1 << 120 if v & 1 else 0)
    return z


def ghash(h, aad, data):
    y = 0
    for part in (aad, data):
        for i in range(0, len(part), 16):
            block = part[i:i + 16].ljust(16, b"\0")
            y = ghash_mul(y ^ int.from_bytes(block, "big"), h)
    return ghash_mul(y ^ (len(aad) * 8 << 64 | len(data) * 8), h)


def seal(key, nonce, aad, plaintext):
    rk = expand_key(key)
    h = int.from_bytes(encrypt_block(rk, bytes(16)), "big")
    j0 = nonce + b"\0\0\0\1"
    out = bytearray()
    for i in range(0, len(plaintext), 16):
        counter = nonce + (2 + i // 16).to_bytes(4, "big")
        stream = encrypt_block(rk, counter)
        out += bytes(a ^ b for a, b in zip(plaintext[i:i + 16], stream))
    tag = ghash(h, aad, bytes(out)) ^ int.from_bytes(encrypt_block(rk, j0), "big")
    return bytes(out), tag.to_bytes(16, "big")


def pattern(n, m, a):
    return bytes((m * i + a) % 256 for i in range(n))


KEY, NONCE = pattern(32, 5, 1), pattern(12, 9, 7)


def self_check():
    fips = encrypt_block(expand_key(bytes(range(32))), bytes.fromhex("00112233445566778899aabbccddeeff"))
    assert fips.hex() == "8ea2b7ca516745bfeafc49904b496089", "FIPS 197 appendix C.3"
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        print("FIPS 197 example matches; the cryptography package is not installed, so nothing else was compared")
        return
    for al, ml in CASES:
        aad, msg = pattern(al, 11, 2), pattern(ml, 7, 3)
        ct, tag = seal(KEY, NONCE, aad, msg)
        assert AESGCM(KEY).encrypt(NONCE, msg, aad) == ct + tag, (al, ml)
    print(f"FIPS 197 example matches; all {len(CASES)} cases match the cryptography package")


def main():
    for al, ml in CASES:
        aad, msg = pattern(al, 11, 2), pattern(ml, 7, 3)
        ct, tag = seal(KEY, NONCE, aad, msg)
        print(f"seal a{al} m{ml} {ct.hex()} {tag.hex()}")
        print(f"open a{al} m{ml} pqc_done {msg.hex()}")
        print(f"open a{al} m{ml} pqc_gcm_tag_mismatch {ct.hex()}")


if __name__ == "__main__":
    self_check() if "--self-check" in sys.argv else main()
