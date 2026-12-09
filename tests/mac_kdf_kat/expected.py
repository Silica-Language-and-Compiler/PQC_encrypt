#!/usr/bin/env python3
"""Print the lines tests/mac_kdf_kat/main.silica must print, from Python's hmac module and RFC 5869."""
import hashlib
import hmac

HMAC_CASES = [(0, 0), (20, 50), (128, 1000), (129, 50), (200, 0)]
HKDF_CASES = [(0, 0, 42), (13, 10, 48), (13, 10, 49), (32, 0, 100), (13, 30, 300)]


def pattern(n, m, a):
    return bytes((m * i + a) % 256 for i in range(n))


def hkdf(name, salt, ikm, info, length):
    size = hashlib.new(name).digest_size
    prk = hmac.new(salt or bytes(size), ikm, name).digest()
    okm, block, i = b"", b"", 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([i]), name).digest()
        okm += block
        i += 1
    return okm[:length]


def main():
    for kl, ml in HMAC_CASES:
        key, msg = pattern(kl, 5, 1), pattern(ml, 7, 3)
        for bits in ("512", "384"):
            print(f"hmac{bits} k{kl} m{ml} {hmac.new(key, msg, 'sha' + bits).hexdigest()}")
            print(f"verify{bits} k{kl} m{ml} true false")
    for sl, il, ol in HKDF_CASES:
        salt, ikm, info = pattern(sl, 11, 2), pattern(22, 3, 9), pattern(il, 13, 4)
        for bits in ("384", "512"):
            print(f"hkdf{bits} s{sl} i{il} o{ol} {hkdf('sha' + bits, salt, ikm, info, ol).hex()}")
    # One byte more than 255 blocks: RFC 5869 forbids it, and the module must say so.
    print("hkdf384 s13 i10 o12241 :pqc_hkdf_output_too_long")
    print("hkdf512 s13 i10 o16321 :pqc_hkdf_output_too_long")


if __name__ == "__main__":
    main()
