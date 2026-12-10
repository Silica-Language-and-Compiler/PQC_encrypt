#!/usr/bin/env python3
"""Print the lines tests/mlkem_kat must print.

The reference is a plain ML-KEM-1024 written here from FIPS 203, so the test needs nothing outside Python's
standard library. It is not constant time: it is a reference, not an implementation to use.
`python3 expected.py --self-check` checks it against OpenSSL (3.5 or later) when `openssl` is installed: the
encapsulation key made from a seed, OpenSSL decapsulating this reference's ciphertexts, this reference
decapsulating OpenSSL's, and both rejecting an altered ciphertext to the same key.
"""
import hashlib
import subprocess
import sys
import tempfile
from pathlib import Path

Q, N, K, ETA1, ETA2, DU, DV = 3329, 256, 4, 2, 2, 11, 5


def brv7(i):
    return int(f"{i:07b}"[::-1], 2)


ZETAS = [pow(17, brv7(i), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * brv7(i) + 1, Q) for i in range(128)]


def ntt(f):
    f = list(f)
    k, length = 1, 128
    while length >= 2:
        for start in range(0, 256, 2 * length):
            zeta = ZETAS[k]
            k += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def inv_ntt(f):
    f = list(f)
    k, length = 127, 2
    while length <= 128:
        for start in range(0, 256, 2 * length):
            zeta = ZETAS[k]
            k -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = zeta * (f[j + length] - t) % Q
        length *= 2
    return [x * 3303 % Q for x in f]


def multiply_ntts(f, g):
    h = [0] * 256
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * GAMMAS[i]) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def add(f, g):
    return [(a + b) % Q for a, b in zip(f, g)]


def sub(f, g):
    return [(a - b) % Q for a, b in zip(f, g)]


def sample_ntt(seed34):
    stream = hashlib.shake_128(seed34).digest(168 * 8)
    out, i = [], 0
    while len(out) < 256:
        d1 = stream[i] + 256 * (stream[i + 1] % 16)
        d2 = stream[i + 1] // 16 + 16 * stream[i + 2]
        if d1 < Q:
            out.append(d1)
        if d2 < Q and len(out) < 256:
            out.append(d2)
        i += 3
    return out


def bits_of(data):
    return [(byte >> j) & 1 for byte in data for j in range(8)]


def cbd(data, eta):
    b = bits_of(data)
    return [(sum(b[2 * i * eta + j] for j in range(eta)) - sum(b[2 * i * eta + eta + j] for j in range(eta))) % Q for i in range(256)]


def prf(eta, s, n):
    return hashlib.shake_256(s + bytes([n])).digest(64 * eta)


def byte_encode(f, d):
    bits = [(x >> j) & 1 for x in f for j in range(d)]
    return bytes(sum(bits[8 * i + j] << j for j in range(8)) for i in range(len(bits) // 8))


def byte_decode(data, d):
    b = bits_of(data)
    m = Q if d == 12 else 1 << d
    return [sum(b[i * d + j] << j for j in range(d)) % m for i in range(256)]


def compress(x, d):
    return ((2 * (x << d) + Q) // (2 * Q)) % (1 << d)


def decompress(y, d):
    return (y * Q + (1 << (d - 1))) >> d


def g(data):
    h = hashlib.sha3_512(data).digest()
    return h[:32], h[32:]


def h(data):
    return hashlib.sha3_256(data).digest()


def j(data):
    return hashlib.shake_256(data).digest(32)


def matrix_entry(rho, i, jj):
    """A[i][j], in the NTT domain."""
    return sample_ntt(rho + bytes([jj, i]))


def kpke_keygen(d):
    rho, sigma = g(d + bytes([K]))
    s = [ntt(cbd(prf(ETA1, sigma, n), ETA1)) for n in range(K)]
    e = [ntt(cbd(prf(ETA1, sigma, K + n), ETA1)) for n in range(K)]
    t = []
    for i in range(K):
        acc = e[i]
        for jj in range(K):
            acc = add(acc, multiply_ntts(matrix_entry(rho, i, jj), s[jj]))
        t.append(acc)
    ek = b"".join(byte_encode(p, 12) for p in t) + rho
    return ek, b"".join(byte_encode(p, 12) for p in s)


def kpke_encrypt(ek, m, r):
    t = [byte_decode(ek[384 * i:384 * (i + 1)], 12) for i in range(K)]
    rho = ek[384 * K:]
    y = [ntt(cbd(prf(ETA1, r, n), ETA1)) for n in range(K)]
    e1 = [cbd(prf(ETA2, r, K + n), ETA2) for n in range(K)]
    e2 = cbd(prf(ETA2, r, 2 * K), ETA2)
    u = []
    for i in range(K):
        acc = [0] * 256
        for jj in range(K):
            acc = add(acc, multiply_ntts(matrix_entry(rho, jj, i), y[jj]))
        u.append(add(inv_ntt(acc), e1[i]))
    mu = [decompress(bit, 1) for bit in byte_decode(m, 1)]
    acc = [0] * 256
    for i in range(K):
        acc = add(acc, multiply_ntts(t[i], y[i]))
    v = add(add(inv_ntt(acc), e2), mu)
    c1 = b"".join(byte_encode([compress(x, DU) for x in p], DU) for p in u)
    return c1 + byte_encode([compress(x, DV) for x in v], DV)


def kpke_decrypt(dk_pke, c):
    u = [[decompress(x, DU) for x in byte_decode(c[352 * i:352 * (i + 1)], DU)] for i in range(K)]
    v = [decompress(x, DV) for x in byte_decode(c[352 * K:], DV)]
    s = [byte_decode(dk_pke[384 * i:384 * (i + 1)], 12) for i in range(K)]
    acc = [0] * 256
    for i in range(K):
        acc = add(acc, multiply_ntts(s[i], ntt(u[i])))
    w = sub(v, inv_ntt(acc))
    return byte_encode([compress(x, 1) for x in w], 1)


def keygen(d, z):
    ek, dk_pke = kpke_keygen(d)
    return ek, dk_pke + ek + h(ek) + z


def encaps(ek, m):
    key, r = g(m + h(ek))
    return kpke_encrypt(ek, m, r), key


def decaps(dk, c):
    dk_pke, ek, hh, z = dk[:1536], dk[1536:3104], dk[3104:3136], dk[3136:]
    m = kpke_decrypt(dk_pke, c)
    key, r = g(m + hh)
    return key if kpke_encrypt(ek, m, r) == c else j(z + c)


def pattern(n, m, a):
    return bytes((m * i + a) % 256 for i in range(n))


CASES = [(1, 2), (5, 9), (11, 3)]  # multipliers of the seed patterns: (for d and z, for m)


def self_check():
    try:
        version = subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout
    except FileNotFoundError:
        print("openssl is not installed, so nothing was compared")
        return
    if "ML-KEM-1024" not in subprocess.run(["openssl", "list", "-kem-algorithms"], capture_output=True, text=True).stdout:
        print(f"{version.strip()} has no ML-KEM-1024, so nothing was compared")
        return
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)

        def run(*args):
            subprocess.run(["openssl", *args], check=True, capture_output=True, cwd=tmp)

        for sd, sm in CASES:
            d, z, m = pattern(32, sd, 1), pattern(32, sd, 7), pattern(32, sm, 5)
            ek, dk = keygen(d, z)
            run("genpkey", "-algorithm", "ML-KEM-1024", "-pkeyopt", "hexseed:" + (d + z).hex(), "-out", "priv.pem")
            run("pkey", "-in", "priv.pem", "-pubout", "-outform", "DER", "-out", "pub.der")
            run("pkey", "-in", "priv.pem", "-pubout", "-out", "pub.pem")
            assert (tmp / "pub.der").read_bytes()[-1568:] == ek, "the encapsulation key differs from OpenSSL's"
            ct, key = encaps(ek, m)
            (tmp / "ct.bin").write_bytes(ct)
            run("pkeyutl", "-decap", "-inkey", "priv.pem", "-in", "ct.bin", "-secret", "ss.bin")
            assert (tmp / "ss.bin").read_bytes() == key, "OpenSSL decapsulates this reference's ciphertext to another key"
            run("pkeyutl", "-encap", "-pubin", "-inkey", "pub.pem", "-out", "ct2.bin", "-secret", "ss2.bin")
            assert decaps(dk, (tmp / "ct2.bin").read_bytes()) == (tmp / "ss2.bin").read_bytes(), "this reference decapsulates OpenSSL's ciphertext to another key"
            bad = bytes([ct[0] ^ 1]) + ct[1:]
            (tmp / "bad.bin").write_bytes(bad)
            run("pkeyutl", "-decap", "-inkey", "priv.pem", "-in", "bad.bin", "-secret", "ss3.bin")
            assert (tmp / "ss3.bin").read_bytes() == decaps(dk, bad) != key, "an altered ciphertext is not rejected to the same key"
    print(f"all {len(CASES)} cases agree with {version.strip()}: keys from a seed, both directions, and implicit rejection")


def main():
    for sd, sm in CASES:
        d, z, m = pattern(32, sd, 1), pattern(32, sd, 7), pattern(32, sm, 5)
        ek, dk = keygen(d, z)
        ct, key = encaps(ek, m)
        bad = bytes([ct[0] ^ 1]) + ct[1:]
        label = f"d{sd} m{sm}"
        print(f"keygen {label} ek {ek.hex()}")
        print(f"keygen {label} dk {dk.hex()}")
        print(f"encaps {label} pqc_done ct {ct.hex()}")
        print(f"encaps {label} key {key.hex()}")
        print(f"decaps {label} pqc_done key {decaps(dk, ct).hex()}")
        print(f"decaps {label} pqc_done altered ciphertext key {decaps(dk, bad).hex()}")
        print(f"check {label} pqc_done")
        print(f"encaps {label} first coefficient made 4095: pqc_mlkem_bad_encapsulation_key")
        print(f"check {label} first coefficient made 4095: pqc_mlkem_bad_encapsulation_key")
        print(f"decaps {label} stored hash altered: pqc_mlkem_bad_decapsulation_key")
    print("random key pair: encaps pqc_done, decaps pqc_done, same secret: true")


if __name__ == "__main__":
    self_check() if "--self-check" in sys.argv else main()
