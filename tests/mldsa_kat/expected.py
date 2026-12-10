#!/usr/bin/env python3
"""Print the lines tests/mldsa_kat must print.

The reference is a plain ML-DSA-87 written here from FIPS 204, so the test needs nothing outside Python's
standard library. It is not constant time: it is a reference, not an implementation to use.
`python3 expected.py --self-check` checks it against OpenSSL (3.5 or later) when `openssl` is installed: the
public key made from a seed, deterministic signatures byte for byte, and each side verifying the other's
signatures and refusing an altered one.
"""
import hashlib
import subprocess
import sys
import tempfile
from pathlib import Path

Q, D, TAU, LAMBDA, GAMMA1, GAMMA2, K, L, ETA, OMEGA = 8380417, 13, 60, 256, 1 << 19, (8380417 - 1) // 32, 8, 7, 2, 75
BETA = TAU * ETA


def brv8(i):
    return int(f"{i:08b}"[::-1], 2)


ZETAS = [pow(1753, brv8(i), Q) for i in range(256)]


def h(data, n):
    return hashlib.shake_256(data).digest(n)


def centered(x, alpha):
    """x mod± alpha: the representative in (-alpha/2, alpha/2]."""
    r = x % alpha
    return r - alpha if r > alpha // 2 else r


def ntt(w):
    w = list(w)
    m, length = 0, 128
    while length >= 1:
        for start in range(0, 256, 2 * length):
            m += 1
            z = ZETAS[m]
            for j in range(start, start + length):
                t = z * w[j + length] % Q
                w[j + length] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
        length //= 2
    return w


def inv_ntt(w):
    w = list(w)
    m, length = 256, 1
    while length < 256:
        for start in range(0, 256, 2 * length):
            m -= 1
            z = -ZETAS[m]
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % Q
                w[j + length] = z * (t - w[j + length]) % Q
        length *= 2
    return [x * 8347681 % Q for x in w]


def mul(a, b):
    return [x * y % Q for x, y in zip(a, b)]


def add(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def sub(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]


def rej_ntt_poly(seed):
    stream = hashlib.shake_128(seed).digest(168 * 8)
    out, i = [], 0
    while len(out) < 256:
        z = stream[i] + 256 * stream[i + 1] + 65536 * (stream[i + 2] & 127)
        if z < Q:
            out.append(z)
        i += 3
    return out


def rej_bounded_poly(seed):
    stream = hashlib.shake_256(seed).digest(136 * 8)
    out, i = [], 0
    while len(out) < 256:
        for half in (stream[i] % 16, stream[i] // 16):
            if half < 15 and len(out) < 256:
                out.append((2 - half % 5) % Q)
        i += 1
    return out


def expand_a(rho, r, s):
    return rej_ntt_poly(rho + bytes([s, r]))


def bit_pack(w, a, b):
    """BitPack: b - w_i (w_i taken as the centered representative), in bitlen(a + b) bits each."""
    width = (a + b).bit_length()
    bits = []
    for x in w:
        v = b - centered(x, Q) if b else x
        bits += [(v >> i) & 1 for i in range(width)]
    return bytes(sum(bits[8 * i + j] << j for j in range(8)) for i in range(len(bits) // 8))


def bit_unpack(data, a, b):
    width = (a + b).bit_length()
    bits = [(byte >> j) & 1 for byte in data for j in range(8)]
    vals = [sum(bits[i * width + j] << j for j in range(width)) for i in range(256)]
    return [(b - v) % Q for v in vals] if b else vals


def power2round(r):
    r0 = centered(r, 1 << D)
    return (r - r0) >> D, r0


def decompose(r):
    r0 = centered(r, 2 * GAMMA2)
    if r - r0 == Q - 1:
        return 0, r0 - 1
    return (r - r0) // (2 * GAMMA2), r0


def high_bits(r):
    return decompose(r)[0]


def low_bits(r):
    return decompose(r)[1]


def use_hint(hint, r):
    r1, r0 = decompose(r)
    if hint and r0 > 0:
        return (r1 + 1) % 16
    if hint and r0 <= 0:
        return (r1 - 1) % 16
    return r1


def norm(w):
    return max(abs(centered(x, Q)) for x in w)


def sample_in_ball(c_tilde):
    stream = hashlib.shake_256(c_tilde).digest(8 + 1024)
    signs = int.from_bytes(stream[:8], "little")
    c, pos = [0] * 256, 8
    for i in range(256 - TAU, 256):
        while stream[pos] > i:
            pos += 1
        j = stream[pos]
        pos += 1
        c[i] = c[j]
        c[j] = (1 - 2 * ((signs >> (i + TAU - 256)) & 1)) % Q
    return c


def keygen(xi):
    seed = h(xi + bytes([K, L]), 128)
    rho, rho1, key = seed[:32], seed[32:96], seed[96:]
    s1 = [rej_bounded_poly(rho1 + bytes([r, 0])) for r in range(L)]
    s2 = [rej_bounded_poly(rho1 + bytes([r + L, 0])) for r in range(K)]
    s1_hat = [ntt(p) for p in s1]
    t1, t0 = [], []
    for r in range(K):
        acc = [0] * 256
        for s in range(L):
            acc = add(acc, mul(expand_a(rho, r, s), s1_hat[s]))
        t = add(inv_ntt(acc), s2[r])
        pairs = [power2round(x) for x in t]
        t1.append([p[0] for p in pairs])
        t0.append([p[1] % Q for p in pairs])
    pk = rho + b"".join(bit_pack(p, 1023, 0) for p in t1)
    tr = h(pk, 64)
    sk = rho + key + tr + b"".join(bit_pack(p, ETA, ETA) for p in s1) + b"".join(bit_pack(p, ETA, ETA) for p in s2) + b"".join(bit_pack(p, 4095, 4096) for p in t0)
    return pk, sk


def sign_internal(sk, m_prime, rnd):
    rho, key, tr = sk[:32], sk[32:64], sk[64:128]
    s1 = [ntt(bit_unpack(sk[128 + 96 * i:128 + 96 * (i + 1)], ETA, ETA)) for i in range(L)]
    s2 = [ntt(bit_unpack(sk[800 + 96 * i:800 + 96 * (i + 1)], ETA, ETA)) for i in range(K)]
    t0 = [ntt(bit_unpack(sk[1568 + 416 * i:1568 + 416 * (i + 1)], 4095, 4096)) for i in range(K)]
    mu = h(tr + m_prime, 64)
    rho2 = h(key + rnd + mu, 64)
    kappa = 0
    while True:
        y = [bit_unpack(h(rho2 + (kappa + r).to_bytes(2, "little"), 640), GAMMA1 - 1, GAMMA1) for r in range(L)]
        y_hat = [ntt(p) for p in y]
        w = []
        for r in range(K):
            acc = [0] * 256
            for s in range(L):
                acc = add(acc, mul(expand_a(rho, r, s), y_hat[s]))
            w.append(inv_ntt(acc))
        w1 = [[high_bits(x) for x in p] for p in w]
        c_tilde = h(mu + b"".join(bit_pack(p, 15, 0) for p in w1), LAMBDA // 4)
        c_hat = ntt(sample_in_ball(c_tilde))
        z = [add(y[i], inv_ntt(mul(c_hat, s1[i]))) for i in range(L)]
        r = [sub(w[i], inv_ntt(mul(c_hat, s2[i]))) for i in range(K)]
        kappa += L
        if max(norm(p) for p in z) >= GAMMA1 - BETA or max(max(abs(low_bits(x)) for x in p) for p in r) >= GAMMA2 - BETA:
            continue
        ct0 = [inv_ntt(mul(c_hat, t0[i])) for i in range(K)]
        hint = [[int(high_bits(x) != high_bits((x + c) % Q)) for x, c in zip(r[i], ct0[i])] for i in range(K)]
        if max(norm(p) for p in ct0) >= GAMMA2 or sum(map(sum, hint)) > OMEGA:
            continue
        packed = bytearray(OMEGA + K)
        index = 0
        for i in range(K):
            for j in range(256):
                if hint[i][j]:
                    packed[index] = j
                    index += 1
            packed[OMEGA + i] = index
        return c_tilde + b"".join(bit_pack(p, GAMMA1 - 1, GAMMA1) for p in z) + bytes(packed)


def hint_unpack(y):
    hint = [[0] * 256 for _ in range(K)]
    index = 0
    for i in range(K):
        if y[OMEGA + i] < index or y[OMEGA + i] > OMEGA:
            return None
        first = index
        while index < y[OMEGA + i]:
            if index > first and y[index - 1] >= y[index]:
                return None
            hint[i][y[index]] = 1
            index += 1
    return hint if not any(y[index:OMEGA]) else None


def verify_internal(pk, m_prime, sig):
    if len(sig) != 4627 or len(pk) != 2592:
        return False
    rho = pk[:32]
    t1 = [bit_unpack(pk[32 + 320 * i:32 + 320 * (i + 1)], 1023, 0) for i in range(K)]
    c_tilde = sig[:64]
    z = [bit_unpack(sig[64 + 640 * i:64 + 640 * (i + 1)], GAMMA1 - 1, GAMMA1) for i in range(L)]
    hint = hint_unpack(sig[64 + 640 * L:])
    if hint is None or max(norm(p) for p in z) >= GAMMA1 - BETA:
        return False
    mu = h(h(pk, 64) + m_prime, 64)
    c_hat = ntt(sample_in_ball(c_tilde))
    z_hat = [ntt(p) for p in z]
    w1 = []
    for r in range(K):
        acc = [0] * 256
        for s in range(L):
            acc = add(acc, mul(expand_a(rho, r, s), z_hat[s]))
        approx = inv_ntt(sub(acc, mul(c_hat, ntt([x << D for x in t1[r]]))))
        w1.append([use_hint(hint[r][j], approx[j]) for j in range(256)])
    return c_tilde == h(mu + b"".join(bit_pack(p, 15, 0) for p in w1), LAMBDA // 4)


def framed(message, context=b""):
    """M' of ML-DSA.Sign and ML-DSA.Verify: 0, the context's length, the context, the message."""
    return bytes([0, len(context)]) + context + message


def pattern(n, m, a):
    return bytes((m * i + a) % 256 for i in range(n))


CASES = [(1, 0), (5, 33), (11, 200)]  # multiplier of the seed pattern, message length


def self_check():
    try:
        version = subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout
    except FileNotFoundError:
        print("openssl is not installed, so nothing was compared")
        return
    if "ML-DSA-87" not in subprocess.run(["openssl", "list", "-signature-algorithms"], capture_output=True, text=True).stdout:
        print(f"{version.strip()} has no ML-DSA-87, so nothing was compared")
        return
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)

        def run(*args, ok=True):
            return subprocess.run(["openssl", *args], check=ok, capture_output=True, cwd=tmp)

        for step, length in CASES:
            xi, message = pattern(32, step, 1), pattern(length, 7, 3)
            pk, sk = keygen(xi)
            run("genpkey", "-algorithm", "ML-DSA-87", "-pkeyopt", "hexseed:" + xi.hex(), "-out", "priv.pem")
            run("pkey", "-in", "priv.pem", "-pubout", "-outform", "DER", "-out", "pub.der")
            run("pkey", "-in", "priv.pem", "-pubout", "-out", "pub.pem")
            assert (tmp / "pub.der").read_bytes()[-2592:] == pk, "the public key differs from OpenSSL's"
            (tmp / "msg.bin").write_bytes(message)
            sig = sign_internal(sk, framed(message), bytes(32))
            run("pkeyutl", "-sign", "-inkey", "priv.pem", "-in", "msg.bin", "-out", "sig.bin", "-pkeyopt", "deterministic:1")
            assert (tmp / "sig.bin").read_bytes() == sig, "the deterministic signature differs from OpenSSL's"
            assert verify_internal(pk, framed(message), sig)
            run("pkeyutl", "-sign", "-inkey", "priv.pem", "-in", "msg.bin", "-out", "sig2.bin")
            assert verify_internal(pk, framed(message), (tmp / "sig2.bin").read_bytes()), "this reference refuses OpenSSL's hedged signature"
            bad = bytes([sig[100] ^ 1]) + sig[1:] if False else sig[:100] + bytes([sig[100] ^ 1]) + sig[101:]
            assert not verify_internal(pk, framed(message), bad) and not verify_internal(pk, framed(message + b"x"), sig)
            (tmp / "bad.bin").write_bytes(bad)
            assert run("pkeyutl", "-verify", "-pubin", "-inkey", "pub.pem", "-in", "msg.bin", "-sigfile", "bad.bin", ok=False).returncode != 0
            assert run("pkeyutl", "-verify", "-pubin", "-inkey", "pub.pem", "-in", "msg.bin", "-sigfile", "sig.bin", ok=False).returncode == 0
            for name, changed in malformed_hints(sig):
                assert not verify_internal(pk, framed(message), changed), "this reference accepts a signature with " + name
                (tmp / "bad.bin").write_bytes(changed)
                refused = run("pkeyutl", "-verify", "-pubin", "-inkey", "pub.pem", "-in", "msg.bin", "-sigfile", "bad.bin", ok=False).returncode != 0
                assert refused, "OpenSSL accepts a signature with " + name
    print(f"all {len(CASES)} cases agree with {version.strip()}: public keys from a seed, deterministic signatures byte for byte, verification both ways, and the refusal of 8 malformed hint encodings of each signature")


def malformed_hints(sig):
    """A valid signature with each of eight changes to its hint encoding, which HintBitUnpack must refuse.

    The hints are the last 83 bytes: 75 positions, then for each of the 8 rows the number of positions used up to
    and including that row. Every change leaves the rest of the signature as it was.
    """
    counts = sig[4619:4627]
    first = 0
    for row in range(8):
        if counts[row] - first >= 2:
            break
        first = counts[row]
    else:
        raise AssertionError("no row of this signature has two hints")
    assert counts[7] < 75 and 1 <= counts[0] and counts[1] < 75, "this signature cannot take every change"

    def change(*pairs):
        out = bytearray(sig)
        for at, value in pairs:
            out[at] = value
        return bytes(out)

    p = 4544 + first
    return [
        ("two hint positions swapped", change((p, sig[p + 1]), (p + 1, sig[p]))),
        ("a hint position repeated", change((p + 1, sig[p]))),
        ("the first unused hint position not zero", change((4544 + counts[7], 1))),
        ("the last hint position not zero", change((4618, 200))),
        ("a hint count of 76", change((4626, 76))),
        ("a hint count of 255", change((4626, 255))),
        ("a hint count above the next", change((4619, counts[1] + 1))),
        ("a hint moved to the next row", change((4619, counts[0] - 1))),
    ]


def main():
    for step, length in CASES:
        xi, message = pattern(32, step, 1), pattern(length, 7, 3)
        pk, sk = keygen(xi)
        sig = sign_internal(sk, framed(message), bytes(32))
        label = f"s{step} m{length}"
        print(f"keygen {label} pk {pk.hex()}")
        print(f"keygen {label} sk {sk.hex()}")
        print(f"sign {label} pqc_done {sig.hex()}")

        def verdict(ok):
            return "pqc_mldsa_valid" if ok else "pqc_mldsa_invalid"

        altered_message = bytes([message[0] ^ 1]) + message[1:] if message else message
        altered_sig = sig[:100] + bytes([sig[100] ^ 1]) + sig[101:]
        print(f"verify {label}: {verdict(verify_internal(pk, framed(message), sig))}")
        for name, changed in malformed_hints(sig):
            print(f"verify {label} with {name}: {verdict(verify_internal(pk, framed(message), changed))}")
        print(f"verify {label} under another context: {verdict(verify_internal(pk, framed(message, b'other'), sig))}")
        print(f"verify {label} against an altered message: {verdict(verify_internal(pk, framed(altered_message), sig))}")
        print(f"verify {label} an altered signature: {verdict(verify_internal(pk, framed(message), altered_sig))}")
        labelled = sign_internal(sk, framed(message, b"label"), bytes(32))
        print(f"sign {label} with context label: pqc_done {labelled.hex()}")
        print(f"verify {label} with context label: {verdict(verify_internal(pk, framed(message, b'label'), labelled))}, without it: {verdict(verify_internal(pk, framed(message), labelled))}")
        print(f"sign {label} with a context of 256 bytes: pqc_mldsa_context_too_long")
    print("random key pair, hedged signature: sign pqc_done, verify pqc_mldsa_valid")


if __name__ == "__main__":
    self_check() if "--self-check" in sys.argv else main()
