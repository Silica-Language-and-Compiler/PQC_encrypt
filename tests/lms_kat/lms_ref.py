"""A plain reference for HSS/LMS (RFC 8554, and the SHA-256/192 and SHAKE256 parameter sets of RFC 9858).

It is written from the RFCs, for tests only: it verifies signatures, and it can make keys and signatures for small
trees from a seed (RFC 8554, Appendix A) so that tests can cover parameter sets the published vectors do not. It is
not constant time and keeps no signing state: it is a reference, not an implementation to use.
"""
import hashlib
import struct

D_PBLC, D_MESG, D_LEAF, D_INTR = 0x8080, 0x8181, 0x8282, 0x8383

# LM-OTS typecode -> (hash, n, w, p, ls). RFC 8554 Table 1 and RFC 9858.
LMOTS = {
    1: ("sha256", 32, 1, 265, 7), 2: ("sha256", 32, 2, 133, 6), 3: ("sha256", 32, 4, 67, 4), 4: ("sha256", 32, 8, 34, 0),
    5: ("sha256", 24, 1, 200, 8), 6: ("sha256", 24, 2, 101, 6), 7: ("sha256", 24, 4, 51, 4), 8: ("sha256", 24, 8, 26, 0),
    9: ("shake", 32, 1, 265, 7), 10: ("shake", 32, 2, 133, 6), 11: ("shake", 32, 4, 67, 4), 12: ("shake", 32, 8, 34, 0),
    13: ("shake", 24, 1, 200, 8), 14: ("shake", 24, 2, 101, 6), 15: ("shake", 24, 4, 51, 4), 16: ("shake", 24, 8, 26, 0),
}
# LMS typecode -> (hash, m, h). RFC 8554 Table 2 and RFC 9858.
LMS = {}
for base, (fam, m) in {5: ("sha256", 32), 10: ("sha256", 24), 15: ("shake", 32), 20: ("shake", 24)}.items():
    for k, h in enumerate((5, 10, 15, 20, 25)):
        LMS[base + k] = (fam, m, h)


def H(fam, n, data):
    if fam == "sha256":
        return hashlib.sha256(data).digest()[:n]
    return hashlib.shake_256(data).digest(n)


def u32(x):
    return struct.pack(">I", x)


def u16(x):
    return struct.pack(">H", x)


def coef(s, i, w):
    return ((1 << w) - 1) & (s[(i * w) // 8] >> (8 - (w * (i % (8 // w)) + w)))


def cksm(q, n, w, ls):
    total = sum((1 << w) - 1 - coef(q, i, w) for i in range(n * 8 // w))
    return u16((total << ls) & 0xFFFF)


class Invalid(Exception):
    pass


def ots_candidate(ots_sig, ots_type, msg, I, q, families):
    """RFC 8554 Algorithm 4b."""
    if len(ots_sig) < 4 or struct.unpack(">I", ots_sig[:4])[0] != ots_type or ots_type not in LMOTS:
        raise Invalid
    fam, n, w, p, ls = LMOTS[ots_type]
    if fam not in families or len(ots_sig) != 4 + n * (p + 1):
        raise Invalid
    C = ots_sig[4:4 + n]
    y = [ots_sig[4 + n + i * n:4 + n + (i + 1) * n] for i in range(p)]
    Q = H(fam, n, I + u32(q) + u16(D_MESG) + C + msg)
    qc = Q + cksm(Q, n, w, ls)
    z = []
    for i in range(p):
        tmp = y[i]
        for j in range(coef(qc, i, w), (1 << w) - 1):
            tmp = H(fam, n, I + u32(q) + u16(i) + bytes([j]) + tmp)
        z.append(tmp)
    return H(fam, n, I + u32(q) + u16(D_PBLC) + b"".join(z))


def lms_parse_sig(s):
    """Splits an LMS signature off the front of s; returns (signature, rest)."""
    if len(s) < 8:
        raise Invalid
    ots_type = struct.unpack(">I", s[4:8])[0]
    if ots_type not in LMOTS:
        raise Invalid
    _, n, _, p, _ = LMOTS[ots_type]
    at = 8 + n * (p + 1)
    if len(s) < at + 4:
        raise Invalid
    lms_type = struct.unpack(">I", s[at:at + 4])[0]
    if lms_type not in LMS:
        raise Invalid
    _, m, h = LMS[lms_type]
    end = at + 4 + m * h
    if len(s) < end:
        raise Invalid
    return s[:end], s[end:]


def lms_parse_pub(s):
    if len(s) < 8:
        raise Invalid
    lms_type = struct.unpack(">I", s[:4])[0]
    if lms_type not in LMS:
        raise Invalid
    end = 24 + LMS[lms_type][1]
    if len(s) < end:
        raise Invalid
    return s[:end], s[end:]


def lms_verify(msg, pub, sig, families):
    """RFC 8554 Algorithms 6 and 6a."""
    if len(pub) < 8:
        raise Invalid
    pubtype, ots_type = struct.unpack(">II", pub[:8])
    if pubtype not in LMS:
        raise Invalid
    fam, m, h = LMS[pubtype]
    if fam not in families or len(pub) != 24 + m:
        raise Invalid
    I, T1 = pub[8:24], pub[24:24 + m]
    if len(sig) < 8:
        raise Invalid
    q, otssigtype = struct.unpack(">II", sig[:8])
    if otssigtype != ots_type or otssigtype not in LMOTS:
        raise Invalid
    ofam, n, _, p, _ = LMOTS[otssigtype]
    if ofam != fam or n != m:  # one hash function and one output length throughout (SP 800-208)
        raise Invalid
    if len(sig) < 12 + n * (p + 1):
        raise Invalid
    sigtype = struct.unpack(">I", sig[8 + n * (p + 1):12 + n * (p + 1)])[0]
    if sigtype != pubtype:
        raise Invalid
    if q >= (1 << h) or len(sig) != 12 + n * (p + 1) + m * h:
        raise Invalid
    path = [sig[12 + n * (p + 1) + i * m:12 + n * (p + 1) + (i + 1) * m] for i in range(h)]
    Kc = ots_candidate(sig[4:8 + n * (p + 1)], otssigtype, msg, I, q, families)
    node = (1 << h) + q
    tmp = H(fam, m, I + u32(node) + u16(D_LEAF) + Kc)
    i = 0
    while node > 1:
        if node & 1:
            tmp = H(fam, m, I + u32(node // 2) + u16(D_INTR) + path[i] + tmp)
        else:
            tmp = H(fam, m, I + u32(node // 2) + u16(D_INTR) + tmp + path[i])
        node //= 2
        i += 1
    return tmp == T1


def hss_verify(msg, pub, sig, families=("sha256", "shake")):
    """RFC 8554 section 6.3. Returns True or False; a malformed input is False."""
    try:
        if len(pub) < 4 or len(sig) < 4:
            return False
        L = struct.unpack(">I", pub[:4])[0]
        nspk = struct.unpack(">I", sig[:4])[0]
        if not 1 <= L <= 8 or nspk + 1 != L:
            return False
        rest = sig[4:]
        sigs, pubs = [], []
        for _ in range(nspk):
            s, rest = lms_parse_sig(rest)
            k, rest = lms_parse_pub(rest)
            sigs.append(s)
            pubs.append(k)
        last, rest = lms_parse_sig(rest)
        if rest:
            return False
        key = pub[4:]
        for s, k in zip(sigs, pubs):
            if not lms_verify(k, key, s, families):
                return False
            key = k
        return lms_verify(msg, key, last, families)
    except Invalid:
        return False


# --- making keys and signatures for tests (RFC 8554 Appendix A) ------------------------------------------------------

def ots_private(fam, n, p, I, q, seed):
    return [H(fam, n, I + u32(q) + u16(i) + b"\xff" + seed) for i in range(p)]


def ots_public(ots_type, I, q, seed):
    fam, n, w, p, _ = LMOTS[ots_type]
    z = []
    for i, tmp in enumerate(ots_private(fam, n, p, I, q, seed)):
        for j in range((1 << w) - 1):
            tmp = H(fam, n, I + u32(q) + u16(i) + bytes([j]) + tmp)
        z.append(tmp)
    return H(fam, n, I + u32(q) + u16(D_PBLC) + b"".join(z))


def ots_sign(ots_type, I, q, seed, msg, C):
    fam, n, w, p, ls = LMOTS[ots_type]
    Q = H(fam, n, I + u32(q) + u16(D_MESG) + C + msg)
    qc = Q + cksm(Q, n, w, ls)
    y = []
    for i, tmp in enumerate(ots_private(fam, n, p, I, q, seed)):
        for j in range(coef(qc, i, w)):
            tmp = H(fam, n, I + u32(q) + u16(i) + bytes([j]) + tmp)
        y.append(tmp)
    return u32(ots_type) + C + b"".join(y)


class LmsKey:
    """An LMS key pair built from a seed, with its whole tree kept so that any leaf can sign."""

    def __init__(self, lms_type, ots_type, I, seed):
        self.lms_type, self.ots_type, self.I, self.seed = lms_type, ots_type, I, seed
        fam, m, h = LMS[lms_type]
        self.fam, self.m, self.h = fam, m, h
        self.nodes = {}
        for q in range(1 << h):
            k = ots_public(ots_type, I, q, seed)
            self.nodes[(1 << h) + q] = H(fam, m, I + u32((1 << h) + q) + u16(D_LEAF) + k)
        for r in range((1 << h) - 1, 0, -1):
            self.nodes[r] = H(fam, m, I + u32(r) + u16(D_INTR) + self.nodes[2 * r] + self.nodes[2 * r + 1])

    def public(self):
        return u32(self.lms_type) + u32(self.ots_type) + self.I + self.nodes[1]

    def sign(self, q, msg):
        n = LMOTS[self.ots_type][1]
        C = H(self.fam, n, b"C" + self.seed + u32(q) + msg)  # any n bytes do; derived here so tests are repeatable
        ots = ots_sign(self.ots_type, self.I, q, self.seed, msg, C)
        node = (1 << self.h) + q
        path = b""
        while node > 1:
            path += self.nodes[node ^ 1]
            node //= 2
        return u32(q) + ots + u32(self.lms_type) + path


def hss_sign(keys, qs, msg):
    """An HSS public key and signature from a list of LMS keys (top first) and the leaf each one signs with."""
    pub = u32(len(keys)) + keys[0].public()
    sig = u32(len(keys) - 1)
    for i in range(len(keys) - 1):
        sig += keys[i].sign(qs[i], keys[i + 1].public()) + keys[i + 1].public()
    sig += keys[-1].sign(qs[-1], msg)
    return pub, sig
