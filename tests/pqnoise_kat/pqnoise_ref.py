#!/usr/bin/env python3
"""A reference for the PQNoise handshakes pqKK and pqIK and the session that follows, for the known-answer tests.

It is written from two documents and from nothing in lib/:
  - The Noise Protocol Framework, revision 34 (noiseprotocol.org/noise.html): the SymmetricState and the
    CipherState of section 5, the AESGCM cipher and SHA512 hash functions of section 12, the handshake hash
    and Split.
  - Post Quantum Noise (Angel, Dowling, Huelsing, Schwabe, Weber, ACM CCS 2022): the patterns of figure 2 and
    the rules for the tokens e, s, ekem and skem (section 2.1 and algorithm 1), and PRP-SEEC (appendix E).

The handshake here is an interpreter of patterns written as lists of tokens, so that it shares no structure
with the Silica module, which writes each message out. ML-KEM-1024 and AES-256-GCM are the references of
tests/mlkem_kat and tests/aes_gcm_kat, which check themselves against OpenSSL and the `cryptography` package;
SHA-512 and HMAC are Python's.

It is not constant time and it keeps secrets in ordinary Python objects: it is a reference, not an
implementation to use.
"""
import hashlib
import hmac
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


mlkem = _load("pqc_mlkem_reference", HERE.parent / "mlkem_kat" / "expected.py")
aes = _load("pqc_aes_reference", HERE.parent / "aes_gcm_kat" / "expected.py")

HASHLEN, KEYLEN, TAGLEN, EKLEN, CTLEN = 64, 32, 16, 1568, 1568
MAX_NONCE = 2**64 - 1  # reserved by Noise: never used to encrypt
MAX_MESSAGE = 65535

# Figure 2 of the paper. `pre` lists the keys each side knows before the first message.
PATTERNS = {
    "pqKK": {"pre_initiator": ["s"], "pre_responder": ["s"], "messages": [["skem", "e"], ["ekem", "skem"]]},
    "pqIK": {"pre_initiator": [], "pre_responder": ["s"], "messages": [["skem", "e", "s"], ["ekem", "skem"]]},
}


def protocol_name(pattern):
    return f"Noise_{pattern}_MLKEM1024_AESGCM_SHA512".encode()


class TagMismatch(Exception):
    pass


class UsedUp(Exception):
    pass


def hkdf(chaining_key, ikm, outputs):
    """Noise section 4.3: HKDF with HMAC-SHA-512, two or three outputs of HASHLEN bytes."""
    temp = hmac.new(chaining_key, ikm, hashlib.sha512).digest()
    out, last = [], b""
    for i in range(1, outputs + 1):
        last = hmac.new(temp, last + bytes([i]), hashlib.sha512).digest()
        out.append(last)
    return out


def gcm_nonce(n):
    """Noise section 12.4: 32 bits of zeros, then the 64-bit counter, big-endian."""
    return bytes(4) + n.to_bytes(8, "big")


def gcm_seal(key, n, ad, plaintext):
    ct, tag = aes.seal(key, gcm_nonce(n), ad, plaintext)
    return ct + tag


def gcm_open(key, n, ad, sealed):
    if len(sealed) < TAGLEN:
        raise TagMismatch
    ct, tag = sealed[:-TAGLEN], sealed[-TAGLEN:]
    # AES-GCM decrypts with the same key stream it encrypts with: sealing the ciphertext gives the plaintext,
    # and the tag is computed over the ciphertext, so it is checked by sealing the plaintext again.
    plaintext, _ = aes.seal(key, gcm_nonce(n), ad, ct)
    again, expected = aes.seal(key, gcm_nonce(n), ad, plaintext)
    assert again == ct
    if not hmac.compare_digest(expected, tag):
        raise TagMismatch
    return plaintext


class CipherState:
    """Noise section 5.1."""

    def __init__(self, key=None):
        self.k, self.n = key, 0

    def has_key(self):
        return self.k is not None

    def encrypt_with_ad(self, ad, plaintext):
        if self.k is None:
            return plaintext
        if self.n == MAX_NONCE:
            raise UsedUp
        out = gcm_seal(self.k, self.n, ad, plaintext)
        self.n += 1
        return out

    def decrypt_with_ad(self, ad, ciphertext):
        if self.k is None:
            return ciphertext
        if self.n == MAX_NONCE:
            raise UsedUp
        out = gcm_open(self.k, self.n, ad, ciphertext)  # n is not advanced when this fails
        self.n += 1
        return out


class SymmetricState:
    """Noise section 5.2."""

    def __init__(self, name):
        self.h = name.ljust(HASHLEN, b"\0") if len(name) <= HASHLEN else hashlib.sha512(name).digest()
        self.ck = self.h
        self.cipher = CipherState()

    def mix_hash(self, data):
        self.h = hashlib.sha512(self.h + data).digest()

    def mix_key(self, ikm):
        self.ck, temp_k = hkdf(self.ck, ikm, 2)
        self.cipher = CipherState(temp_k[:KEYLEN])

    def mix_key_and_hash(self, ikm):
        self.ck, temp_h, temp_k = hkdf(self.ck, ikm, 3)
        self.mix_hash(temp_h)
        self.cipher = CipherState(temp_k[:KEYLEN])

    def encrypt_and_hash(self, plaintext):
        out = self.cipher.encrypt_with_ad(self.h, plaintext)
        self.mix_hash(out)
        return out

    def decrypt_and_hash(self, ciphertext):
        out = self.cipher.decrypt_with_ad(self.h, ciphertext)
        self.mix_hash(ciphertext)
        return out

    def split(self):
        k1, k2 = hkdf(self.ck, b"", 2)
        return CipherState(k1[:KEYLEN]), CipherState(k2[:KEYLEN])


def seec(seec_key, random_bytes):
    """PRP-SEEC (appendix E of the paper): GenRand(sk, r) = PRP.enc(sk, r), with AES-256 as the PRP, applied
    to each 16-byte block of r. Returns the coins."""
    assert len(random_bytes) % 16 == 0
    round_keys = aes.expand_key(seec_key)
    return b"".join(aes.encrypt_block(round_keys, random_bytes[i:i + 16]) for i in range(0, len(random_bytes), 16))


class Handshake:
    """One side of a handshake. `static` is (ek, dk) or None; `remote_static` is the peer's ek or None.

    `coins` are the random bytes the side will use, already passed through SEEC, taken in the order the tokens
    need them: 32 for each encapsulation, 64 (d, then z) for the ephemeral key pair."""

    def __init__(self, pattern, initiator, prologue, static, remote_static):
        self.pattern, self.initiator = PATTERNS[pattern], initiator
        self.s, self.rs, self.e, self.re = static, remote_static, None, None
        self.state = SymmetricState(protocol_name(pattern))
        self.state.mix_hash(prologue)
        for token in self.pattern["pre_initiator"]:
            assert token == "s"
            self.state.mix_hash(self.s[0] if initiator else self.rs)
        for token in self.pattern["pre_responder"]:
            assert token == "s"
            self.state.mix_hash(self.rs if initiator else self.s[0])
        self.turn = 0

    def my_turn_to_write(self):
        return (self.turn % 2 == 0) == self.initiator

    def write(self, payload, coins):
        assert self.my_turn_to_write() and self.turn < len(self.pattern["messages"])
        coins, out, st = bytearray(coins), b"", self.state
        for token in self.pattern["messages"][self.turn]:
            if token == "e":
                d, z = bytes(coins[:32]), bytes(coins[32:64])
                del coins[:64]
                self.e = mlkem.keygen(d, z)
                st.mix_hash(self.e[0])
                out += self.e[0]
            elif token == "s":
                out += st.encrypt_and_hash(self.s[0])
            elif token == "ekem":
                ct, secret = mlkem.encaps(self.re, bytes(coins[:32]))
                del coins[:32]
                st.mix_hash(ct)
                st.mix_key(secret)
                out += ct
            elif token == "skem":
                ct, secret = mlkem.encaps(self.rs, bytes(coins[:32]))
                del coins[:32]
                out += st.encrypt_and_hash(ct)
                st.mix_key_and_hash(secret)
            else:
                raise ValueError(token)
        assert not coins, "coins left over"
        out += st.encrypt_and_hash(payload)
        assert len(out) <= MAX_MESSAGE
        self.turn += 1
        return out

    def read(self, message):
        assert not self.my_turn_to_write() and self.turn < len(self.pattern["messages"])
        st, at = self.state, 0

        def take(n):
            nonlocal at
            if at + n > len(message):
                raise ValueError("message too short")
            part = message[at:at + n]
            at += n
            return part

        def sealed(n):
            return n + TAGLEN if st.cipher.has_key() else n

        for token in self.pattern["messages"][self.turn]:
            if token == "e":
                self.re = take(EKLEN)
                st.mix_hash(self.re)
            elif token == "s":
                self.rs = st.decrypt_and_hash(take(sealed(EKLEN)))
            elif token == "ekem":
                ct = take(CTLEN)
                st.mix_hash(ct)
                st.mix_key(mlkem.decaps(self.e[1], ct))
            elif token == "skem":
                ct = st.decrypt_and_hash(take(sealed(CTLEN)))
                st.mix_key_and_hash(mlkem.decaps(self.s[1], ct))
            else:
                raise ValueError(token)
        payload = st.decrypt_and_hash(message[at:])
        self.turn += 1
        return payload

    def finished(self):
        return self.turn == len(self.pattern["messages"])

    def split(self):
        """(the cipher this side sends with, the cipher it receives with, the handshake hash)."""
        assert self.finished()
        first, second = self.state.split()
        return (first, second, self.state.h) if self.initiator else (second, first, self.state.h)
