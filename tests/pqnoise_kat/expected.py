#!/usr/bin/env python3
"""Print the lines tests/pqnoise_kat must print.

The answers come from pqnoise_ref.py, a reference for the PQNoise handshakes and the session written from the
Noise specification and the PQNoise paper, run on the scenarios of cases.py. The Silica program runs the same
scenarios (gen_runner.py writes them into it), and `make` compares the two outputs.

`python3 expected.py --self-check` checks the reference itself:
  - its AES-256-GCM against the `cryptography` package, when that is installed;
  - every message of the four whole handshakes, the handshake hashes and the transport messages against
    clatter_transcript.txt, what the Rust crate Clatter 2.3.0 (with RustCrypto's ml-kem, aes-gcm and sha2)
    printed for the same keys and random bytes. `python3 expected.py --clatter-cases` prints the input that
    was given to it. Clatter is an outside comparison only: nothing here needs it to be present.
"""
import sys

sys.dont_write_bytecode = True
from pathlib import Path  # noqa: E402

import cases  # noqa: E402
import pqnoise_ref as ref  # noqa: E402

HERE = Path(__file__).resolve().parent
PATTERN_NAME = {cases.KK: "pqKK", cases.IK: "pqIK"}
MAX_COUNTER = 2**64 - 1


def pattern(n, m, a):
    return bytes((m * i + a) % 256 for i in range(n))


def key_pair(seed):
    return ref.mlkem.keygen(pattern(32, seed, 1), pattern(32, seed, 7))


def with_bad_coefficient(ek):
    """The key with its first 12-bit coefficient made 4095, which is not below q."""
    return bytes([255, ek[1] | 15]) + ek[2:]


def key_is_valid(ek):
    """FIPS 203 section 7.2: every 12-bit coefficient of the key is below q."""
    body = ek[:1536]
    for i in range(0, len(body), 3):
        a, b, c = body[i:i + 3]
        if a | (b & 15) << 8 >= ref.mlkem.Q or b >> 4 | c << 4 >= ref.mlkem.Q:
            return False
    return True


class Side:
    """One side as the Silica program sets it up: its keys, what it believes about the peer, its coins."""

    def __init__(self, c, initiator):
        self.c, self.initiator = c, initiator
        self.pattern = c["pat_i"] if initiator else c["pat_r"]
        ek, dk = key_pair(c["si"] if initiator else c["sr"])
        if c["poke"] == 3 and initiator:
            ek = with_bad_coefficient(ek)
        peer = key_pair(c["pi"] if initiator else c["pr"])[0]
        if (c["poke"] == 1 and initiator) or (c["poke"] == 3 and not initiator):
            peer = with_bad_coefficient(peer)
        knows_peer = initiator or self.pattern == cases.KK
        prologue = pattern(c["gn_i"], c["gi"], 2) if initiator else pattern(c["gn_r"], c["gr"], 2)
        self.coins = ref.seec(pattern(32, c["ki"] if initiator else c["kr"], 9), pattern(96, c["r1"] if initiator else c["r2"], 4))
        self.hs = ref.Handshake(PATTERN_NAME[self.pattern], initiator, prologue, (ek, dk), peer if knows_peer else None)
        self.stage = 1 if initiator else 2
        self.session = None

    def admitted(self, stage, length, least):
        if self.stage != stage:
            return "pqc_noise_out_of_turn"
        if length > ref.MAX_MESSAGE:
            return "pqc_noise_message_too_long"
        if length < least:
            return "pqc_noise_bad_message_length"
        return "pqc_done"

    def write(self, number, wire):
        """The answer and the message buffer afterwards."""
        at = cases.PAY_1[self.pattern] if number == 1 else cases.PAY_2
        answer = self.admitted(1 if number == 1 else 3, len(wire), at + 16)
        if answer != "pqc_done":
            return answer, wire
        hs = self.hs
        keys = [hs.rs] if number == 1 else [hs.re, hs.rs]
        if not all(key_is_valid(k) for k in keys):
            self.stage = 0
            return "pqc_mlkem_bad_encapsulation_key", bytes(len(wire))
        out = hs.write(wire[at:len(wire) - 16], self.coins[:96 if number == 1 else 64])
        assert len(out) == len(wire)
        self.stage = 4 if number == 1 else 5
        return "pqc_done", out

    def read(self, number, wire):
        """The answer and the message buffer afterwards: on pqc_done the payload is in it, decrypted."""
        at = cases.PAY_1[self.pattern] if number == 1 else cases.PAY_2
        answer = self.admitted(2 if number == 1 else 4, len(wire), at + 16)
        if answer != "pqc_done":
            return answer, wire, b""
        try:
            payload = self.hs.read(wire)
        except ref.TagMismatch:
            self.stage = 0
            return "pqc_gcm_tag_mismatch", bytes(len(wire)), b""
        self.stage = 3 if number == 1 else 5
        return "pqc_done", wire, payload

    def split(self):
        if self.stage != 5:
            return "pqc_noise_out_of_turn"
        self.send, self.receive, self.hash = self.hs.split()
        self.authenticated = self.initiator
        self.stage = 0
        return "pqc_done"

    def seal(self, plaintext):
        if self.send.n == MAX_COUNTER:
            return "pqc_noise_session_used_up", plaintext
        if len(plaintext) > ref.MAX_MESSAGE - 16:
            return "pqc_noise_message_too_long", plaintext
        return "pqc_done", self.send.encrypt_with_ad(b"", plaintext)

    def open(self, sealed):
        """The answer and the message buffer afterwards (the bytes before the tag)."""
        body = sealed[:-16]
        if self.receive.n == MAX_COUNTER:
            return "pqc_noise_session_used_up", body
        if len(body) > ref.MAX_MESSAGE - 16:
            return "pqc_noise_message_too_long", body
        try:
            plaintext = self.receive.decrypt_with_ad(b"", sealed)
        except ref.TagMismatch:
            return "pqc_gcm_tag_mismatch", body
        self.authenticated = True
        return "pqc_done", plaintext


def flipped(data, at):
    return data[:at] + bytes([data[at] ^ 1]) + data[at + 1:]


def boolean(value):
    return "true" if value else "false"


def buffer_for(c, number, pattern_of_writer):
    """The message buffer the writer starts from: zeros, with the payload at its place when it fits."""
    at = cases.PAY_1[pattern_of_writer] if number == 1 else cases.PAY_2
    n = c["n1"] if number == 1 else c["n2"]
    length = c["l1"] if number == 1 else c["l2"]
    payload = pattern(n, 7, 3) if number == 1 else pattern(n, 5, 6)
    if length < 0:
        length = at + n + 16
    wire = bytearray(length)
    if at + n <= length:
        wire[at:at + n] = payload
    return bytes(wire)


def exchange(c, number, writer, reader, lines):
    """One message: written, perhaps altered on the way, read. True when both steps were done."""
    name, v = c["name"], c["verbose"]
    who = "initiator" if number == 1 else "responder"
    if v:
        lines.append(f"{name} {who} coins {writer.coins.hex()}")
    if number == 2 and c["poke"] == 2:
        writer.hs.re = with_bad_coefficient(writer.hs.re)
    answer, wire = writer.write(number, buffer_for(c, number, writer.pattern))
    if answer != "pqc_done":
        lines.append(f"{name} message {number} {answer}")
        lines.append(f"{name} message {number} cleared {boolean(not any(wire))}")
        lines.append(f"{name} message {number} again {writer.write(number, wire)[0]}")
        return False
    lines.append(f"{name} message {number} pqc_done" + (f" {wire.hex()}" if v else ""))
    at = c["flip1"] if number == 1 else c["flip2"]
    if at >= 0:
        wire = flipped(wire, at)
    answer, wire, payload = reader.read(number, wire)
    if answer != "pqc_done":
        lines.append(f"{name} read {number} {answer}")
        lines.append(f"{name} read {number} cleared {boolean(not any(wire))}")
        lines.append(f"{name} read {number} again {reader.read(number, wire)[0]}")
        return False
    lines.append(f"{name} read {number} pqc_done" + (f" payload {payload.hex()}" if v else ""))
    if number == 1 and v:
        lines.append(f"{name} responder holds initiator key {reader.hs.rs.hex()}")
    return True


def show_authenticated(name, a, b, lines):
    lines.append(f"{name} initiator: peer authenticated {boolean(a.authenticated)}")
    lines.append(f"{name} responder: peer authenticated {boolean(b.authenticated)}")


def one_way(name, label, sender, receiver, plaintext, lines):
    answer, sealed = sender.seal(plaintext)
    lines.append(f"{name} {label} sealed {answer} {sealed.hex()}")
    if answer != "pqc_done":
        sealed += bytes(16)  # the buffer still holds the plaintext, and the receiver is given it with a tag of zeros
    answer, opened = receiver.open(sealed)
    lines.append(f"{name} {label} opened {answer} {opened.hex()}")


def transport(c, a, b, lines):
    name = c["name"]
    for k in range(2):
        one_way(name, f"transport {k} initiator to responder", a, b, pattern(c["t1"], 3, 5 + k), lines)
        show_authenticated(name, a, b, lines)
        one_way(name, f"transport {k} responder to initiator", b, a, pattern(c["t2"], 9, 1 + k), lines)
    # Two messages sealed in order, A then B, and what the receiver makes of them.
    _, sealed_a = a.seal(pattern(60, 3, 1))
    _, sealed_b = a.seal(pattern(60, 3, 2))

    def attempt(label, sealed):
        answer, after = b.open(sealed)
        lines.append(f"{name} refusals {label}: {answer} {after.hex()}")

    attempt("B before A", sealed_b)
    attempt("A with a byte changed", flipped(sealed_a, 5))
    attempt("A with its tag changed", flipped(sealed_a, 60))
    attempt("A", sealed_a)
    attempt("A again", sealed_a)
    attempt("B", sealed_b)
    attempt("B again", sealed_b)
    # A message longer than Noise allows.
    long_message = bytes(65520)
    lines.append(f"{name} too long: seal {a.seal(long_message)[0]}, open {b.open(long_message + bytes(16))[0]}")
    lines.append(f"{name} longest: seal {a.seal(bytes(65519))[0]}")
    # The last counter that may be used, and the one that may not.
    a.send.n = b.receive.n = MAX_COUNTER - 1
    one_way(name, "last counter", a, b, pattern(10, 3, 9), lines)
    one_way(name, "counter used up", a, b, pattern(10, 3, 9), lines)


def run(c):
    lines, name = [], c["name"]
    a, b = Side(c, True), Side(c, False)
    if exchange(c, 1, a, b, lines) and exchange(c, 2, b, a, lines):
        lines.append(f"{name} initiator split {a.split()}")
        lines.append(f"{name} responder split {b.split()}")
        lines.append(f"{name} initiator handshake hash {a.hash.hex()}")
        lines.append(f"{name} responder handshake hash {b.hash.hex()}")
        show_authenticated(name, a, b, lines)
        lines.append(f"{name} initiator split again {a.split()}")
        if c["transport"]:
            transport(c, a, b, lines)
    return lines


def turns():
    """The steps of a handshake asked for at the wrong time: each is refused and changes nothing."""
    lines = []
    c = cases.scenario("turns", cases.KK)
    m1, m2 = bytes(cases.PAY_1[cases.KK] + 16), bytes(cases.PAY_2 + 16)

    def show(label, side, steps):
        """steps: which of write 1, read 1, write 2, read 2 and split to ask for, in that order."""
        asked = {"w1": lambda: side.write(1, m1)[0], "r1": lambda: side.read(1, m1)[0], "w2": lambda: side.write(2, m2)[0],
                 "r2": lambda: side.read(2, m2)[0], "s": side.split}
        lines.append(f"turns {label}: " + " ".join(asked[step]() for step in steps.split()))

    never = Side(c, True)
    never.stage = 0
    show("never begun", never, "w1 r1 w2 r2 s")
    a, b = Side(c, True), Side(c, False)
    show("initiator at the start", a, "r1 w2 r2 s")
    show("responder at the start", b, "w1 w2 r2 s")
    answer, wire = a.write(1, buffer_for(c, 1, cases.KK))
    lines.append(f"turns message 1: {answer}")
    show("initiator after writing message 1", a, "w1 r1 w2 s")
    lines.append(f"turns read 1: {b.read(1, wire)[0]}")
    show("responder after reading message 1", b, "w1 r1 r2 s")
    answer, wire = b.write(2, buffer_for(c, 2, cases.KK))
    lines.append(f"turns message 2: {answer}")
    show("responder after writing message 2", b, "w1 r1 w2 r2")
    lines.append(f"turns read 2: {a.read(2, wire)[0]}")
    show("initiator after reading message 2", a, "w1 r1 w2 r2")
    lines.append(f"turns split: {a.split()} {b.split()}")
    lines.append(f"turns handshake hashes equal: {boolean(a.hash == b.hash)}")
    show("initiator after split", a, "w1 r1 w2 r2 s")
    show("responder after split", b, "w1 r1 w2 r2 s")
    # A message of a length that no message has is refused and leaves the handshake where it was.
    a, b = Side(c, True), Side(c, False)
    lines.append(f"turns message 1 one short: {b.read(1, bytes(cases.PAY_1[cases.KK] + 15))[0]}")
    lines.append(f"turns message 1 too long: {b.read(1, bytes(65536))[0]}")
    _, wire = a.write(1, buffer_for(c, 1, cases.KK))
    lines.append(f"turns message 1 after those: {b.read(1, wire)[0]}")
    _, wire = b.write(2, buffer_for(c, 2, cases.KK))
    lines.append(f"turns message 2 one short: {a.read(2, bytes(cases.PAY_2 + 15))[0]}")
    lines.append(f"turns message 2 too long: {a.read(2, bytes(65536))[0]}")
    lines.append(f"turns message 2 after those: {a.read(2, wire)[0]}")
    return lines


def random_round_trip():
    """Handshakes with random bytes from the system: only what does not depend on them is printed."""
    return [f"random {name}: first run true, second run true, handshake hashes differ true" for name in ("pqKK", "pqIK")]


WHOLE = [c for c in cases.SCENARIOS if c["verbose"]]


def clatter_values(c):
    """What the outside comparison prints for one whole handshake: label -> hex."""
    a, b = Side(c, True), Side(c, False)
    values = {}
    _, m1 = a.write(1, buffer_for(c, 1, a.pattern))
    values["message 1"] = m1.hex()
    values["responder read payload 1"] = b.read(1, m1)[2].hex()
    values["responder has initiator key"] = boolean(b.hs.rs == a.hs.s[0])
    _, m2 = b.write(2, buffer_for(c, 2, b.pattern))
    values["message 2"] = m2.hex()
    values["initiator read payload 2"] = a.read(2, m2)[2].hex()
    a.split()
    b.split()
    values["initiator handshake hash"], values["responder handshake hash"] = a.hash.hex(), b.hash.hex()
    for k in range(2):
        values[f"transport {k} initiator to responder"] = a.seal(pattern(40, 3, 5))[1].hex()
        b.receive.n += 1
        values[f"transport {k} responder to initiator"] = b.seal(pattern(25, 9, 1))[1].hex()
        a.receive.n += 1
    return values


def clatter_cases():
    """The input of the outside comparison: one line for each whole handshake, every field in hex."""
    def field(data):
        return data.hex() if data else "-"

    lines = []
    for c in WHOLE:
        a, b = Side(c, True), Side(c, False)
        parts = [pattern(c["gn_i"], c["gi"], 2), a.hs.s[0], a.hs.s[1], b.hs.s[0], b.hs.s[1], a.coins, b.coins[:64],
                 pattern(c["n1"], 7, 3), pattern(c["n2"], 5, 6), pattern(40, 3, 5), pattern(25, 9, 1)]
        lines.append(" ".join(["case", c["name"], PATTERN_NAME[c["pat_i"]]] + [field(p) for p in parts]))
    return lines


def self_check():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        key, ad, text = pattern(32, 5, 1), pattern(64, 3, 2), pattern(100, 7, 3)
        for n in (0, 1, 2**32, 2**64 - 2):
            assert AESGCM(key).encrypt(ref.gcm_nonce(n), text, ad) == ref.gcm_seal(key, n, ad, text), n
            assert ref.gcm_open(key, n, ad, ref.gcm_seal(key, n, ad, text)) == text
        print("AES-256-GCM with Noise's nonce matches the cryptography package")
    except ImportError:
        print("the cryptography package is not installed, so AES-256-GCM was not compared")
    transcript = HERE / "clatter_transcript.txt"
    if not transcript.exists():
        print("clatter_transcript.txt is not here, so nothing was compared with Clatter")
        return
    theirs, version = {}, ""
    for line in transcript.read_text().splitlines():
        words = line.split(" ")
        if words[0] in {c["name"] for c in WHOLE}:
            theirs[(words[0], " ".join(words[1:-1]))] = words[-1]
        elif line.strip():
            version = line.strip()
    compared = 0
    for c in WHOLE:
        for label, value in clatter_values(c).items():
            assert theirs.get((c["name"], label)) == value, f"{c['name']} {label} differs from Clatter's"
            compared += 1
    assert compared == len(theirs), "the transcript has lines that were not compared"
    print(f"all {compared} values of {len(WHOLE)} handshakes (pqKK and pqIK, both sides, every message, the handshake "
          f"hashes, transport messages both ways) match the transcript of {version}")


def main():
    for c in cases.SCENARIOS:
        print("\n".join(run(c)))
    print("\n".join(turns()))
    print("\n".join(random_round_trip()))


if __name__ == "__main__":
    if "--self-check" in sys.argv:
        self_check()
    elif "--clatter-cases" in sys.argv:
        print("\n".join(clatter_cases()))
    else:
        main()
