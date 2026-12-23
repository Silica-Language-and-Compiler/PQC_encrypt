#!/usr/bin/env python3
"""Test of the partner protocol (docs/partner-protocol.md, "The partner protocol as built"): the driver.

    python3 tests/partner_actor_kat/driver.py <program>      prints the checks, one line each
    python3 tests/partner_actor_kat/driver.py --expected     prints what they must be

The program (main.silica) is the extension behind a link on standard input and output. This driver plays everything
outside it, with the references of the other tests and nothing from lib/: PQNoise (tests/pqnoise_kat/pqnoise_ref.py,
itself checked against Clatter), ML-KEM-1024 (tests/mlkem_kat) and ML-DSA-87 (tests/mldsa_kat). So the frames,
prologues, commands and tokens of the protocol are checked against a second implementation, written from the
document.

The driver is also someone on the link who has none of the peers' keys and has seen their frames: it sends calls and
message 1 under a peer's fingerprint, a recorded message 1 again, refusals and a false message 2 with the number of
a session or of a handshake, and transport messages again, altered and out of order. After each, the session must
still carry a message each way, and a handshake must still finish. It also keeps silent where a peer would answer,
to see the limits of time: a handshake that is not answered, one that is not confirmed, a probe.

It is a temporary peer's recordings too: a message 1 of pqIK that the device took once, sent again while that peer
has a session, while its new handshake waits for its confirmation, and after the device was started again.

And it is someone who knows the controller's public encapsulation key and reaches an armed device before the
controller confirms its offer: it sends an offer under the controller's fingerprint with an ML-DSA-87 key and an
epoch of its own. The device must hold it and believe none of it, and reject it when the controller confirms its
own offer in a session.

With PQC_PRIOR_WIRE=1 the driver speaks the protocol as it was before calls and challenges (message 1 with no
tag, no call), with PQC_PRIOR_WIRE=2 as it was before the watchword (pqIK message 1 with no hail and no
watchword), and with PQC_PRIOR_WIRE=3 as it was before an offer and new_controller carried the controller's epoch.
In each it goes on after a check that fails: that is how the checks of what someone on the link can do
are shown to fail on a program built before those were closed.

Three scenarios, each in a directory of its own, each with at least one restart of the program in the middle:
  device      the program is a device (:pqc_partner). The driver is its controller C, a second controller X,
              listed peers P and Q, a stranger S and temporary peers T, U and V. When C hands the device to X
              (new_controller), the sessions C authorised (P's, which it listed, and V's, whose token it signed) must
              end, and C's trust list must be gone, also after a restart.
  controller  the program is a controller (:pqc_controller and its :pqc_partner). The driver is its devices D1,
              D2 and D3, a temporary peer T and a new controller X; W, a device the program expects, and Z, one it
              does not; and D4, enrolled in a last run in which the platform does not destroy a KEK, so that the
              partner store refuses the registry.
  stores      the program is a device whose platform does not destroy a KEK in two of its four runs (the
              wrapper's test hook, PQC_KEK_TEST_KEEP: the test is built with PQC_KEK_TEST_HOOKS=1), so that a
              change of a store fails and the store goes out of use: a wipe must not be answered or told as done,
              and an actor whose store is out of use must say so, and not that it has nothing.
Every line is a check that passed ("ok") or what went wrong. Afterwards the stores the program made are removed,
with their KEKs (tools/forget_test_store.py).
"""
import hashlib
import hmac
import importlib.util
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
TIMEOUT = 120
PRIOR = os.environ.get("PQC_PRIOR_WIRE") == "1"
NO_WORD = os.environ.get("PQC_PRIOR_WIRE") in ("1", "2")
NO_EPOCH = os.environ.get("PQC_PRIOR_WIRE") == "3"   # offers and new_controller as before they carried an epoch
GO_ON = os.environ.get("PQC_GO_ON") == "1"   # go on after a check that fails (to see every check an older program fails)


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --- the checks, in order ------------------------------------------------------------------------------------------

CHECKS = [
    # device
    "device: an identity is made",
    "device: before setup, the status names nothing",
    "device: setup answers the fingerprint of the identity",
    "device: a message to a peer that is not listed is refused",
    "device: an offer to a device that is not armed is refused (1: not trusted), and it has no controller",
    "device: armed for one controller's fingerprint, an offer from another is refused (1), and it has no controller",
    "device: an offer under the expected fingerprint is answered and held, not believed: the device has no controller, and its epoch is as it was",
    "device: while an offer is held, a token signed by its ML-DSA-87 key is refused (5), the program cannot send to that controller, and its messages are not delivered",
    "device: the controller confirms its own offer, and the device holds one with another ML-DSA-87 key and epoch: answered (1), the listener is told the enrollment is rejected, and the device has no controller and is not armed",
    "device: an offer that differs from the controller's in its epoch alone is rejected the same way",
    "device: started again while an offer is held, the device holds nothing and is not armed: the controller's call and its offer are refused (1)",
    "device: the offer of the controller it is armed for is answered with the device's key, the offer's number and the manifest",
    "device: when the controller confirms that offer in a session, the device answers (0) and the listener is told of the enrollment; a second confirmation is answered (2: no offer is held)",
    "device: a second offer is refused (3: enrolled)",
    "device: a device that has a controller cannot be armed for another",
    "device: the status names the controller, and the epoch of its offer",
    "device: newly enrolled, a token the controller had ended before the offer is refused (5)",
    "device: the controller's handshake is answered",
    "device: a trust list is obeyed and answered (done)",
    "device: the listener is told the command was obeyed",
    "device: a command with an old epoch is answered (1: old)",
    "device: a malformed command is answered (2: malformed)",
    "device: a message to a listed peer begins a handshake",
    "device: the device's message 1 follows its call and the peer's challenge, with the tag of the challenge's key",
    "device: the device confirms first, then sends the message",
    "device: the program is answered once the message is with the link",
    "device: a message from the peer is delivered, with its permissions",
    "device: a stranger's call and its message 1 are refused (1: not trusted)",
    "device: two listed peers' handshakes at once are both answered",
    "device: the first handshake goes on",
    "device: crossed handshakes: the lower fingerprint's goes on and the message goes",
    "device: a forged call is answered with at most 4 challenges a tick, and costs nothing else",
    "device: a forged message 1 under a peer's fingerprint is dropped (no message 2), and the peer's session goes on",
    "device: the message 1 of a session, sent again, is dropped, and the session goes on",
    "device: a forged refusal with a session's number is answered with a probe; the peer answers it, and nothing is told",
    "device: the sessions go on after the forged refusals",
    "device: a forged message 1 does not take the place of a peer's handshake that waits for its confirmation",
    "device: a forged message 1 where there is no session does not make the device's messages wait",
    "device: a temporary peer's message 1 under a listed peer's fingerprint, which nothing proves, does not make them wait either",
    "device: when the link loses a peer, a handshake that peer began and has not confirmed stays, and its confirmation opens",
    "device: a challenge lasts 16 ticks: a message 1 that answers it later is dropped, and the next call is sent a new one",
    "device: a refusal with the number of a handshake the device began does not end it",
    "device: a false message 2 does not end it either: the peer's own is read, and the message goes",
    "device: a handshake that is not answered ends by itself: no_answer, with the reason of the refusal that came",
    "device: a peer's handshake that is never confirmed is forgotten, and the message that waited goes in one of the device's own",
    "device: a transport message sent again is dropped, and the session goes on",
    "device: an altered message and one out of order are dropped, and the message that is due still opens",
    "device: a peer's new handshake leaves its session until it is confirmed, and only the newest is kept",
    "device: once its confirmation opens, the new session takes the old one's place",
    "device: a peer that does not answer the probe has lost the session: it is ended, and the listener is told after the limit",
    "device: the next message to that peer begins a new handshake",
    "device: a token with an altered signature is refused (5)",
    "device: a token for another key is refused (5)",
    "device: a token signed by another controller is refused (5)",
    "device: a token whose last epoch has passed is refused (5)",
    "device: a second temporary peer's message 1 while one is read is refused (2: busy)",
    "device: a temporary peer with a good token is answered",
    "device: a message 1 under its fingerprint with no good token does not take its handshake's place",
    "device: its message is delivered as temporary, with the token's permissions",
    "device: a temporary peer's message 1 with another watchword than the device's is dropped, unread",
    "device: a recorded message 1 of a temporary peer that has a session is dropped (no message 2), and the session goes on",
    "device: a new message 1 of a temporary peer is read beside its handshake that waits; a third is refused (2: busy)",
    "device: a recorded message 1 does not take the place of that peer's handshake that waits for its confirmation",
    "device: a new message 1 of that temporary peer is still answered, and its session carries a message",
    "device: after 32 temporary handshakes the watchword is another, and a recording with the old one is dropped",
    "device: as a temporary peer it hails first, and its message 1 carries the watchword it was given",
    "device: its pqIK handshake is finished: it confirms first, then sends the message, and the program is answered",
    "device: given another watchword, it makes message 1 again under a new number, and that handshake is finished",
    "device: rekey is obeyed",
    "device: the temporary peer's session ended with the epoch (4: no session)",
    "device: revoke is obeyed, and the revoked peer is refused (1)",
    "device: the status shows the epoch and the trust list",
    "device: the program ends",
    "device: after a restart, the pin, the epoch and the trust list are back",
    "device: after a restart the watchword is another, and a recorded message 1 is dropped before any work",
    "device: after a restart, a message in a session the device lost is answered with a new handshake",
    "device: after a restart, a listed peer's handshake and message go through",
    "device: on a link that names connections, answers go back on the frame's connection, and the link is told whose it is only once the handshake is finished",
    "device: rekey of a named peer ends that peer's session, and no other's: a temporary peer's goes on",
    "device: new_controller is obeyed, and the old controller is refused (1)",
    "device: new_controller ends what the old controller authorised: a listed peer's session and a temporary peer's (4: no session)",
    "device: the old controller's trust list is gone, and the peer it listed is refused (1)",
    "device: the status names the new controller, and the epoch the command gave for it",
    "device: moved, a token the new controller had ended before is refused (5)",
    "device: after a restart, the new controller is pinned and the trust list is still empty",
    "device: wipe is obeyed and the listener told",
    "device: after wipe, the device is not set up and its identity is gone",
    "device: the program ends again",
    # controller
    "controller: an identity and a signing key are made",
    "controller: setup answers the controller's fingerprint",
    "controller: an offer goes to the cable with the controller's keys",
    "controller: the expected device's answer is followed by the controller's handshake and, in the session, the SHA-384 of its offer; nothing is registered until the device answers",
    "controller: the first device is enrolled with its manifest",
    "controller: the second device is enrolled",
    "controller: enroll names the expected device; an answer from another device is refused, and the program told which",
    "controller: a device that answers the confirmation 'not the offer I hold' (1) is not registered, and the program is told the enrollment is rejected",
    "controller: a device that does not answer the controller's call (it holds no offer) is not registered: no answer",
    "controller: the expected device's manifest of over 2,048 bytes is refused; one of 2,048 is taken",
    "controller: the registry holds both, epoch 0",
    "controller: a trust list goes to the device in a session, epoch 1, and its answer comes back",
    "controller: rekey goes with epoch 2, and the device's 'old' comes back",
    "controller: revoke goes with epoch 3, and the device's 'malformed' comes back",
    "controller: a trust list naming an unknown device is refused",
    "controller: a token binds the peer's key, its permissions and the last epoch, under the controller's signature",
    "controller: a token's life is 0 to 65,535 commands: below, above and a never-ending one are refused unsigned",
    "controller: the program ends",
    "controller: after a restart, the registry and the epoch are back",
    "controller: after a restart, a token's last epoch counts from the kept epoch",
    "controller: an offer carries the controller's epoch, for the device to begin at",
    "controller: move goes to the device with the new controller's keys and epoch",
    "controller: wipe goes to the device, and it leaves the registry",
    "controller: drop takes a device out of the registry",
    "controller: the program ends again",
    "controller: an enrollment the partner store cannot keep is not answered done, and the controller does not go on with a registry its store does not have",
    # stores
    "stores: a device is set up and enrolled, with a second identity",
    "stores: a wipe the partner store cannot finish is answered (3: store failed), and the listener is not told of a wipe",
    "stores: the device does not go on with what its store does not have: it says its store is out of use",
    "stores: a handle that is not kept begins somewhere else each time its actor starts, at 2^32 or more; a kept one is below",
    "stores: an identity the key store cannot erase is not answered done, and the program ends",
    "stores: with both stores out of use at the start, neither actor says 'not set up' or 'unknown key': both say the store is out of use",
    "stores: started again with the stores in use, the device has what its store kept: the wipe's empty records, and its identity",
]

_done = []


def check(label, ok, detail=""):
    expected = CHECKS[len(_done)] if len(_done) < len(CHECKS) else "(no more checks)"
    if label != expected:
        print(f"{label}: OUT OF ORDER (expected {expected})", flush=True)
    print(f"{label}: {'ok' if ok else 'FAILED ' + detail}", flush=True)
    _done.append(label)
    if not ok and not NO_WORD and not NO_EPOCH and not GO_ON:
        raise SystemExit(1)


# --- the protocol, from the document --------------------------------------------------------------------------------

ref = _load("pqc_pqnoise_reference", ROOT / "tests" / "pqnoise_kat" / "pqnoise_ref.py")
mlkem = ref.mlkem
mldsa = _load("pqc_mldsa_reference", ROOT / "tests" / "mldsa_kat" / "expected.py")
CONTEXT = b"PQC_encrypt token v1"


def fp(ek):
    return hashlib.sha384(ek).digest()


def be(v, n):
    return v.to_bytes(n, "big")


def frame(kind, sender, sn, body):
    return bytes([1, kind]) + sender + be(sn, 8) + be(len(body), 4) + body


class Frame:
    def __init__(self, dest, f):
        self.dest, self.raw = dest, f
        self.type, self.sender = f[1], f[2:50]
        self.sn = int.from_bytes(f[50:58], "big")
        self.body = f[62:]
        self.ok = len(f) >= 62 and f[0] == 1 and int.from_bytes(f[58:62], "big") == len(f) - 62


CALL_SALT = b"PQC_encrypt partner v1 call"


def call_tag(secret, initiator, responder, sn, message_1):
    """The tag of a pqKK message 1: HMAC-SHA-384 under HKDF-SHA-384(salt, the challenge's shared secret), expanded to
    48 bytes with the two fingerprints as its info, over the session number and PQNoise's message 1."""
    prk = hmac.new(CALL_SALT, secret, hashlib.sha384).digest()
    key = hmac.new(prk, initiator + responder + b"\x01", hashlib.sha384).digest()
    return hmac.new(key, be(sn, 8) + message_1, hashlib.sha384).digest()


def prologue(initiator, responder, sn, word=b""):
    """The prologue of a handshake; for pqIK, the watchword of the device that is called comes last."""
    return b"PQC_encrypt partner v1" + initiator + responder + be(sn, 8) + word


def session_number():
    return int.from_bytes(os.urandom(8), "big") >> 2


class Party:
    """Someone outside the program: an ML-KEM-1024 key pair, and an ML-DSA-87 one if it signs."""

    def __init__(self, signs=False):
        self.ek, self.dk = mlkem.keygen(os.urandom(32), os.urandom(32))
        self.fp = fp(self.ek)
        self.pk, self.sk = mldsa.keygen(os.urandom(32)) if signs else (b"", b"")
        self.hs, self.sn, self.send, self.recv = None, 0, None, None

    def start(self, pattern, device_ek, payload=b"", word=b""):
        """Message 1 of a handshake with the device, as a frame (pqKK: type 1, with no tag yet: see call; pqIK:
        type 7, after the device's watchword, which is in the prologue too: see hail)."""
        self.sn = session_number()
        self.hs = ref.Handshake(pattern, True, prologue(self.fp, fp(device_ek), self.sn, word), (self.ek, self.dk), device_ek)
        self.raw1 = self.hs.write(payload, os.urandom(96))
        self.m1 = frame(1 if pattern == "pqKK" else 7, self.fp, self.sn, word + self.raw1)
        return self.m1

    def respond_ik(self, f):
        """The device called this party as a temporary peer: message 2 to its message 1 (a frame of type 7), as a
        frame, with the watchword, the key and the payload that message 1 carried."""
        self.sn = f.sn
        word, hs = f.body[:8], None
        hs = ref.Handshake("pqIK", False, prologue(f.sender, self.fp, f.sn, word), (self.ek, self.dk), None)
        payload = hs.read(f.body[8:])
        m2 = hs.write(b"", os.urandom(64))
        self.send, self.recv, _ = hs.split()
        return frame(2, self.fp, f.sn, m2), word, hs.rs, payload

    def finish(self, f):
        payload = self.hs.read(f.body)
        self.send, self.recv, _ = self.hs.split()
        return payload

    def respond(self, device_ek, f):
        """Message 2 to the device's message 1, as a frame."""
        self.sn = f.sn
        hs = ref.Handshake("pqKK", False, prologue(f.sender, self.fp, f.sn), (self.ek, self.dk), device_ek)
        hs.read(f.body)
        m2 = hs.write(b"", os.urandom(64))
        self.send, self.recv, _ = hs.split()
        return frame(2, self.fp, f.sn, m2)

    def seal(self, plain):
        return frame(3, self.fp, self.sn, self.send.encrypt_with_ad(b"", plain))

    def open(self, f):
        return self.recv.decrypt_with_ad(b"", f.body)

    def token(self, peer_ek, perms, last_epoch, signer=None):
        """A token for peer_ek, naming this party as the controller, signed by signer (this party by default)."""
        body = bytes([1]) + self.fp + peer_ek + be(perms, 8) + be(last_epoch, 8)
        sk = (signer or self).sk
        return body + mldsa.sign_internal(sk, mldsa.framed(body, CONTEXT), os.urandom(32))


def altered(token):
    return token[:-1] + bytes([token[-1] ^ 1])


def again(party):
    """party as it is, to begin another handshake with, beside the session party has."""
    other = Party.__new__(Party)
    other.__dict__.update(party.__dict__)
    return other


def forged_message_1(claimed, device_ek, tag=b""):
    """pqKK message 1 under claimed's fingerprint, made by someone who has only public keys: the device's and
    claimed's. PQNoise's part is as the device would read it; the tag cannot be made without claimed's key."""
    forger = Party()
    sn = session_number()
    hs = ref.Handshake("pqKK", True, prologue(claimed.fp, fp(device_ek), sn), (claimed.ek, forger.dk), device_ek)
    return frame(1, claimed.fp, sn, hs.write(b"", os.urandom(96)) + tag)


def forged(prog, claimed, device_ek):
    """Someone with no key of claimed's tries to begin a handshake under its fingerprint: a call, then message 1
    with no tag and with a tag of random bytes. True when the device sent a message 2 for any of it."""
    prog.forget(lambda m: m.op == "pqc_link_send" and m.key == claimed.fp and m.data[1:2] == b"\x02")
    if not PRIOR:
        prog.frame_in(frame(8, claimed.fp, session_number(), b""))
        prog.maybe(lambda m: m.op == "pqc_link_send" and m.key == claimed.fp and m.data[1:2] == b"\x09", timeout=5)
    prog.frame_in(forged_message_1(claimed, device_ek))
    if not PRIOR:
        prog.frame_in(forged_message_1(claimed, device_ek, os.urandom(48)))
    return prog.maybe(lambda m: m.op == "pqc_link_send" and m.key == claimed.fp and m.data[1:2] == b"\x02", timeout=3) is not None


def epoch_of(epoch):
    """The epoch an offer or a new_controller command carries (nothing, with the wire of before it did)."""
    return b"" if NO_EPOCH else be(epoch, 8)


def command(cmd, epoch, body=b""):
    return bytes([1, cmd]) + be(epoch, 8) + body


def command_answer(cmd, epoch, result):
    return bytes([2, cmd]) + be(epoch, 8) + bytes([result])


# --- the program ----------------------------------------------------------------------------------------------------

class Message:
    def __init__(self, line):
        f = line.split(" ")
        unhex = lambda t: b"" if t == "-" else bytes.fromhex(t)
        self.op, self.id, self.answer = f[1], int(f[2]), f[3]
        self.key_id, self.length = int(f[4]), int(f[5])
        self.key, self.data, self.info = unhex(f[6]), unhex(f[7]), unhex(f[8])
        self.reply_to = f[9]


class Program:
    def __init__(self, exe, cwd, keep=False):
        """keep: the platform does not destroy a KEK (PQC_KEK_TEST_KEEP, read by a wrapper built with its test hook,
        as this test's is), so a store's change that needs one destroyed fails."""
        env = dict(os.environ)
        env.pop("PQC_KEK_TEST_KEEP", None)
        if keep:
            env["PQC_KEK_TEST_KEEP"] = "1"
        self.p = subprocess.Popen([exe], cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        self.lines, self.pending, self.held = queue.Queue(), [], None
        self.challenged = set()   # the calls of the device that a challenge was sent for: (fingerprint, session number)
        threading.Thread(target=self._read, daemon=True).start()
        first = self.lines.get(timeout=TIMEOUT)
        if first != "READY":
            raise SystemExit(f"the program did not start: {first}")

    def _read(self):
        for raw in self.p.stdout:
            self.lines.put(raw.decode().rstrip("\n"))
        self.lines.put(None)

    def request(self, to, op, id=0, key_id=0, length=0, key=b"", data=b"", info=b""):
        h = lambda b: b.hex() if b else "-"
        line = f"R {to} {op} {id} {key_id} {length} {h(key)} {h(data)} {h(info)}\n".encode()
        if self.held is not None:
            self.held.append(line)
            return
        self.p.stdin.write(line)
        self.p.stdin.flush()

    def hold(self):
        """Requests are kept until release, and then written at once: the program reads them in one chunk and casts
        them one after another, before any answer to the first can come back."""
        self.held = []

    def release(self):
        lines, self.held = self.held, None
        self.p.stdin.write(b"".join(lines))
        self.p.stdin.flush()

    def frame_in(self, f, conn=0):
        """A frame from the link; conn is the connection it came on, for a link that names connections (0: none)."""
        self.request("pqc_partner", "pqc_link_frame", key_id=conn, data=f)

    def wait(self, want, timeout=TIMEOUT):
        for i, m in enumerate(self.pending):
            if want(m):
                return self.pending.pop(i)
        end = time.time() + timeout
        while True:
            try:
                line = self.lines.get(timeout=max(0.1, end - time.time()))
            except queue.Empty:
                raise SystemExit(f"nothing came: waited {timeout} s")
            if line is None:
                raise SystemExit("the program ended: " + self.p.stderr.read().decode())
            m = Message(line)
            if want(m):
                return m
            self.pending.append(m)

    def forget(self, want):
        """What has come and was not asked for, and fits want, is dropped."""
        while True:
            try:
                line = self.lines.get_nowait()
            except queue.Empty:
                break
            if line is None:
                self.lines.put(None)
                break
            self.pending.append(Message(line))
        self.pending = [m for m in self.pending if not want(m)]

    def maybe(self, want, timeout=20):
        """As wait, but None when nothing came (a check then fails, and says so)."""
        try:
            return self.wait(want, timeout)
        except SystemExit:
            return None

    def answer(self, op, id):
        return self.wait(lambda m: m.op == op and m.id == id and m.reply_to != "none")

    def ask(self, to, op, id, **fields):
        """A request, sent again while the store is not ready."""
        while True:
            self.request(to, op, id, **fields)
            a = self.answer(op, id)
            if a.answer != "pqc_key_store_not_ready":
                return a
            time.sleep(0.2)

    def frame_out(self, kind=None, to=None):
        m = self.wait(lambda m: m.op == "pqc_link_send" and (kind is None or m.data[1:2] == bytes([kind])) and (to is None or m.key == to))
        return Frame(m.key, m.data)

    def event(self, what):
        return self.wait(lambda m: m.op == "pqc_partner_event" and m.answer == what)

    def received(self):
        return self.wait(lambda m: m.op == "pqc_partner_received")

    def quit(self):
        self.p.stdin.write(b"Q\n")
        self.p.stdin.flush()
        return self.p.wait(timeout=TIMEOUT)


def attached(prog):
    prog.request("pqc_partner", "pqc_link_attach")
    prog.ask("pqc_partner", "pqc_partner_listen", 2)


# --- scenario 1: the program is a device -----------------------------------------------------------------------------

def hail(prog, party):
    """party hails the device as a temporary peer (type 10): the device's watchword (type 11), 8 bytes. Empty with
    the wire of before the watchword, or when none came."""
    if NO_WORD:
        return b""
    prog.forget(lambda m: m.op == "pqc_link_send" and m.key == party.fp and m.data[1:2] == b"\x0b")
    prog.frame_in(frame(10, party.fp, session_number(), b""))
    m = prog.maybe(lambda m: m.op == "pqc_link_send" and m.key == party.fp and m.data[1:2] == b"\x0b", timeout=10)
    return Frame(m.key, m.data).body if m else b""


def temporary(prog, party, device_ek, token):
    """party begins pqIK with the device: it hails, and sends message 1 made with the device's watchword. Returns
    the frame of message 1."""
    m1 = party.start("pqIK", device_ek, token, hail(prog, party))
    prog.frame_in(m1)
    return m1


def temporary_session(prog, party, device_ek, token, confirm=True):
    """As temporary, and party reads the device's message 2 and (confirm) confirms. False when no message 2 came."""
    temporary(prog, party, device_ek, token)
    m2 = message_2(prog, party)
    if m2 is None:
        return False
    party.finish(m2)
    if confirm:
        prog.frame_in(party.seal(b"\x03"))
    return True


def delivered(prog, party, text):
    """Whether a message from party in its session is delivered to the device's program."""
    prog.frame_in(party.seal(b"\x00" + text))
    r = prog.maybe(lambda m: m.op == "pqc_partner_received" and m.data == text, timeout=5)
    return r is not None and r.key == party.fp


def hailed(prog, party, word, timeout=8):
    """The program calls party as a temporary peer: every hail (type 10) is answered with this watchword (type 11)
    until a message 1 (type 7) comes that carries it. Returns the first hail and that message 1, as frames, or None
    for what did not come."""
    first, end = None, time.time() + timeout
    while time.time() < end:
        m = prog.maybe(lambda m: m.op == "pqc_link_send" and m.key == party.fp and (m.data[1:2] == b"\x0a" or (m.data[1:2] == b"\x07" and m.data[62:70] == word)), timeout=end - time.time())
        if m is None:
            break
        if m.data[1:2] == b"\x07":
            return first, Frame(m.key, m.data)
        first = first or Frame(m.key, m.data)
        prog.frame_in(frame(11, party.fp, 0, word))
    return first, None


def nothing_out(prog, party, kinds, timeout=3):
    """Whether no frame of these types goes to party within the time."""
    return prog.maybe(lambda m: m.op == "pqc_link_send" and m.key == party.fp and m.data[1:2] in kinds, timeout=timeout) is None


def call(prog, party, device_ek):
    """party begins pqKK with the device: a call (type 8), the device's challenge (type 9), and message 1 with the
    tag made from the challenge. Returns the frame of message 1."""
    bare = party.start("pqKK", device_ek)
    if PRIOR:
        prog.frame_in(bare)
        return bare
    prog.forget(lambda m: m.op == "pqc_link_send" and m.key == party.fp and m.data[1:2] == b"\x09")
    prog.frame_in(frame(8, party.fp, party.sn, b""))
    secret = mlkem.decaps(party.dk, prog.frame_out(9, party.fp).body)
    party.m1 = frame(1, party.fp, party.sn, party.raw1 + call_tag(secret, party.fp, fp(device_ek), party.sn, party.raw1))
    prog.frame_in(party.m1)
    return party.m1


def challenged(prog, party, device_ek, timeout=TIMEOUT):
    """The device begins pqKK with party: its call is answered with a challenge, and its message 1 comes with a tag.
    Returns message 1 as a frame without the tag, with tag_ok saying whether the tag is the challenge's; None when
    no call came."""
    if PRIOR:
        m = prog.maybe(lambda m: m.op == "pqc_link_send" and m.key == party.fp and m.data[1:2] == b"\x01", timeout)
        if m is None:
            return None
        f = Frame(m.key, m.data)
        f.tag_ok = True
        return f
    prog.forget(lambda m: m.op == "pqc_link_send" and m.key == party.fp and m.data[1:2] == b"\x01")
    # A call that waits here, or comes now, may not be this handshake's: the device calls again every tick until
    # message 2 is read (on a slow machine a tick falls inside every handshake), and a handshake of its own that
    # it gave up for the peer's leaves its calls behind. A challenge sent for such a call reaches the device while
    # message 1 is still being made, and is dropped. So the driver does what a peer does: it keeps one challenge
    # and sends it for every call it has not answered, until message 1 comes with the tag.
    ct, secret = None, None
    while True:
        of_party = lambda m: m.op == "pqc_link_send" and m.key == party.fp and (
            (m.data[1:2] == b"\x08" and (m.key, m.data[50:58]) not in prog.challenged) or (ct is not None and m.data[1:2] == b"\x01"))
        m = prog.maybe(of_party, timeout) if ct is None else prog.wait(of_party)
        if m is None:
            return None
        if m.data[1:2] == b"\x01":
            break
        if ct is None:
            ct, secret = mlkem.encaps(device_ek, os.urandom(32))
        prog.challenged.add((m.key, m.data[50:58]))
        prog.frame_in(frame(9, party.fp, 0, ct))
    f = Frame(m.key, m.data)
    tag, f.body = f.body[-48:], f.body[:-48]
    f.tag_ok = hmac.compare_digest(tag, call_tag(secret, f.sender, party.fp, f.sn, f.body))
    return f


def handshake_from(prog, party, device_ek):
    """party begins pqKK with the device and confirms: the session is ready both ways."""
    call(prog, party, device_ek)
    m2 = prog.frame_out(2, party.fp)
    party.finish(m2)
    prog.frame_in(party.seal(b"\x03"))
    return m2


def answered_to(prog, party, device_ek, id, text):
    """The device began a handshake with party for the message of request id: party answers it. True when the
    confirmation comes first, then the message, and the program is answered done."""
    f = challenged(prog, party, device_ek, timeout=20)
    if f is None or not f.tag_ok:
        return False
    prog.frame_in(party.respond(device_ek, f))
    out = [prog.maybe(lambda m: m.op == "pqc_link_send" and m.key == party.fp and m.data[1:2] == b"\x03" and m.data[50:58] == be(f.sn, 8)) for _ in range(2)]
    if not all(out):
        return False
    a = prog.maybe(lambda m: m.op == "pqc_partner_send" and m.id == id and m.reply_to != "none")
    try:
        return [party.open(Frame(m.key, m.data)) for m in out] == [b"\x03", b"\x00" + text] and a is not None and a.answer == "pqc_done"
    except Exception:
        return False


def goes_on(prog, party, id, text):
    """Whether party's session still carries a message each way: one from party is delivered, and one from the
    device's program goes in that same session (not in a new one, and not after a new handshake)."""
    prog.frame_in(party.seal(b"\x00to the device " + text))
    r = prog.maybe(lambda m: m.op == "pqc_partner_received" and m.data == b"to the device " + text)
    prog.request("pqc_partner", "pqc_partner_send", id, key=party.fp, data=b"from the device " + text)
    out = prog.maybe(lambda m: m.op == "pqc_link_send" and m.key == party.fp and m.data[1:2] == b"\x03")
    if r is None or r.key != party.fp or out is None:
        return False
    f = Frame(out.key, out.data)
    try:
        return f.sn == party.sn and party.open(f) == b"\x00from the device " + text
    except Exception:
        return False


def message_2(prog, party):
    """The device's message 2 to the message 1 party last sent, or None."""
    m = prog.maybe(lambda m: m.op == "pqc_link_send" and m.key == party.fp and m.data[1:2] == b"\x02" and m.data[50:58] == be(party.sn, 8))
    return Frame(m.key, m.data) if m else None


def commanded(prog, ctl, cmd, epoch, body=b""):
    prog.frame_in(ctl.seal(command(cmd, epoch, body)))
    return ctl.open(prog.frame_out(3, ctl.fp))


def offer_hash(body):
    """What a controller confirms in its session with a device: the SHA-384 of the body of the offer it sent."""
    return hashlib.sha384(body).digest()


def confirmed(prog, ctl, body):
    """ctl confirms the offer with this body in its session with the device (channel 6): the device's answer
    (channel 7), opened."""
    prog.frame_in(ctl.seal(b"\x06" + offer_hash(body)))
    return ctl.open(prog.frame_out(3, ctl.fp))


E = 40    # the controller's epoch when it enrolls the device
XE = 7    # the new controller's epoch when the device is moved to it


def device(exe, cwd):
    C, X = Party(signs=True), Party(signs=True)
    P, Q, S, T, U = Party(), Party(), Party(), Party(), Party()
    prog = Program(exe, cwd)
    a = prog.ask("pqc_session", "pqc_session_new_identity", 1)
    D, ek = a.key_id, a.data
    check("device: an identity is made", a.answer == "pqc_done" and len(ek) == 1568, a.answer)
    attached(prog)
    a = prog.ask("pqc_partner", "pqc_partner_status", 3)
    check("device: before setup, the status names nothing", a.answer == "pqc_done" and a.data == b"" and a.key == b"", a.answer)
    manifest = b'{"target": "hosted", "roles": ["partner"]}'
    a = prog.ask("pqc_partner", "pqc_partner_setup", 4, key_id=D, info=manifest)
    me = fp(ek)
    check("device: setup answers the fingerprint of the identity", a.answer == "pqc_done" and a.data == me, a.answer)
    prog.request("pqc_partner", "pqc_partner_send", 5, key=P.fp, data=b"too early")
    a = prog.answer("pqc_partner_send", 5)
    check("device: a message to a peer that is not listed is refused", a.answer == "pqc_partner_not_trusted", a.answer)

    # An offer is taken only when the program armed enrollment for the fingerprint it comes from. Not armed, the
    # device refuses C's offer; armed for C, it refuses X's, and is still armed for C.
    number = os.urandom(8)
    offer = lambda ctl, number, epoch: frame(4, ctl.fp, 0, ctl.ek + be(2592, 2) + ctl.pk + number + epoch_of(epoch))
    prog.frame_in(offer(C, number, E))
    f = prog.maybe(lambda m: m.op == "pqc_link_send" and m.key == C.fp and m.data[1:2] in (b"\x05", b"\x06"), timeout=20)
    a = prog.ask("pqc_partner", "pqc_partner_status", 7)
    check("device: an offer to a device that is not armed is refused (1: not trusted), and it has no controller",
          f is not None and f.data[1:2] == b"\x06" and f.data[62:] == b"\x01" and a.key == b"", "nothing came" if f is None else f"type {f.data[1]}")
    short = prog.ask("pqc_partner", "pqc_partner_expect_controller", 8, key=C.fp[:47])
    armed = prog.ask("pqc_partner", "pqc_partner_expect_controller", 9, key=C.fp)
    prog.frame_in(offer(X, os.urandom(8), 0))
    f = prog.maybe(lambda m: m.op == "pqc_link_send" and m.key == X.fp and m.data[1:2] in (b"\x05", b"\x06"), timeout=20)
    a = prog.ask("pqc_partner", "pqc_partner_status", 7)
    check("device: armed for one controller's fingerprint, an offer from another is refused (1), and it has no controller",
          short.answer == "pqc_bad_key_length" and armed.answer == "pqc_done" and f is not None and f.data[1:2] == b"\x06" and f.data[62:] == b"\x01" and a.key == b"",
          f"{short.answer} {armed.answer} " + ("nothing came" if f is None else f"type {f.data[1]}"))
    # The fingerprint the program expects covers C's encapsulation key, and that key is public. So an offer is only
    # held until C confirms it in a session, which nobody else can have. Here C's offer comes, and then one from
    # someone who knows C's key and has put X's ML-DSA-87 key and an epoch of their own in it: the device answers
    # both, holds the last, and believes neither.
    body = lambda ctl, pk, number, epoch: ctl.ek + be(2592, 2) + pk + number + epoch_of(epoch)
    false_number = os.urandom(8)
    prog.frame_in(offer(C, number, E))
    f = prog.frame_out(5, C.fp)
    prog.frame_in(frame(4, C.fp, 0, body(C, X.pk, false_number, 0)))
    g = prog.frame_out(5, C.fp)
    a = prog.ask("pqc_partner", "pqc_partner_status", 300)
    check("device: an offer under the expected fingerprint is answered and held, not believed: the device has no controller, and its epoch is as it was",
          f.body == ek + number + manifest and g.body == ek + false_number + manifest and a.answer == "pqc_done" and a.key == b"" and a.length == 0, f"{a.answer} {a.length}")
    # X's key signs a token in C's name, good for ever: the device has no pin, and takes no temporary peer.
    prog.frame_in(frame(10, T.fp, session_number(), b""))
    h = prog.frame_out(6, T.fp)
    prog.frame_in(T.start("pqIK", ek, C.token(T.ek, 9, 2 ** 62, signer=X), os.urandom(8)))
    f = prog.frame_out(6, T.fp)
    prog.request("pqc_partner", "pqc_partner_send", 301, key=C.fp, data=b"too early")
    a = prog.answer("pqc_partner_send", 301)
    handshake_from(prog, C, ek)
    prog.frame_in(C.seal(b"\x00not the controller yet"))
    r = prog.maybe(lambda m: m.op == "pqc_partner_received", timeout=3)
    check("device: while an offer is held, a token signed by its ML-DSA-87 key is refused (5), the program cannot send to that controller, and its messages are not delivered",
          h.body == b"\x05" and f.body == b"\x05" and a.answer == "pqc_partner_not_trusted" and r is None, f"{h.body.hex()} {f.body.hex()} {a.answer} {r is not None}")
    plain = confirmed(prog, C, body(C, C.pk, number, E))
    e = prog.event("pqc_partner_enrollment_rejected")
    told = prog.maybe(lambda m: m.op == "pqc_partner_event" and m.answer == "pqc_partner_enrolled", timeout=2)
    a = prog.ask("pqc_partner", "pqc_partner_status", 302)
    prog.frame_in(offer(C, number, E))
    f = prog.frame_out(6, C.fp)
    prog.frame_in(C.seal(b"\x04"))
    g = prog.frame_out(6, C.fp)
    check("device: the controller confirms its own offer, and the device holds one with another ML-DSA-87 key and epoch: answered (1), the listener is told the enrollment is rejected, and the device has no controller and is not armed",
          plain == b"\x07\x01" and e.key == C.fp and told is None and a.key == b"" and a.length == 0 and f.body == b"\x01" and g.body == b"\x04", f"{plain.hex()} {a.length} {f.body.hex()} {g.body.hex()}")
    # The same with C's own ML-DSA-87 key and number, and another epoch.
    armed = prog.ask("pqc_partner", "pqc_partner_expect_controller", 303, key=C.fp)
    prog.frame_in(frame(4, C.fp, 0, body(C, C.pk, number, E - 1)))
    prog.frame_out(5, C.fp)
    handshake_from(prog, C, ek)
    plain = confirmed(prog, C, body(C, C.pk, number, E))
    e = prog.event("pqc_partner_enrollment_rejected")
    a = prog.ask("pqc_partner", "pqc_partner_status", 304)
    check("device: an offer that differs from the controller's in its epoch alone is rejected the same way",
          armed.answer == "pqc_done" and plain == b"\x07\x01" and e.key == C.fp and a.key == b"" and a.length == 0, f"{armed.answer} {plain.hex()} {a.length}")
    # An offer that is held is not kept: after a restart the device holds none, and is not armed either.
    armed = prog.ask("pqc_partner", "pqc_partner_expect_controller", 305, key=C.fp)
    prog.frame_in(offer(C, number, E))
    prog.frame_out(5, C.fp)
    code = prog.quit()
    prog = Program(exe, cwd)
    attached(prog)
    a = prog.ask("pqc_partner", "pqc_partner_status", 306)
    prog.frame_in(frame(8, C.fp, session_number(), b""))
    f = prog.frame_out(6, C.fp)
    prog.frame_in(offer(C, number, E))
    g = prog.frame_out(6, C.fp)
    check("device: started again while an offer is held, the device holds nothing and is not armed: the controller's call and its offer are refused (1)",
          armed.answer == "pqc_done" and code == 0 and a.answer == "pqc_done" and a.data == me and a.key == b"" and a.length == 0 and f.body == b"\x01" and g.body == b"\x01", f"{code} {a.answer} {f.body.hex()} {g.body.hex()}")
    # The program arms again, and this time only C's offer comes.
    armed = prog.ask("pqc_partner", "pqc_partner_expect_controller", 307, key=C.fp)
    prog.frame_in(offer(C, number, E))
    f = prog.frame_out(5, C.fp)
    check("device: the offer of the controller it is armed for is answered with the device's key, the offer's number and the manifest", armed.answer == "pqc_done" and f.body == ek + number + manifest and f.sender == me)
    handshake_from(prog, C, ek)
    plain = confirmed(prog, C, body(C, C.pk, number, E))
    e = prog.event("pqc_partner_enrolled")
    again_plain = confirmed(prog, C, body(C, C.pk, number, E))
    check("device: when the controller confirms that offer in a session, the device answers (0) and the listener is told of the enrollment; a second confirmation is answered (2: no offer is held)",
          plain == b"\x07\x00" and e.key == C.fp and again_plain == b"\x07\x02", f"{plain.hex()} {again_plain.hex()}")
    prog.frame_in(frame(4, X.fp, 0, X.ek + be(2592, 2) + X.pk + os.urandom(8) + epoch_of(0)))
    f = prog.frame_out(6, X.fp)
    check("device: a second offer is refused (3: enrolled)", f.body == b"\x03")
    a = prog.ask("pqc_partner", "pqc_partner_expect_controller", 14, key=X.fp)
    check("device: a device that has a controller cannot be armed for another", a.answer == "pqc_partner_enrolled", a.answer)
    a = prog.ask("pqc_partner", "pqc_partner_status", 6)
    check("device: the status names the controller, and the epoch of its offer", a.key == C.fp and a.length == E and a.data == me, f"{a.length}")
    # The controller has had E epochs. A token it gave when its epoch was E - 1 was ended by its next command to
    # the devices it had then; this device, enrolled since, must not take it.
    temporary(prog, T, ek, C.token(T.ek, 9, E - 1))
    f = prog.maybe(lambda m: m.op == "pqc_link_send" and m.key == T.fp and m.data[1:2] in (b"\x06", b"\x02"), timeout=20)
    check("device: newly enrolled, a token the controller had ended before the offer is refused (5)", f is not None and f.data[1:2] == b"\x06" and f.data[62:] == b"\x05",
          "nothing came" if f is None else f.data[1:2].hex())

    handshake_from(prog, C, ek)
    check("device: the controller's handshake is answered", True)
    trust = be(2, 4) + P.ek + be(7, 8) + Q.ek + be(7, 8)
    plain = commanded(prog, C, 1, E + 1, trust)
    check("device: a trust list is obeyed and answered (done)", plain == command_answer(1, E + 1, 0), plain.hex())
    e = prog.event("pqc_partner_obeyed")
    check("device: the listener is told the command was obeyed", e.length == 1 and e.key == C.fp)
    plain = commanded(prog, C, 2, E + 1)
    check("device: a command with an old epoch is answered (1: old)", plain == command_answer(2, E + 1, 1), plain.hex())
    plain = commanded(prog, C, 3, E + 2, b"0123456789")
    check("device: a malformed command is answered (2: malformed)", plain == command_answer(3, E + 2, 2), plain.hex())

    prog.request("pqc_partner", "pqc_partner_send", 10, key=P.fp, data=b"hello P")
    f = challenged(prog, P, ek)
    check("device: a message to a listed peer begins a handshake", f.sender == me)
    check("device: the device's message 1 follows its call and the peer's challenge, with the tag of the challenge's key", f.tag_ok)
    prog.frame_in(P.respond(ek, f))
    first, second = P.open(prog.frame_out(3, P.fp)), P.open(prog.frame_out(3, P.fp))
    check("device: the device confirms first, then sends the message", first == b"\x03" and second == b"\x00hello P", f"{first!r} {second!r}")
    a = prog.answer("pqc_partner_send", 10)
    check("device: the program is answered once the message is with the link", a.answer == "pqc_done", a.answer)
    prog.frame_in(P.seal(b"\x00hi device"))
    r = prog.received()
    check("device: a message from the peer is delivered, with its permissions", r.key == P.fp and r.data == b"hi device" and r.length == 7 and r.answer == "pqc_done")

    prog.frame_in(frame(8, S.fp, session_number(), b""))
    g = prog.maybe(lambda m: m.op == "pqc_link_send" and m.key == S.fp and m.data[1:2] == b"\x06")
    prog.frame_in(S.start("pqKK", ek))
    f = prog.frame_out(6, S.fp)
    check("device: a stranger's call and its message 1 are refused (1: not trusted)", g is not None and g.data[62:] == b"\x01" and f.body == b"\x01")
    p_hs = again(P)
    prog.hold()
    call(prog, Q, ek) if PRIOR else None
    call(prog, p_hs, ek) if PRIOR else None
    prog.release()
    if not PRIOR:
        # Both are called first, so that the two messages 1 reach the device together.
        frames = []
        for party in (Q, p_hs):
            party.start("pqKK", ek)
            prog.frame_in(frame(8, party.fp, party.sn, b""))
            secret = mlkem.decaps(party.dk, prog.frame_out(9, party.fp).body)
            party.m1 = frame(1, party.fp, party.sn, party.raw1 + call_tag(secret, party.fp, me, party.sn, party.raw1))
            frames.append(party.m1)
        prog.hold()
        for f in frames:
            prog.frame_in(f)
        prog.release()
    both = message_2(prog, p_hs)
    check("device: two listed peers' handshakes at once are both answered", both is not None)
    Q.finish(prog.frame_out(2, Q.fp))
    prog.frame_in(Q.seal(b"\x03"))
    prog.frame_in(Q.seal(b"\x00from Q"))
    r = prog.received()
    check("device: the first handshake goes on", r.key == Q.fp and r.data == b"from Q")

    prog.ask("pqc_partner", "pqc_partner_end", 11, key=P.fp)
    prog.hold()
    prog.request("pqc_partner", "pqc_partner_send", 12, key=P.fp, data=b"crossed")
    if PRIOR:
        prog.frame_in(P.start("pqKK", ek))
    prog.release()
    if not PRIOR:
        # Both have called before either's message 1 goes: P's is made from the device's challenge.
        prog.frame_out(8, P.fp)
        call(prog, P, ek)
    if me < P.fp:
        prog.frame_in(P.respond(ek, challenged(prog, P, ek)))
    else:
        P.finish(prog.frame_out(2, P.fp))
        prog.frame_in(P.seal(b"\x03"))
    got = [P.open(prog.frame_out(3, P.fp)) for _ in range(2 if me < P.fp else 1)]
    check("device: crossed handshakes: the lower fingerprint's goes on and the message goes", got[-1] == b"\x00crossed", repr(got))

    # Someone on the link who has no key of P's or C's, and has seen their frames. Nothing it sends ends a session:
    # the device began the one with P or P did (the crossed handshakes), and C began the one with C.
    prog.forget(lambda m: m.op == "pqc_link_send" and m.key == P.fp and m.data[1:2] == b"\x09")
    for _ in range(12):
        prog.frame_in(frame(8, P.fp, session_number(), b""))
    time.sleep(2.5)
    prog.forget(lambda m: False)
    sent = [m for m in prog.pending if m.op == "pqc_link_send" and m.key == P.fp and m.data[1:2] == b"\x09"]
    check("device: a forged call is answered with at most 4 challenges a tick, and costs nothing else",
          1 <= len(sent) <= 8 and len({m.data for m in sent}) == 1 and len(sent[0].data) == 62 + 1568, str(len(sent)))
    answered = [forged(prog, claimed, ek) for claimed in (P, C)]
    check("device: a forged message 1 under a peer's fingerprint is dropped (no message 2), and the peer's session goes on",
          not any(answered) and goes_on(prog, P, 30, b"after a forged message 1") and goes_on(prog, C, 31, b"after a forged message 1"))
    prog.frame_in(C.m1)
    repeated = prog.maybe(lambda m: m.op == "pqc_link_send" and m.key == C.fp and m.data[1:2] == b"\x02" and m.data[50:58] == be(C.sn, 8), timeout=3)
    check("device: the message 1 of a session, sent again, is dropped, and the session goes on",
          repeated is None and goes_on(prog, C, 32, b"after message 1 again"))

    # A refusal is not authenticated. "No such session" (4) with a session's number makes the device ask the peer,
    # inside the session: the peer answers, and the program hears nothing. The other reasons do nothing at all.
    prog.forget(lambda m: m.op == "pqc_partner_event" and m.answer == "pqc_partner_no_session")
    for why in (1, 2, 3, 5, 4, 4, 4):
        prog.frame_in(frame(6, P.fp, P.sn, bytes([why])))
        prog.frame_in(frame(6, C.fp, C.sn, bytes([why])))
    probes = []
    for party in (P, C):
        m = prog.maybe(lambda m: m.op == "pqc_link_send" and m.key == party.fp and m.data[1:2] == b"\x03", timeout=5)
        try:
            probes.append(m is not None and party.open(Frame(m.key, m.data)) == b"\x04")
        except Exception:
            probes.append(False)
        if probes[-1]:
            prog.frame_in(party.seal(b"\x05"))
    told = prog.maybe(lambda m: m.op == "pqc_partner_event" and m.answer == "pqc_partner_no_session", timeout=7)
    prog.forget(lambda m: False)
    more = [m for m in prog.pending if m.op == "pqc_link_send" and m.key in (P.fp, C.fp) and m.data[1:2] == b"\x03"]
    check("device: a forged refusal with a session's number is answered with a probe; the peer answers it, and nothing is told",
          all(probes) and told is None and not more, f"probes {probes}, told {told is not None}, more probes {len(more)}")
    check("device: the sessions go on after the forged refusals",
          goes_on(prog, P, 33, b"after a refusal") and goes_on(prog, C, 34, b"after a refusal"))

    # A handshake that is not finished. Q has a session; it is ended, and Q begins again.
    prog.ask("pqc_partner", "pqc_partner_end", 40, key=Q.fp)
    call(prog, Q, ek)
    m2 = message_2(prog, Q)
    put_aside = forged(prog, Q, ek)
    ok = m2 is not None
    if ok:
        Q.finish(m2)
        prog.frame_in(Q.seal(b"\x03"))
        ok = goes_on(prog, Q, 41, b"after a forged message 1 before the confirmation")
    check("device: a forged message 1 does not take the place of a peer's handshake that waits for its confirmation", ok and not put_aside)
    prog.ask("pqc_partner", "pqc_partner_end", 42, key=Q.fp)
    forged(prog, Q, ek)
    prog.request("pqc_partner", "pqc_partner_send", 43, key=Q.fp, data=b"no waiting")
    check("device: a forged message 1 where there is no session does not make the device's messages wait",
          answered_to(prog, Q, ek, 43, b"no waiting"))
    # The same with a message 1 of pqIK, which needs no challenge: anyone who has hailed the device has its
    # watchword, and can put a frame of type 7 under any fingerprint. The device holds it while it reads it, and it
    # is nobody's: a message for that fingerprint begins the device's own handshake, as if it were not there.
    prog.ask("pqc_partner", "pqc_partner_end", 200, key=Q.fp)
    word = hail(prog, S)
    prog.hold()
    prog.frame_in(frame(7, Q.fp, session_number(), word + os.urandom(1568 + 1568 + 16 + 16 + 6260 + 16)))
    prog.request("pqc_partner", "pqc_partner_send", 201, key=Q.fp, data=b"no waiting either")
    prog.release()
    check("device: a temporary peer's message 1 under a listed peer's fingerprint, which nothing proves, does not make them wait either",
          len(word) == 8 and answered_to(prog, Q, ek, 201, b"no waiting either"))
    # The link says it cannot reach Q (the TCP link does when the program sends and it has dialed no connection to
    # Q) while Q is in the middle of a handshake of its own: message 2 has gone to it, and it has not confirmed.
    # The message that waited is answered, and Q's handshake stays: its confirmation opens.
    prog.ask("pqc_partner", "pqc_partner_end", 202, key=Q.fp)
    call(prog, Q, ek)
    m2 = message_2(prog, Q)
    prog.request("pqc_partner", "pqc_partner_send", 203, key=Q.fp, data=b"lost")
    prog.request("pqc_partner", "pqc_link_down", key=Q.fp)
    a = prog.maybe(lambda m: m.op == "pqc_partner_send" and m.id == 203 and m.reply_to != "none", timeout=20)
    ok = m2 is not None
    if ok:
        Q.finish(m2)
        prog.frame_in(Q.seal(b"\x03"))
        ok = goes_on(prog, Q, 204, b"after the link lost it")
    check("device: when the link loses a peer, a handshake that peer began and has not confirmed stays, and its confirmation opens",
          ok and a is not None and a.answer == "pqc_partner_link_down", f"the handshake went on: {ok}; the message that waited: {a.answer if a else 'not answered'}")
    # A challenge has a time. Q calls and is sent one; 19 seconds later (16 ticks, and room) a message 1 with its
    # tag is not read, and a new call is sent another challenge, with which the handshake is finished.
    prog.ask("pqc_partner", "pqc_partner_end", 205, key=Q.fp)
    Q.start("pqKK", ek)
    to_q = lambda kind: (lambda m: m.op == "pqc_link_send" and m.key == Q.fp and m.data[1:2] == bytes([kind]))
    prog.forget(lambda m: to_q(9)(m) or to_q(2)(m))
    prog.frame_in(frame(8, Q.fp, Q.sn, b""))
    old = prog.wait(to_q(9)).data[62:]
    time.sleep(19)
    prog.frame_in(frame(1, Q.fp, Q.sn, Q.raw1 + call_tag(mlkem.decaps(Q.dk, old), Q.fp, me, Q.sn, Q.raw1)))
    late = prog.maybe(to_q(2), timeout=4)
    prog.frame_in(frame(8, Q.fp, Q.sn, b""))
    new = prog.maybe(to_q(9), timeout=10)
    ok = late is None and new is not None and new.data[62:] != old
    if ok:
        prog.frame_in(frame(1, Q.fp, Q.sn, Q.raw1 + call_tag(mlkem.decaps(Q.dk, new.data[62:]), Q.fp, me, Q.sn, Q.raw1)))
        m2 = message_2(prog, Q)
        ok = m2 is not None
        if ok:
            Q.finish(m2)
            prog.frame_in(Q.seal(b"\x03"))
            ok = goes_on(prog, Q, 206, b"after a new challenge")
    check("device: a challenge lasts 16 ticks: a message 1 that answers it later is dropped, and the next call is sent a new one",
          ok, f"a message 2 to the old challenge: {late is not None}; a new challenge: {new is not None and new.data[62:] != old}")
    prog.ask("pqc_partner", "pqc_partner_end", 44, key=Q.fp)
    prog.request("pqc_partner", "pqc_partner_send", 45, key=Q.fp, data=b"not refused")
    f = challenged(prog, Q, ek)
    for why in (1, 2, 4, 5):
        prog.frame_in(frame(6, Q.fp, f.sn, bytes([why])))
    early = prog.maybe(lambda m: m.op == "pqc_partner_send" and m.id == 45 and m.reply_to != "none", timeout=3)
    prog.frame_in(Q.respond(ek, f))
    out = [prog.maybe(lambda m: m.op == "pqc_link_send" and m.key == Q.fp and m.data[1:2] == b"\x03" and m.data[50:58] == be(f.sn, 8)) for _ in range(2)]
    a = prog.maybe(lambda m: m.op == "pqc_partner_send" and m.id == 45 and m.reply_to != "none") if early is None else early
    check("device: a refusal with the number of a handshake the device began does not end it",
          early is None and all(out) and [Q.open(Frame(m.key, m.data)) for m in out] == [b"\x03", b"\x00not refused"] and a is not None and a.answer == "pqc_done",
          a.answer if a is not None else "no answer")
    prog.ask("pqc_partner", "pqc_partner_end", 46, key=Q.fp)
    prog.request("pqc_partner", "pqc_partner_send", 47, key=Q.fp, data=b"not stopped")
    f = challenged(prog, Q, ek)
    real = Q.respond(ek, f)
    prog.frame_in(frame(2, Q.fp, f.sn, os.urandom(len(real) - 62)))
    prog.frame_in(real[:-1] + bytes([real[-1] ^ 1]))
    prog.frame_in(real)
    out = [prog.maybe(lambda m: m.op == "pqc_link_send" and m.key == Q.fp and m.data[1:2] == b"\x03" and m.data[50:58] == be(f.sn, 8)) for _ in range(2)]
    a = prog.maybe(lambda m: m.op == "pqc_partner_send" and m.id == 47 and m.reply_to != "none")
    check("device: a false message 2 does not end it either: the peer's own is read, and the message goes",
          all(out) and [Q.open(Frame(m.key, m.data)) for m in out] == [b"\x03", b"\x00not stopped"] and a is not None and a.answer == "pqc_done",
          a.answer if a is not None else "no answer")

    # The limits of time. Nobody answers the device's call: the handshake ends by itself, and the program is told.
    prog.ask("pqc_partner", "pqc_partner_end", 48, key=Q.fp)
    prog.forget(lambda m: m.op == "pqc_link_send" and m.key == Q.fp)
    began = time.time()
    prog.request("pqc_partner", "pqc_partner_send", 49, key=Q.fp, data=b"nobody there")
    first = prog.maybe(lambda m: m.op == "pqc_link_send" and m.key == Q.fp and m.data[1:2] == (b"\x01" if PRIOR else b"\x08"))
    if first is not None:
        prog.frame_in(frame(6, Q.fp, int.from_bytes(first.data[50:58], "big"), b"\x02"))
    a = prog.maybe(lambda m: m.op == "pqc_partner_send" and m.id == 49 and m.reply_to != "none", timeout=20)
    waited = time.time() - began
    prog.forget(lambda m: False)
    calls = [m for m in prog.pending if m.op == "pqc_link_send" and m.key == Q.fp and m.data[1:2] == b"\x08"]
    check("device: a handshake that is not answered ends by itself: no_answer, with the reason of the refusal that came",
          a is not None and a.answer == "pqc_partner_no_answer" and a.length == 2 and 7 <= waited <= 12 and len(calls) >= 3,
          f"{a.answer if a is not None else 'no answer'} after {waited:.1f} s, {len(calls)} more calls")
    # Q begins a handshake and never confirms it. A message for Q waits for it, and then goes in a handshake of the
    # device's own.
    prog.forget(lambda m: m.op == "pqc_link_send" and m.key == Q.fp)
    Qa = again(Q)
    call(prog, Qa, ek)
    m2 = message_2(prog, Qa)
    began = time.time()
    prog.request("pqc_partner", "pqc_partner_send", 50, key=Q.fp, data=b"after the wait")
    ok = m2 is not None and answered_to(prog, Q, ek, 50, b"after the wait")
    waited = time.time() - began
    check("device: a peer's handshake that is never confirmed is forgotten, and the message that waited goes in one of the device's own",
          ok and 10 <= waited <= 17, f"after {waited:.1f} s")
    once = P.seal(b"\x00once")
    prog.frame_in(once)
    prog.frame_in(once)
    r = prog.received()
    ok = r.data == b"once" and goes_on(prog, P, 35, b"after a repeat")
    check("device: a transport message sent again is dropped, and the session goes on",
          ok and not any(m.op == "pqc_partner_received" and m.data == b"once" for m in prog.pending))
    first, second = P.seal(b"\x00first"), P.seal(b"\x00second")
    prog.frame_in(first[:-1] + bytes([first[-1] ^ 1]))
    prog.frame_in(second)
    prog.frame_in(frame(3, P.fp, P.sn ^ 1, bytes(32)))
    prog.frame_in(first)
    prog.frame_in(second)
    got = [prog.received().data, prog.received().data]
    check("device: an altered message and one out of order are dropped, and the message that is due still opens",
          got == [b"first", b"second"] and goes_on(prog, P, 36, b"after those"), repr(got))
    Pa, Pb = again(P), again(P)
    call(prog, Pa, ek)
    m2a = message_2(prog, Pa)
    call(prog, Pb, ek)
    m2b = message_2(prog, Pb)
    ok = m2a is not None and m2b is not None and goes_on(prog, P, 37, b"during a new handshake")
    if ok:
        Pa.finish(m2a)
        Pb.finish(m2b)
        prog.frame_in(Pa.seal(b"\x03"))
        prog.frame_in(Pa.seal(b"\x00in a handshake that was put aside"))
        ok = goes_on(prog, P, 38, b"after an old confirmation")
    check("device: a peer's new handshake leaves its session until it is confirmed, and only the newest is kept",
          ok and not any(m.op == "pqc_partner_received" and m.data == b"in a handshake that was put aside" for m in prog.pending))
    prog.frame_in(Pb.seal(b"\x03"))
    prog.frame_in(P.seal(b"\x00in the old session"))
    ok = goes_on(prog, Pb, 39, b"in the new session")
    check("device: once its confirmation opens, the new session takes the old one's place",
          ok and not any(m.op == "pqc_partner_received" and m.data == b"in the old session" for m in prog.pending))
    P = Pb

    # P has lost the session (the driver stops answering in it). A refusal alone says so, and anyone can send one: the
    # device asks inside the session, and only when no answer comes within the limit does it end the session and
    # tell the program.
    prog.forget(lambda m: m.op == "pqc_partner_event" and m.answer == "pqc_partner_no_session")
    began = time.time()
    prog.frame_in(frame(6, P.fp, P.sn, b"\x04"))
    m = prog.maybe(lambda m: m.op == "pqc_link_send" and m.key == P.fp and m.data[1:2] == b"\x03", timeout=5)
    try:
        probe = m is not None and P.open(Frame(m.key, m.data)) == b"\x04"
    except Exception:
        probe = False
    e = prog.maybe(lambda m: m.op == "pqc_partner_event" and m.answer == "pqc_partner_no_session", timeout=12)
    waited = time.time() - began
    check("device: a peer that does not answer the probe has lost the session: it is ended, and the listener is told after the limit",
          probe and e is not None and e.key == P.fp and 3 <= waited <= 8, f"probe {probe}, told {e is not None} after {waited:.1f} s")
    P = again(P)
    prog.request("pqc_partner", "pqc_partner_send", 51, key=P.fp, data=b"once more")
    check("device: the next message to that peer begins a new handshake", answered_to(prog, P, ek, 51, b"once more"))

    for label, token in [
        ("device: a token with an altered signature is refused (5)", altered(C.token(T.ek, 9, E + 1))),
        ("device: a token for another key is refused (5)", C.token(U.ek, 9, E + 1)),
        ("device: a token signed by another controller is refused (5)", C.token(T.ek, 9, E + 1, signer=X)),
        ("device: a token whose last epoch has passed is refused (5)", C.token(T.ek, 9, E)),
    ]:
        temporary(prog, T, ek, token)
        f = prog.frame_out(6, T.fp)
        check(label, f.body == b"\x05", f.body.hex())
    word = hail(prog, T)
    prog.hold()
    prog.frame_in(T.start("pqIK", ek, C.token(T.ek, 9, E), word))
    prog.frame_in(U.start("pqIK", ek, C.token(U.ek, 9, E + 1), word))
    prog.release()
    f = prog.frame_out(6, U.fp)
    prog.frame_out(6, T.fp)
    check("device: a second temporary peer's message 1 while one is read is refused (2: busy)", f.body == b"\x02")
    good = C.token(T.ek, 9, E + 1)
    temporary(prog, T, ek, good)
    m2 = prog.frame_out(2, T.fp)
    T.finish(m2)
    check("device: a temporary peer with a good token is answered", True)
    # Before T confirms, someone sends message 1 under T's fingerprint: T's own with another number (its token is
    # inside, sealed for the first number), and one from a key that has no token.
    Tb = again(T)
    Tb.start("pqIK", ek, C.token(U.ek, 9, E + 1), hail(prog, T))
    prog.frame_in(frame(7, T.fp, session_number(), T.m1[62:]))
    prog.frame_in(Tb.m1)
    time.sleep(3)
    prog.frame_in(T.seal(b"\x03"))
    prog.frame_in(T.seal(b"\x00temporary"))
    r = prog.maybe(lambda m: m.op == "pqc_partner_received")
    check("device: a message 1 under its fingerprint with no good token does not take its handshake's place", r is not None and r.key == T.fp and r.data == b"temporary")
    if r is None:
        temporary(prog, T, ek, good)
        T.finish(prog.frame_out(2, T.fp))
        prog.frame_in(T.seal(b"\x03"))
        prog.frame_in(T.seal(b"\x00temporary"))
        r = prog.received()
    check("device: its message is delivered as temporary, with the token's permissions", r.key == T.fp and r.data == b"temporary" and r.length == 9 and r.answer == "pqc_partner_temporary")

    # --- a temporary peer's recordings. T's token is good until the epoch passes 1, so every message 1 that T
    # ever sent would be read again, and found good again, if the device did not know it had read it.
    forget_2 = lambda: prog.forget(lambda m: m.op == "pqc_link_send" and m.key == T.fp and m.data[1:2] in (b"\x02", b"\x06"))
    word = hail(prog, T)
    forget_2()
    Tw = again(T)
    prog.frame_in(Tw.start("pqIK", ek, good, bytes(8) if word else b""))
    check("device: a temporary peer's message 1 with another watchword than the device's is dropped, unread",
          len(word) == 8 and nothing_out(prog, T, (b"\x02", b"\x06")), f"watchword of {len(word)} bytes")
    # T has a session (of its message 1 a). A second handshake (b) takes its place; then a is a recording that
    # names nothing the device holds.
    rec_a, T = T.m1, again(T)
    ok = temporary_session(prog, T, ek, good) and delivered(prog, T, b"second")
    forget_2()
    prog.frame_in(rec_a)
    quiet = nothing_out(prog, T, (b"\x02", b"\x06"))
    check("device: a recorded message 1 of a temporary peer that has a session is dropped (no message 2), and the session goes on",
          ok and quiet and delivered(prog, T, b"still second"), f"second session {ok}, nothing sent {quiet}")
    # A third (c) takes b's place, so that b is such a recording too. Then T begins a fourth (d) and does not
    # confirm it yet, and a fifth (e): both are held. A sixth is refused. The recording b is sent.
    rec_b, T = T.m1, again(T)
    ok = temporary_session(prog, T, ek, good) and delivered(prog, T, b"third")
    Td, Te, Tf = again(T), again(T), again(T)
    forget_2()
    ok_d = temporary_session(prog, Td, ek, good, confirm=False)
    ok_e = temporary_session(prog, Te, ek, good, confirm=False)
    temporary(prog, Tf, ek, good)
    m = prog.maybe(lambda m: m.op == "pqc_link_send" and m.key == T.fp and m.data[1:2] == b"\x06" and m.data[50:58] == be(Tf.sn, 8), timeout=5)
    check("device: a new message 1 of a temporary peer is read beside its handshake that waits; a third is refused (2: busy)",
          ok and ok_d and ok_e and m is not None and m.data[62:] == b"\x02", f"third session {ok}, d {ok_d}, e {ok_e}")
    forget_2()
    prog.frame_in(rec_b)
    quiet = nothing_out(prog, T, (b"\x02", b"\x06"))
    if ok_d:
        prog.frame_in(Td.seal(b"\x03"))
    check("device: a recorded message 1 does not take the place of that peer's handshake that waits for its confirmation",
          ok_d and quiet and delivered(prog, Td, b"fourth") and delivered(prog, Td, b"still fourth"), f"d {ok_d}, nothing sent {quiet}")
    T = again(T)
    ok = temporary_session(prog, T, ek, good) and delivered(prog, T, b"fifth")
    check("device: a new message 1 of that temporary peer is still answered, and its session carries a message", ok)
    # The device has taken 6 messages 1 with this watchword (a to e, and this one). With 32 it draws another.
    rec, n = T.m1, 6
    while ok and n < 32:
        T = again(T)
        ok, n = temporary_session(prog, T, ek, good), n + 1
    new = hail(prog, T)
    forget_2()
    prog.frame_in(rec)
    prog.frame_in(frame(7, T.fp, Frame(b"", rec).sn, new + rec[70:]))
    quiet = nothing_out(prog, T, (b"\x02",))
    T = again(T)
    check("device: after 32 temporary handshakes the watchword is another, and a recording with the old one is dropped",
          ok and len(new) == 8 and new != word and quiet and temporary_session(prog, T, ek, good) and delivered(prog, T, b"after the change"),
          f"{n} handshakes, changed {new != word}, nothing sent {quiet}")
    recorded = T.m1

    # --- the program as a temporary peer of a device V that the driver plays.
    V, W = Party(), Party()
    prog.request("pqc_partner", "pqc_partner_call", 60, key=V.ek, info=good, data=b"to V")
    word_v, ok = os.urandom(8), False
    h, f = hailed(prog, V, word_v)
    try:
        m2, w, rs, payload = V.respond_ik(f)
        ok = f.sender == me and f.sn == h.sn and w == word_v and rs == ek and payload == good
    except Exception:
        ok = False
    check("device: as a temporary peer it hails first, and its message 1 carries the watchword it was given", ok)
    done = False
    if ok:
        prog.frame_in(m2)
        out = [prog.maybe(lambda m: m.op == "pqc_link_send" and m.key == V.fp and m.data[1:2] == b"\x03", timeout=10) for _ in range(2)]
        a = prog.maybe(lambda m: m.op == "pqc_partner_call" and m.id == 60 and m.reply_to != "none", timeout=10)
        try:
            done = [V.open(Frame(m.key, m.data)) for m in out] == [b"\x03", b"\x00to V"] and a.answer == "pqc_done"
        except Exception:
            done = False
    check("device: its pqIK handshake is finished: it confirms first, then sends the message, and the program is answered", done)
    # W gives one watchword, does not answer message 1, and gives another to the hails that follow.
    prog.request("pqc_partner", "pqc_partner_call", 61, key=W.ek, info=good, data=b"to W")
    seen_w, done = [hailed(prog, W, os.urandom(8))[1]], False
    if seen_w[0] is not None:
        seen_w.append(hailed(prog, W, os.urandom(8))[1])
    if all(seen_w):
        try:
            m2, w, rs, payload = W.respond_ik(seen_w[1])
            prog.frame_in(m2)
            out = [prog.maybe(lambda m: m.op == "pqc_link_send" and m.key == W.fp and m.data[1:2] == b"\x03", timeout=10) for _ in range(2)]
            done = seen_w[0].sn != seen_w[1].sn and [W.open(Frame(m.key, m.data)) for m in out] == [b"\x03", b"\x00to W"]
        except Exception:
            done = False
    check("device: given another watchword, it makes message 1 again under a new number, and that handshake is finished", done, f"{len([f for f in seen_w if f])} messages 1")

    plain = commanded(prog, C, 2, E + 2)
    check("device: rekey is obeyed", plain == command_answer(2, E + 2, 0), plain.hex())
    prog.forget(lambda m: m.op == "pqc_link_send" and m.key == T.fp and m.data[1:2] == b"\x06")
    prog.frame_in(T.seal(b"\x00after the epoch"))
    f = prog.frame_out(6, T.fp)
    check("device: the temporary peer's session ended with the epoch (4: no session)", f.body == b"\x04")
    plain = commanded(prog, C, 3, E + 3, Q.fp)
    prog.frame_in(Q.start("pqKK", ek))
    f = prog.frame_out(6, Q.fp)
    check("device: revoke is obeyed, and the revoked peer is refused (1)", plain == command_answer(3, E + 3, 0) and f.body == b"\x01")
    a = prog.ask("pqc_partner", "pqc_partner_status", 13)
    check("device: the status shows the epoch and the trust list", a.length == E + 3 and a.info == P.fp, f"{a.length} {len(a.info)}")
    check("device: the program ends", prog.quit() == 0)

    prog = Program(exe, cwd)
    attached(prog)
    a = prog.ask("pqc_partner", "pqc_partner_status", 20)
    check("device: after a restart, the pin, the epoch and the trust list are back", a.data == me and a.key == C.fp and a.length == E + 3 and a.info == P.fp, f"{a.answer} {a.length}")
    # The device kept nothing of what it had read, and need not: its watchword is another, so a message 1 it took
    # before is dropped by the watchword in its frame, with no refusal (its token has ended by now: reading it
    # would end in a refusal 5).
    after = hail(prog, T)
    prog.frame_in(recorded)
    check("device: after a restart the watchword is another, and a recorded message 1 is dropped before any work",
          len(after) == 8 and after != new and nothing_out(prog, T, (b"\x02", b"\x06")), f"watchword of {len(after)} bytes")
    # P still has the session of before the restart. The device cannot tell P so in a way P could believe: it
    # begins a handshake with P, whose session takes the old one's place at P.
    prog.frame_in(P.seal(b"\x00are you there"))
    f = challenged(prog, P, ek, timeout=20)
    m = f
    ok = f is not None and f.tag_ok
    if ok:
        prog.frame_in(P.respond(ek, f))
        ok = P.open(prog.frame_out(3, P.fp)) == b"\x03" and goes_on(prog, P, 19, b"after the restart")
    check("device: after a restart, a message in a session the device lost is answered with a new handshake", ok,
          "a refusal" if m is not None and not ok else "")
    handshake_from(prog, P, ek)
    prog.frame_in(P.seal(b"\x00after the restart"))
    r = prog.received()
    check("device: after a restart, a listed peer's handshake and message go through", r.key == P.fp and r.data == b"after the restart")
    # A link that keeps several connections (the TCP link) names the one a frame came on. What the device answers
    # goes back with that number; the link is told that the connection is P's (:pqc_link_bound) when P's
    # confirmation opens and not before; what the program sends has no number. With no number, nothing is told.
    to_p = lambda kind: (lambda m: m.op == "pqc_link_send" and m.key == P.fp and m.data[1:2] == bytes([kind]))
    is_bound = lambda m: m.op == "pqc_link_bound"
    prog.forget(lambda m: is_bound(m) or to_p(9)(m) or to_p(2)(m) or to_p(3)(m))
    P.start("pqKK", ek)
    prog.frame_in(frame(8, P.fp, P.sn, b""), conn=7)
    ch = prog.wait(to_p(9))
    prog.frame_in(frame(1, P.fp, P.sn, P.raw1 + call_tag(mlkem.decaps(P.dk, ch.data[62:]), P.fp, me, P.sn, P.raw1)), conn=7)
    m2 = prog.wait(to_p(2))
    early = prog.maybe(is_bound, timeout=2)
    P.finish(Frame(m2.key, m2.data))
    prog.frame_in(P.seal(b"\x03"), conn=7)
    told = prog.maybe(is_bound, timeout=10)
    prog.request("pqc_partner", "pqc_partner_send", 40, key=P.fp, data=b"by fingerprint")
    out = prog.wait(to_p(3))
    handshake_from(prog, P, ek)
    untold = prog.maybe(is_bound, timeout=2)
    check("device: on a link that names connections, answers go back on the frame's connection, and the link is told whose it is only once the handshake is finished",
          ch.key_id == 7 and m2.key_id == 7 and early is None and told is not None and told.key == P.fp and told.key_id == 7 and out.key_id == 0 and untold is None,
          f"challenge on {ch.key_id}, message 2 on {m2.key_id}, told early: {early is not None}, told: {(told.key_id if told else None)}, the program's on {out.key_id}, told with no number: {untold is not None}")
    # Before the device is given a new controller, it has a session with P, which C listed, and one with V, a
    # temporary peer with a token of C's that no epoch has passed.
    V = Party()
    had = temporary_session(prog, V, ek, C.token(V.ek, 9, E + 100)) and delivered(prog, V, b"V before") and delivered(prog, P, b"P before")
    handshake_from(prog, C, ek)
    # A rekey that names P ends P's session: the device's next message to P begins a new handshake. V's session
    # (and the controller's, in which the answer came) is not P's, and goes on.
    plain = commanded(prog, C, 2, E + 4, P.fp)
    prog.request("pqc_partner", "pqc_partner_send", 41, key=P.fp, data=b"after the rekey")
    anew = answered_to(prog, P, ek, 41, b"after the rekey")
    kept_v = delivered(prog, V, b"V after the rekey")
    check("device: rekey of a named peer ends that peer's session, and no other's: a temporary peer's goes on",
          plain == command_answer(2, E + 4, 0) and anew and kept_v, f"{plain.hex()}; a new handshake with the named peer: {anew}; the other's session goes on: {kept_v}")
    plain = commanded(prog, C, 4, E + 5, X.ek + be(2592, 2) + X.pk + epoch_of(XE))
    prog.frame_in(C.start("pqKK", ek))
    f = prog.frame_out(6, C.fp)
    check("device: new_controller is obeyed, and the old controller is refused (1)", plain == command_answer(4, E + 5, 0) and f.body == b"\x01", plain.hex())
    # Both sessions were the old controller's word: neither carries a message now, and each peer is told there is
    # no such session (4), as anyone would be.
    refusal_to = lambda party: (lambda m: m.op == "pqc_link_send" and m.key == party.fp and m.data[1:2] == b"\x06")
    prog.forget(lambda m: refusal_to(P)(m) or refusal_to(V)(m))
    prog.frame_in(P.seal(b"\x00P after"))
    prog.frame_in(V.seal(b"\x00V after"))
    no_p, no_v = prog.maybe(refusal_to(P), timeout=5), prog.maybe(refusal_to(V), timeout=5)
    heard = prog.maybe(lambda m: m.op == "pqc_partner_received" and m.data in (b"P after", b"V after"), timeout=2)
    check("device: new_controller ends what the old controller authorised: a listed peer's session and a temporary peer's (4: no session)",
          had and heard is None and no_p is not None and no_p.data[62:] == b"\x04" and no_v is not None and no_v.data[62:] == b"\x04",
          f"sessions before: {had}; delivered after: {heard.data.decode() if heard else 'nothing'}; refusals: {no_p is not None} {no_v is not None}")
    a = prog.ask("pqc_partner", "pqc_partner_status", 21)
    prog.forget(refusal_to(P))
    prog.frame_in(frame(8, P.fp, session_number(), b""))
    f = prog.maybe(refusal_to(P), timeout=5)
    check("device: the old controller's trust list is gone, and the peer it listed is refused (1)", a.info == b"" and f is not None and f.data[62:] == b"\x01",
          f"the status lists {len(a.info) // 48} peers; {'refused' if f else 'not refused'}")
    check("device: the status names the new controller, and the epoch the command gave for it", a.key == X.fp and a.length == XE, f"{a.length}")
    W = Party()
    temporary(prog, W, ek, X.token(W.ek, 9, XE - 1))
    f = prog.maybe(lambda m: m.op == "pqc_link_send" and m.key == W.fp and m.data[1:2] in (b"\x06", b"\x02"), timeout=20)
    check("device: moved, a token the new controller had ended before is refused (5)", f is not None and f.data[1:2] == b"\x06" and f.data[62:] == b"\x05",
          "nothing came" if f is None else f.data[1:2].hex())
    code = prog.quit()
    prog = Program(exe, cwd)
    attached(prog)
    a = prog.ask("pqc_partner", "pqc_partner_status", 25)
    check("device: after a restart, the new controller is pinned and the trust list is still empty", code == 0 and a.data == me and a.key == X.fp and a.length == XE and a.info == b"",
          f"{code} {a.length} {len(a.info) // 48} peers listed")
    handshake_from(prog, X, ek)
    plain = commanded(prog, X, 5, XE + 1)
    e = prog.event("pqc_partner_wiped")
    check("device: wipe is obeyed and the listener told", plain == command_answer(5, XE + 1, 0), plain.hex())
    a = prog.ask("pqc_partner", "pqc_partner_status", 22)
    b = prog.ask("pqc_session", "pqc_session_identity", 23, key_id=D)
    prog.request("pqc_partner", "pqc_partner_send", 24, key=P.fp, data=b"gone")
    c = prog.answer("pqc_partner_send", 24)
    check("device: after wipe, the device is not set up and its identity is gone", a.data == b"" and a.key == b"" and b.answer == "pqc_unknown_key" and c.answer == "pqc_partner_not_set_up", f"{b.answer} {c.answer}")
    check("device: the program ends again", prog.quit() == 0)


# --- scenario 2: the program is a controller -------------------------------------------------------------------------

def device_side(prog, dev, ctl_ek, epoch, cmd, result, body=None, session=False):
    """dev answers the controller's handshake and command: checks the command and answers it with result. With
    session, the command must come in the session dev has (the one its enrollment was confirmed in)."""
    confirm = b"\x03"
    if not session:
        f = challenged(prog, dev, ctl_ek)
        if not f.tag_ok:
            return False
        prog.frame_in(dev.respond(ctl_ek, f))
        confirm = dev.open(prog.frame_out(3, dev.fp))
    plain = dev.open(prog.frame_out(3, dev.fp))
    ok = confirm == b"\x03" and plain[:2] == bytes([1, cmd]) and plain[2:10] == be(epoch, 8) and (body is None or plain[10:] == body)
    prog.frame_in(dev.seal(command_answer(cmd, epoch, result)))
    return ok


def enrolled(prog, dev, id, manifest, ctl_ek, pk, expected=None, result=None, peek=0):
    """The controller's program enrolls the device it expects (dev by default), and dev answers the offer. With a
    result, dev then answers the controller's handshake, reads the confirmation of the offer in the session, and
    answers it with that result (0: the pin is made); dev.confirmed says whether all of that was as it must be.
    With peek, the registry is asked for (under that id) before dev answers the confirmation: dev.before."""
    prog.request("pqc_controller", "pqc_controller_enroll", id, key=(expected or dev).fp)
    f = prog.frame_out(4)
    good = f.dest == b"" and f.body[:1568] == ctl_ek and f.body[1568:1570] == be(2592, 2) and f.body[1570:4162] == pk and len(f.body) == 4178
    number, dev.offer_epoch = f.body[4162:4170], f.body[4170:]
    dev.ctl_ek = ctl_ek
    prog.frame_in(frame(5, dev.fp, 0, dev.ek + number + manifest))
    if result is not None:
        m1 = challenged(prog, dev, ctl_ek)
        prog.frame_in(dev.respond(ctl_ek, m1))
        first, second = dev.open(prog.frame_out(3, dev.fp)), dev.open(prog.frame_out(3, dev.fp))
        dev.confirmed = m1.tag_ok and first == b"\x03" and second == b"\x06" + offer_hash(f.body)
        if peek:
            dev.before = prog.ask("pqc_controller", "pqc_controller_devices", peek).data
        prog.frame_in(dev.seal(bytes([7, result])))
    a = prog.answer("pqc_controller_enroll", id)
    return good, a


def controller(exe, cwd):
    D1, D2, T, X = Party(), Party(), Party(), Party(signs=True)
    prog = Program(exe, cwd)
    a = prog.ask("pqc_session", "pqc_session_new_identity", 1)
    K, ek = a.key_id, a.data
    s = prog.ask("pqc_signer", "pqc_mldsa_keygen", 2)
    check("controller: an identity and a signing key are made", a.answer == "pqc_done" and s.answer == "pqc_done" and len(s.data) == 2592)
    pk = s.data
    prog.request("pqc_partner", "pqc_link_attach")
    a = prog.ask("pqc_controller", "pqc_controller_setup", 3, key_id=K, length=s.key_id, key=pk)
    me = fp(ek)
    check("controller: setup answers the controller's fingerprint", a.answer == "pqc_done" and a.data == me, a.answer)
    good, a = enrolled(prog, D1, 4, b"manifest one", ek, pk, result=0, peek=60)
    check("controller: an offer goes to the cable with the controller's keys", good)
    check("controller: the expected device's answer is followed by the controller's handshake and, in the session, the SHA-384 of its offer; nothing is registered until the device answers",
          D1.confirmed and D1.before == b"")
    check("controller: the first device is enrolled with its manifest", a.answer == "pqc_done" and a.key == D1.fp and a.data == b"manifest one", a.answer)
    good, a = enrolled(prog, D2, 5, b"manifest two", ek, pk, result=0)
    check("controller: the second device is enrolled", good and D2.confirmed and a.answer == "pqc_done" and a.key == D2.fp)
    # The program names the device it expects. W is expected: Z's answer to the offer is refused, and so is W's
    # own when its manifest is too long. Nothing of either is registered (the registry is looked at below).
    W, Z = Party(), Party()
    unnamed = prog.ask("pqc_controller", "pqc_controller_enroll", 40)
    good, a = enrolled(prog, Z, 41, b"manifest of another", ek, pk, expected=W)
    check("controller: enroll names the expected device; an answer from another device is refused, and the program told which",
          unnamed.answer == "pqc_bad_key_length" and good and a.answer == "pqc_controller_unexpected_device" and a.key == Z.fp and a.data == b"", f"{unnamed.answer} {a.answer}")
    # W holds another offer than the controller's (someone put theirs in its place) and says so; then W holds
    # none (it was started again), and does not answer the controller's call. Neither time is W registered.
    good, a = enrolled(prog, W, 61, b"manifest of W", ek, pk, result=1)
    b = prog.ask("pqc_controller", "pqc_controller_devices", 62)
    check("controller: a device that answers the confirmation 'not the offer I hold' (1) is not registered, and the program is told the enrollment is rejected",
          good and W.confirmed and a.answer == "pqc_controller_enrollment_rejected" and a.length == 1 and a.key == W.fp and a.data == b"" and len(b.data) == 96, f"{a.answer} {a.length} {len(b.data)}")
    good, a = enrolled(prog, W, 63, b"manifest of W", ek, pk)
    b = prog.ask("pqc_controller", "pqc_controller_devices", 64)
    check("controller: a device that does not answer the controller's call (it holds no offer) is not registered: no answer",
          good and a.answer == "pqc_partner_no_answer" and a.data == b"" and len(b.data) == 96, f"{a.answer} {len(b.data)}")
    prog.forget(lambda m: m.op == "pqc_link_send" and m.key == W.fp)
    good, a = enrolled(prog, W, 42, b"m" * 2049, ek, pk)
    b = prog.ask("pqc_controller", "pqc_controller_devices", 43)
    _, c = enrolled(prog, W, 44, b"m" * 2048, ek, pk, result=0)
    d = prog.ask("pqc_controller", "pqc_controller_drop", 45, key=W.fp)
    check("controller: the expected device's manifest of over 2,048 bytes is refused; one of 2,048 is taken",
          good and a.answer == "pqc_partner_manifest_too_long" and a.data == b"" and len(b.data) == 96 and c.answer == "pqc_done" and c.key == W.fp and c.data == b"m" * 2048 and d.answer == "pqc_done",
          f"{a.answer} {len(b.data)} {c.answer} {d.answer}")
    a = prog.ask("pqc_controller", "pqc_controller_devices", 6)
    fps = {a.data[i:i + 48] for i in range(0, len(a.data), 48)}
    check("controller: the registry holds both, epoch 0", fps == {D1.fp, D2.fp} and a.length == 0)

    prog.request("pqc_controller", "pqc_controller_trust", 7, key=D1.fp, data=D2.fp, length=5)
    ok = device_side(prog, D1, ek, 1, 1, 0, be(1, 4) + D2.ek + be(5, 8), session=True)
    a = prog.answer("pqc_controller_trust", 7)
    check("controller: a trust list goes to the device in a session, epoch 1, and its answer comes back", ok and a.answer == "pqc_done", a.answer)
    prog.request("pqc_controller", "pqc_controller_rekey", 8, key=D1.fp)
    plain = D1.open(prog.frame_out(3, D1.fp))
    prog.frame_in(D1.seal(command_answer(2, 2, 1)))
    a = prog.answer("pqc_controller_rekey", 8)
    check("controller: rekey goes with epoch 2, and the device's 'old' comes back", plain == command(2, 2) and a.answer == "pqc_controller_old_epoch", a.answer)
    prog.request("pqc_controller", "pqc_controller_revoke", 9, key=D1.fp, data=D2.fp)
    plain = D1.open(prog.frame_out(3, D1.fp))
    prog.frame_in(D1.seal(command_answer(3, 3, 2)))
    a = prog.answer("pqc_controller_revoke", 9)
    check("controller: revoke goes with epoch 3, and the device's 'malformed' comes back", plain == command(3, 3, D2.fp) and a.answer == "pqc_controller_malformed", a.answer)
    a = prog.ask("pqc_controller", "pqc_controller_trust", 10, key=D1.fp, data=T.fp, length=1)
    check("controller: a trust list naming an unknown device is refused", a.answer == "pqc_controller_unknown_device", a.answer)
    a = prog.ask("pqc_controller", "pqc_controller_token", 11, key=T.ek, length=9, key_id=1)
    t = a.data
    good = (len(t) == 6260 and t[0] == 1 and t[1:49] == me and t[49:1617] == T.ek and t[1617:1625] == be(9, 8) and t[1625:1633] == be(4, 8)
            and mldsa.verify_internal(pk, mldsa.framed(t[:1633], CONTEXT), t[1633:]))
    check("controller: a token binds the peer's key, its permissions and the last epoch, under the controller's signature", a.answer == "pqc_done" and good, a.answer)
    # The program reads the field "-1" as a number below 0 (its digits are not checked), which is all this needs.
    bad = [prog.ask("pqc_controller", "pqc_controller_token", 12 + i, key=T.ek, length=9, key_id=life) for i, life in enumerate((-1, 65536, 2 ** 62))]
    a = prog.ask("pqc_controller", "pqc_controller_token", 15, key=T.ek, length=9, key_id=65535)
    check("controller: a token's life is 0 to 65,535 commands: below, above and a never-ending one are refused unsigned", all(b.answer == "pqc_controller_malformed" and b.data == b"" for b in bad) and a.answer == "pqc_done" and a.data[1625:1633] == be(3 + 65535, 8),
          " ".join(b.answer for b in bad + [a]))
    check("controller: the program ends", prog.quit() == 0)

    prog = Program(exe, cwd)
    prog.request("pqc_partner", "pqc_link_attach")
    a = prog.ask("pqc_controller", "pqc_controller_devices", 20)
    fps = {a.data[i:i + 48] for i in range(0, len(a.data), 48)}
    check("controller: after a restart, the registry and the epoch are back", fps == {D1.fp, D2.fp} and a.length == 3, f"{a.answer} {a.length}")
    a = prog.ask("pqc_controller", "pqc_controller_token", 21, key=T.ek, length=9, key_id=0)
    check("controller: after a restart, a token's last epoch counts from the kept epoch", a.answer == "pqc_done" and a.data[1625:1633] == be(3, 8), a.answer)
    D3 = Party()
    good, a = enrolled(prog, D3, 30, b"manifest three", ek, pk, result=0)
    b = prog.ask("pqc_controller", "pqc_controller_drop", 31, key=D3.fp)
    check("controller: an offer carries the controller's epoch, for the device to begin at",
          good and D3.confirmed and a.answer == "pqc_done" and D3.offer_epoch == be(3, 8) and D1.offer_epoch == be(0, 8) and b.answer == "pqc_done", f"{a.answer} {D3.offer_epoch.hex()} {b.answer}")
    prog.request("pqc_controller", "pqc_controller_move", 22, key=D2.fp, data=X.ek, info=X.pk, length=XE)
    ok = device_side(prog, D2, ek, 4, 4, 0, X.ek + be(2592, 2) + X.pk + be(XE, 8))
    a = prog.answer("pqc_controller_move", 22)
    check("controller: move goes to the device with the new controller's keys and epoch", ok and a.answer == "pqc_done", a.answer)
    prog.request("pqc_controller", "pqc_controller_wipe", 23, key=D1.fp)
    ok = device_side(prog, D1, ek, 5, 5, 0, b"")
    a = prog.answer("pqc_controller_wipe", 23)
    b = prog.ask("pqc_controller", "pqc_controller_devices", 24)
    check("controller: wipe goes to the device, and it leaves the registry", ok and a.answer == "pqc_done" and b.data == D2.fp, a.answer)
    a = prog.ask("pqc_controller", "pqc_controller_drop", 25, key=D2.fp)
    b = prog.ask("pqc_controller", "pqc_controller_devices", 26)
    check("controller: drop takes a device out of the registry", a.answer == "pqc_done" and b.data == b"", a.answer)
    check("controller: the program ends again", prog.quit() == 0)

    # The platform does not destroy a KEK now, so the partner store cannot finish a change. The controller adds
    # the device to its registry when the device has taken its confirmation, and writes the registry: when the store refuses, the
    # program is told so, and the controller reads its registry back and does not answer from the one it had made.
    prog = Program(exe, cwd, keep=True)
    prog.request("pqc_partner", "pqc_link_attach")
    D4 = Party()
    prog.ask("pqc_controller", "pqc_controller_devices", 52)   # asked again until the controller is ready: enrolled() asks once
    good, a = enrolled(prog, D4, 50, b"manifest four", ek, pk, result=0)
    b = prog.ask("pqc_controller", "pqc_controller_devices", 51)
    check("controller: an enrollment the partner store cannot keep is not answered done, and the controller does not go on with a registry its store does not have",
          good and a.answer.startswith("pqc_key_store_") and a.data == b"" and b.answer == "pqc_key_store_unavailable" and b.data == b"" and prog.quit() == 0, f"{a.answer} {b.answer} {len(b.data)}")


# --- scenario 3: the stores fail --------------------------------------------------------------------------------------

def stores(exe, cwd):
    """The program is a device whose platform does not destroy a KEK (the wrapper's test hook), so that a store's
    change fails after it is written, and the store goes out of use (docs/key-store.md). The partner store first
    (a wipe), then the key store (an identity forgotten), then a start with both out of use, then one with both in
    use again."""
    C = Party(signs=True)
    prog = Program(exe, cwd)
    a = prog.ask("pqc_session", "pqc_session_new_identity", 1)
    D, ek = a.key_id, a.data
    b = prog.ask("pqc_session", "pqc_session_new_identity", 2)
    D2 = b.key_id
    k1 = prog.ask("pqc_kem", "pqc_mlkem_keygen", 13).key_id
    attached(prog)
    s = prog.ask("pqc_partner", "pqc_partner_setup", 3, key_id=D, info=b"{}")
    me = fp(ek)
    armed = prog.ask("pqc_partner", "pqc_partner_expect_controller", 15, key=C.fp)
    offer = C.ek + be(2592, 2) + C.pk + os.urandom(8) + epoch_of(E)
    prog.frame_in(frame(4, C.fp, 0, offer))
    prog.frame_out(5, C.fp)
    handshake_from(prog, C, ek)
    plain = confirmed(prog, C, offer)
    prog.event("pqc_partner_enrolled")
    check("stores: a device is set up and enrolled, with a second identity", s.answer == "pqc_done" and armed.answer == "pqc_done" and plain == b"\x07\x00" and b.answer == "pqc_done" and D2 != D and prog.quit() == 0)

    prog = Program(exe, cwd, keep=True)
    attached(prog)
    handshake_from(prog, C, ek)
    plain = commanded(prog, C, 5, E + 1)
    told = prog.maybe(lambda m: m.op == "pqc_partner_event" and m.answer == "pqc_partner_wiped", timeout=3)
    check("stores: a wipe the partner store cannot finish is answered (3: store failed), and the listener is not told of a wipe",
          plain == command_answer(5, E + 1, 3) and told is None, f"{plain.hex()}; told of a wipe: {told is not None}")
    a = prog.ask("pqc_partner", "pqc_partner_status", 4)
    prog.request("pqc_partner", "pqc_partner_send", 5, key=C.fp, data=b"still here?")
    c = prog.answer("pqc_partner_send", 5)
    check("stores: the device does not go on with what its store does not have: it says its store is out of use",
          a.answer == "pqc_key_store_unavailable" and c.answer == "pqc_key_store_unavailable", f"{a.answer} {c.answer}")
    k2 = prog.ask("pqc_kem", "pqc_mlkem_keygen", 14).key_id
    check("stores: a handle that is not kept begins somewhere else each time its actor starts, at 2^32 or more; a kept one is below",
          k1 >= 2 ** 32 and k2 >= 2 ** 32 and k1 != k2 and 0 < D < 2 ** 32 and 0 < D2 < 2 ** 32, f"{k1} {k2} {D} {D2}")
    b = prog.ask("pqc_session", "pqc_forget_key", 6, key_id=D2)
    check("stores: an identity the key store cannot erase is not answered done, and the program ends", b.answer == "pqc_key_store_not_erased" and prog.quit() == 0, b.answer)

    prog = Program(exe, cwd, keep=True)
    prog.request("pqc_partner", "pqc_link_attach")
    a = prog.ask("pqc_partner", "pqc_partner_status", 7)
    b = prog.ask("pqc_session", "pqc_session_identity", 8, key_id=D)
    c = prog.ask("pqc_partner", "pqc_partner_setup", 9, key_id=D, info=b"{}")
    check("stores: with both stores out of use at the start, neither actor says 'not set up' or 'unknown key': both say the store is out of use",
          a.answer == "pqc_key_store_unavailable" and b.answer == "pqc_key_store_unavailable" and c.answer == "pqc_key_store_unavailable" and prog.quit() == 0,
          f"{a.answer} {b.answer} {c.answer}")

    prog = Program(exe, cwd)
    attached(prog)
    a = prog.ask("pqc_partner", "pqc_partner_status", 10)
    b = prog.ask("pqc_session", "pqc_session_identity", 11, key_id=D)
    c = prog.ask("pqc_session", "pqc_session_identity", 12, key_id=D2)
    check("stores: started again with the stores in use, the device has what its store kept: the wipe's empty records, and its identity",
          a.answer == "pqc_done" and a.data == b"" and a.key == b"" and b.answer == "pqc_done" and b.data == ek and c.answer == "pqc_unknown_key" and prog.quit() == 0,
          f"{a.answer} {len(a.data)} {len(a.key)} {b.answer} {c.answer}")


def forget_stores(cwd):
    for name in ("pqc_keys.sildat", "pqc_partner.sildat"):
        subprocess.run([sys.executable, str(ROOT / "tools" / "forget_test_store.py"), str(Path(cwd) / name)], check=False)


def main():
    if sys.argv[1:] == ["--expected"]:
        for label in CHECKS:
            print(f"{label}: ok")
        return
    exe = str(Path(sys.argv[1]).resolve())
    for scenario in (device, controller, stores):
        cwd = tempfile.mkdtemp(prefix=f"pqc_{scenario.__name__}_")
        try:
            scenario(exe, cwd)
        finally:
            forget_stores(cwd)
            for leftover in Path(cwd).iterdir():
                leftover.unlink()
            Path(cwd).rmdir()


if __name__ == "__main__":
    main()
