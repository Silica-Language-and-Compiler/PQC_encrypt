#!/usr/bin/env python3
"""Test of the partner protocol (docs/partner-protocol.md, "The partner protocol as built"): the driver.

    python3 tests/partner_actor_kat/driver.py <program>      prints the checks, one line each
    python3 tests/partner_actor_kat/driver.py --expected     prints what they must be

The program (main.silica) is the extension behind a link on standard input and output. This driver plays everything
outside it, with the references of the other tests and nothing from lib/: PQNoise (tests/pqnoise_kat/pqnoise_ref.py,
itself checked against Clatter), ML-KEM-1024 (tests/mlkem_kat) and ML-DSA-87 (tests/mldsa_kat). So the frames,
prologues, commands and tokens of the protocol are checked against a second implementation, written from the
document.

Two scenarios, each in a directory of its own, each with a restart of the program in the middle:
  device      the program is a device (:pqc_partner). The driver is its controller C, a second controller X,
              listed peers P and Q, a stranger S and temporary peers T and U.
  controller  the program is a controller (:pqc_controller and its :pqc_partner). The driver is its devices D1
              and D2, a temporary peer T and a new controller X.
Every line is a check that passed ("ok") or what went wrong. Afterwards the stores the program made are removed,
with their KEKs (tools/forget_test_store.py).
"""
import hashlib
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
    "device: an offer is answered with the device's key, the offer's number and the manifest",
    "device: the listener is told of the enrollment",
    "device: a second offer is refused (3: enrolled)",
    "device: the status names the controller, epoch 0",
    "device: the controller's handshake is answered",
    "device: a trust list is obeyed and answered (done)",
    "device: the listener is told the command was obeyed",
    "device: a command with an old epoch is answered (1: old)",
    "device: a malformed command is answered (2: malformed)",
    "device: a message to a listed peer begins a handshake",
    "device: the device confirms first, then sends the message",
    "device: the program is answered once the message is with the link",
    "device: a message from the peer is delivered, with its permissions",
    "device: a stranger's message 1 is refused (1: not trusted)",
    "device: a second handshake while one is read is refused (2: busy)",
    "device: the first handshake goes on",
    "device: crossed handshakes: the lower fingerprint's goes on and the message goes",
    "device: a token with an altered signature is refused (5)",
    "device: a token for another key is refused (5)",
    "device: a token signed by another controller is refused (5)",
    "device: a token whose last epoch has passed is refused (5)",
    "device: a temporary peer with a good token is answered",
    "device: its message is delivered as temporary, with the token's permissions",
    "device: rekey is obeyed",
    "device: the temporary peer's session ended with the epoch (4: no session)",
    "device: revoke is obeyed, and the revoked peer is refused (1)",
    "device: the status shows the epoch and the trust list",
    "device: the program ends",
    "device: after a restart, the pin, the epoch and the trust list are back",
    "device: after a restart, a listed peer's handshake and message go through",
    "device: new_controller is obeyed, and the old controller is refused (1)",
    "device: the status names the new controller, epoch 0",
    "device: wipe is obeyed and the listener told",
    "device: after wipe, the device is not set up and its identity is gone",
    "device: the program ends again",
    # controller
    "controller: an identity and a signing key are made",
    "controller: setup answers the controller's fingerprint",
    "controller: an offer goes to the cable with the controller's keys",
    "controller: the first device is enrolled with its manifest",
    "controller: the second device is enrolled",
    "controller: the registry holds both, epoch 0",
    "controller: a trust list goes to the device in a session, epoch 1, and its answer comes back",
    "controller: rekey goes with epoch 2, and the device's 'old' comes back",
    "controller: revoke goes with epoch 3, and the device's 'malformed' comes back",
    "controller: a trust list naming an unknown device is refused",
    "controller: a token binds the peer's key, its permissions and the last epoch, under the controller's signature",
    "controller: the program ends",
    "controller: after a restart, the registry and the epoch are back",
    "controller: after a restart, a token's last epoch counts from the kept epoch",
    "controller: move goes to the device with the new controller's keys",
    "controller: wipe goes to the device, and it leaves the registry",
    "controller: drop takes a device out of the registry",
    "controller: the program ends again",
]

_done = []


def check(label, ok, detail=""):
    expected = CHECKS[len(_done)] if len(_done) < len(CHECKS) else "(no more checks)"
    if label != expected:
        print(f"{label}: OUT OF ORDER (expected {expected})", flush=True)
    print(f"{label}: {'ok' if ok else 'FAILED ' + detail}", flush=True)
    _done.append(label)
    if not ok:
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


def prologue(initiator, responder, sn):
    return b"PQC_encrypt partner v1" + initiator + responder + be(sn, 8)


def session_number():
    return int.from_bytes(os.urandom(8), "big") >> 2


class Party:
    """Someone outside the program: an ML-KEM-1024 key pair, and an ML-DSA-87 one if it signs."""

    def __init__(self, signs=False):
        self.ek, self.dk = mlkem.keygen(os.urandom(32), os.urandom(32))
        self.fp = fp(self.ek)
        self.pk, self.sk = mldsa.keygen(os.urandom(32)) if signs else (b"", b"")
        self.hs, self.sn, self.send, self.recv = None, 0, None, None

    def start(self, pattern, device_ek, payload=b""):
        """Message 1 of a handshake with the device, as a frame (pqKK: type 1; pqIK: type 7)."""
        self.sn = session_number()
        self.hs = ref.Handshake(pattern, True, prologue(self.fp, fp(device_ek), self.sn), (self.ek, self.dk), device_ek)
        return frame(1 if pattern == "pqKK" else 7, self.fp, self.sn, self.hs.write(payload, os.urandom(96)))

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
    def __init__(self, exe, cwd):
        self.p = subprocess.Popen([exe], cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        self.lines, self.pending, self.held = queue.Queue(), [], None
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

    def frame_in(self, f):
        self.request("pqc_partner", "pqc_link_frame", data=f)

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

def handshake_from(prog, party, device_ek):
    """party begins pqKK with the device and confirms: the session is ready both ways."""
    prog.frame_in(party.start("pqKK", device_ek))
    m2 = prog.frame_out(2, party.fp)
    party.finish(m2)
    prog.frame_in(party.seal(b"\x03"))
    return m2


def commanded(prog, ctl, cmd, epoch, body=b""):
    prog.frame_in(ctl.seal(command(cmd, epoch, body)))
    return ctl.open(prog.frame_out(3, ctl.fp))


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

    number = os.urandom(8)
    prog.frame_in(frame(4, C.fp, 0, C.ek + be(2592, 2) + C.pk + number))
    f = prog.frame_out(5, C.fp)
    check("device: an offer is answered with the device's key, the offer's number and the manifest", f.body == ek + number + manifest and f.sender == me)
    e = prog.event("pqc_partner_enrolled")
    check("device: the listener is told of the enrollment", e.key == C.fp)
    prog.frame_in(frame(4, X.fp, 0, X.ek + be(2592, 2) + X.pk + os.urandom(8)))
    f = prog.frame_out(6, X.fp)
    check("device: a second offer is refused (3: enrolled)", f.body == b"\x03")
    a = prog.ask("pqc_partner", "pqc_partner_status", 6)
    check("device: the status names the controller, epoch 0", a.key == C.fp and a.length == 0 and a.data == me)

    handshake_from(prog, C, ek)
    check("device: the controller's handshake is answered", True)
    trust = be(2, 4) + P.ek + be(7, 8) + Q.ek + be(7, 8)
    plain = commanded(prog, C, 1, 1, trust)
    check("device: a trust list is obeyed and answered (done)", plain == command_answer(1, 1, 0), plain.hex())
    e = prog.event("pqc_partner_obeyed")
    check("device: the listener is told the command was obeyed", e.length == 1 and e.key == C.fp)
    plain = commanded(prog, C, 2, 1)
    check("device: a command with an old epoch is answered (1: old)", plain == command_answer(2, 1, 1), plain.hex())
    plain = commanded(prog, C, 3, 2, b"0123456789")
    check("device: a malformed command is answered (2: malformed)", plain == command_answer(3, 2, 2), plain.hex())

    prog.request("pqc_partner", "pqc_partner_send", 10, key=P.fp, data=b"hello P")
    f = prog.frame_out(1, P.fp)
    check("device: a message to a listed peer begins a handshake", f.sender == me)
    prog.frame_in(P.respond(ek, f))
    first, second = P.open(prog.frame_out(3, P.fp)), P.open(prog.frame_out(3, P.fp))
    check("device: the device confirms first, then sends the message", first == b"\x03" and second == b"\x00hello P", f"{first!r} {second!r}")
    a = prog.answer("pqc_partner_send", 10)
    check("device: the program is answered once the message is with the link", a.answer == "pqc_done", a.answer)
    prog.frame_in(P.seal(b"\x00hi device"))
    r = prog.received()
    check("device: a message from the peer is delivered, with its permissions", r.key == P.fp and r.data == b"hi device" and r.length == 7 and r.answer == "pqc_done")

    prog.frame_in(S.start("pqKK", ek))
    f = prog.frame_out(6, S.fp)
    check("device: a stranger's message 1 is refused (1: not trusted)", f.body == b"\x01")
    p_hs = Party.__new__(Party)
    p_hs.__dict__.update(P.__dict__)
    prog.hold()
    prog.frame_in(Q.start("pqKK", ek))
    prog.frame_in(p_hs.start("pqKK", ek))
    prog.release()
    f = prog.frame_out(6, P.fp)
    check("device: a second handshake while one is read is refused (2: busy)", f.body == b"\x02")
    Q.finish(prog.frame_out(2, Q.fp))
    prog.frame_in(Q.seal(b"\x03"))
    prog.frame_in(Q.seal(b"\x00from Q"))
    r = prog.received()
    check("device: the first handshake goes on", r.key == Q.fp and r.data == b"from Q")

    prog.ask("pqc_partner", "pqc_partner_end", 11, key=P.fp)
    prog.hold()
    prog.request("pqc_partner", "pqc_partner_send", 12, key=P.fp, data=b"crossed")
    prog.frame_in(P.start("pqKK", ek))
    prog.release()
    if me < P.fp:
        prog.frame_in(P.respond(ek, prog.frame_out(1, P.fp)))
    else:
        P.finish(prog.frame_out(2, P.fp))
        prog.frame_in(P.seal(b"\x03"))
    got = [P.open(prog.frame_out(3, P.fp)) for _ in range(2 if me < P.fp else 1)]
    check("device: crossed handshakes: the lower fingerprint's goes on and the message goes", got[-1] == b"\x00crossed", repr(got))

    for label, token in [
        ("device: a token with an altered signature is refused (5)", altered(C.token(T.ek, 9, 1))),
        ("device: a token for another key is refused (5)", C.token(U.ek, 9, 1)),
        ("device: a token signed by another controller is refused (5)", C.token(T.ek, 9, 1, signer=X)),
        ("device: a token whose last epoch has passed is refused (5)", C.token(T.ek, 9, 0)),
    ]:
        prog.frame_in(T.start("pqIK", ek, token))
        f = prog.frame_out(6, T.fp)
        check(label, f.body == b"\x05", f.body.hex())
    prog.frame_in(T.start("pqIK", ek, C.token(T.ek, 9, 1)))
    T.finish(prog.frame_out(2, T.fp))
    check("device: a temporary peer with a good token is answered", True)
    prog.frame_in(T.seal(b"\x03"))
    prog.frame_in(T.seal(b"\x00temporary"))
    r = prog.received()
    check("device: its message is delivered as temporary, with the token's permissions", r.key == T.fp and r.data == b"temporary" and r.length == 9 and r.answer == "pqc_partner_temporary")

    plain = commanded(prog, C, 2, 2)
    check("device: rekey is obeyed", plain == command_answer(2, 2, 0), plain.hex())
    prog.frame_in(T.seal(b"\x00after the epoch"))
    f = prog.frame_out(6, T.fp)
    check("device: the temporary peer's session ended with the epoch (4: no session)", f.body == b"\x04")
    plain = commanded(prog, C, 3, 3, Q.fp)
    prog.frame_in(Q.start("pqKK", ek))
    f = prog.frame_out(6, Q.fp)
    check("device: revoke is obeyed, and the revoked peer is refused (1)", plain == command_answer(3, 3, 0) and f.body == b"\x01")
    a = prog.ask("pqc_partner", "pqc_partner_status", 13)
    check("device: the status shows the epoch and the trust list", a.length == 3 and a.info == P.fp, f"{a.length} {len(a.info)}")
    check("device: the program ends", prog.quit() == 0)

    prog = Program(exe, cwd)
    attached(prog)
    a = prog.ask("pqc_partner", "pqc_partner_status", 20)
    check("device: after a restart, the pin, the epoch and the trust list are back", a.data == me and a.key == C.fp and a.length == 3 and a.info == P.fp, f"{a.answer} {a.length}")
    handshake_from(prog, P, ek)
    prog.frame_in(P.seal(b"\x00after the restart"))
    r = prog.received()
    check("device: after a restart, a listed peer's handshake and message go through", r.key == P.fp and r.data == b"after the restart")
    handshake_from(prog, C, ek)
    plain = commanded(prog, C, 4, 4, X.ek + be(2592, 2) + X.pk)
    prog.frame_in(C.start("pqKK", ek))
    f = prog.frame_out(6, C.fp)
    check("device: new_controller is obeyed, and the old controller is refused (1)", plain == command_answer(4, 4, 0) and f.body == b"\x01", plain.hex())
    a = prog.ask("pqc_partner", "pqc_partner_status", 21)
    check("device: the status names the new controller, epoch 0", a.key == X.fp and a.length == 0)
    handshake_from(prog, X, ek)
    plain = commanded(prog, X, 5, 1)
    e = prog.event("pqc_partner_wiped")
    check("device: wipe is obeyed and the listener told", plain == command_answer(5, 1, 0), plain.hex())
    a = prog.ask("pqc_partner", "pqc_partner_status", 22)
    b = prog.ask("pqc_session", "pqc_session_identity", 23, key_id=D)
    prog.request("pqc_partner", "pqc_partner_send", 24, key=P.fp, data=b"gone")
    c = prog.answer("pqc_partner_send", 24)
    check("device: after wipe, the device is not set up and its identity is gone", a.data == b"" and a.key == b"" and b.answer == "pqc_unknown_key" and c.answer == "pqc_partner_not_set_up", f"{b.answer} {c.answer}")
    check("device: the program ends again", prog.quit() == 0)


# --- scenario 2: the program is a controller -------------------------------------------------------------------------

def device_side(prog, dev, ctl_ek, epoch, cmd, result, body=None):
    """dev answers the controller's handshake and command: checks the command and answers it with result."""
    prog.frame_in(dev.respond(ctl_ek, prog.frame_out(1, dev.fp)))
    ctl_fp = fp(ctl_ek)
    confirm = dev.open(prog.frame_out(3, dev.fp))
    plain = dev.open(prog.frame_out(3, dev.fp))
    ok = confirm == b"\x03" and plain[:2] == bytes([1, cmd]) and plain[2:10] == be(epoch, 8) and (body is None or plain[10:] == body)
    prog.frame_in(dev.seal(command_answer(cmd, epoch, result)))
    return ok


def enrolled(prog, dev, id, manifest, ctl_ek, pk):
    prog.request("pqc_controller", "pqc_controller_enroll", id)
    f = prog.frame_out(4)
    good = f.dest == b"" and f.body[:1568] == ctl_ek and f.body[1568:1570] == be(2592, 2) and f.body[1570:4162] == pk
    number = f.body[4162:]
    dev.ctl_ek = ctl_ek
    prog.frame_in(frame(5, dev.fp, 0, dev.ek + number + manifest))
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
    good, a = enrolled(prog, D1, 4, b"manifest one", ek, pk)
    check("controller: an offer goes to the cable with the controller's keys", good)
    check("controller: the first device is enrolled with its manifest", a.answer == "pqc_done" and a.key == D1.fp and a.data == b"manifest one", a.answer)
    good, a = enrolled(prog, D2, 5, b"manifest two", ek, pk)
    check("controller: the second device is enrolled", good and a.answer == "pqc_done" and a.key == D2.fp)
    a = prog.ask("pqc_controller", "pqc_controller_devices", 6)
    fps = {a.data[i:i + 48] for i in range(0, len(a.data), 48)}
    check("controller: the registry holds both, epoch 0", fps == {D1.fp, D2.fp} and a.length == 0)

    prog.request("pqc_controller", "pqc_controller_trust", 7, key=D1.fp, data=D2.fp, length=5)
    ok = device_side(prog, D1, ek, 1, 1, 0, be(1, 4) + D2.ek + be(5, 8))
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
    check("controller: the program ends", prog.quit() == 0)

    prog = Program(exe, cwd)
    prog.request("pqc_partner", "pqc_link_attach")
    a = prog.ask("pqc_controller", "pqc_controller_devices", 20)
    fps = {a.data[i:i + 48] for i in range(0, len(a.data), 48)}
    check("controller: after a restart, the registry and the epoch are back", fps == {D1.fp, D2.fp} and a.length == 3, f"{a.answer} {a.length}")
    a = prog.ask("pqc_controller", "pqc_controller_token", 21, key=T.ek, length=9, key_id=0)
    check("controller: after a restart, a token's last epoch counts from the kept epoch", a.answer == "pqc_done" and a.data[1625:1633] == be(3, 8), a.answer)
    prog.request("pqc_controller", "pqc_controller_move", 22, key=D2.fp, data=X.ek, info=X.pk)
    ok = device_side(prog, D2, ek, 4, 4, 0, X.ek + be(2592, 2) + X.pk)
    a = prog.answer("pqc_controller_move", 22)
    check("controller: move goes to the device with the new controller's keys", ok and a.answer == "pqc_done", a.answer)
    prog.request("pqc_controller", "pqc_controller_wipe", 23, key=D1.fp)
    ok = device_side(prog, D1, ek, 5, 5, 0, b"")
    a = prog.answer("pqc_controller_wipe", 23)
    b = prog.ask("pqc_controller", "pqc_controller_devices", 24)
    check("controller: wipe goes to the device, and it leaves the registry", ok and a.answer == "pqc_done" and b.data == D2.fp, a.answer)
    a = prog.ask("pqc_controller", "pqc_controller_drop", 25, key=D2.fp)
    b = prog.ask("pqc_controller", "pqc_controller_devices", 26)
    check("controller: drop takes a device out of the registry", a.answer == "pqc_done" and b.data == b"", a.answer)
    check("controller: the program ends again", prog.quit() == 0)


def forget_stores(cwd):
    for name in ("pqc_keys.sildat", "pqc_partner.sildat"):
        subprocess.run([sys.executable, str(ROOT / "tools" / "forget_test_store.py"), str(Path(cwd) / name)], check=False)


def main():
    if sys.argv[1:] == ["--expected"]:
        for label in CHECKS:
            print(f"{label}: ok")
        return
    exe = str(Path(sys.argv[1]).resolve())
    for scenario in (device, controller):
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
