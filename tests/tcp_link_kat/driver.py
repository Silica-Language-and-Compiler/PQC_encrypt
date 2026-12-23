#!/usr/bin/env python3
"""Test of the TCP link (lib/links/dangerous_pqc_tcp_link.silica; docs/partner-protocol.md, "The TCP link"): the driver.

    python3 tests/tcp_link_kat/driver.py <program>      prints the checks, one line each
    python3 tests/tcp_link_kat/driver.py --expected     prints what they must be

Three copies of the program (main.silica) run at once, each in a directory of its own: a controller C and two devices
A and B. They speak to each other only over TCP on 127.0.0.1, through the link; the driver only sends each program its
requests and reads its answers. C enrolls A and B (each device armed for C's fingerprint, C expecting the
device's, and C confirming its offer to each in a session before either keeps anything), gives each a trust list
that names the other, and A and B then
exchange messages over a connection of their own. Then the driver itself connects to the links' ports, as anyone on
the network can, and checks what such a connection cannot do (the link's header, "What a connection may do"): take a
peer's session frames by speaking for its fingerprint, be sent the calls and hails a device makes to a peer by
speaking for that peer's fingerprint, put a transport frame before the partner, shut a peer out by
speaking for its fingerprint first (whether the peer is connected or away), receive an enrollment offer, hold the
link's places against newcomers, or stay for more than 30 seconds without finishing a handshake. It is also a
temporary peer R, with a token of the controller's and the references' PQNoise (tests/partner_actor_kat/driver.py),
which finishes a handshake over a connection of the driver's: so the driver sees that what is for R goes to the
connection bound to R and to no other, and that a bound connection is neither closed for room nor timed out. And a
device's own program sends its link what only the link's own actors may (ticks, the end of each connection): the
link takes none of it. Every line is a check that passed ("ok") or what went wrong.
Afterwards the stores the programs made are removed, with their KEKs (tools/forget_test_store.py).
"""
import hashlib
import importlib.util
import os
import queue
import select
import socket
import struct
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


# The partner protocol's other side, from the references (PQNoise, ML-KEM-1024): the driver of partner_actor_kat.
pd = _load("pqc_partner_driver", ROOT / "tests" / "partner_actor_kat" / "driver.py")

CHECKS = [
    "each program makes an identity; the controller a signing key",
    "each link listens on a port of its own",
    "the devices are set up",
    "the controller is set up",
    "the controller connects to A",
    "A is enrolled over TCP, with its manifest",
    "A's listener is told of the enrollment",
    "the controller connects to B",
    "B is enrolled over TCP, with its manifest",
    "A obeys a trust list naming B, sent in a session over TCP",
    "B obeys a trust list naming A",
    "A connects to B",
    "A's message reaches B, from A, with its permissions",
    "B's answer reaches A over the connection A opened",
    "A closes the connection; B's link reports it",
    "a message to B with no connection is refused",
    "A connects again, and a new handshake carries a message",
    "a connection that speaks for A's fingerprint gets none of A's session, and B's message still reaches A",
    "a transport frame from a connection that finished no handshake is dropped",
    "a short frame does not make a connection forget whom it speaks for",
    "a stranger that speaks for a peer's fingerprint is sent none of the device's calls and hails to that peer",
    "a send to a peer that has only a connection it opened itself is answered link down; the peer's own call is answered there",
    "two peers that begin at once, each over the connection it dialed, settle on one session",
    "a stranger that speaks for A's fingerprint while A is away does not shut A out when it comes",
    "a stranger that speaks for a peer's fingerprint first does not keep it out: its handshake is finished on its own connection",
    "a message for a peer goes only to the connection bound to it",
    "a frame on a bound connection under another fingerprint is dropped",
    "a stranger's call passes the link, and is refused (1: not trusted)",
    "a temporary peer's hail passes the link, and is answered with the device's watchword",
    "an enrollment offer goes only to a connection the controller dialed",
    "strangers cannot fill the link: the first of them make room for the last, and bound connections stay",
    "a connection that finishes no handshake is closed after 30 seconds, whatever it sends; a bound one stays",
    "ticks and connection ends that the program itself sends the link are not taken: no connection is closed or lost",
    "a connection that a stranger resets does not end the program",
    "a dial that fails is answered, and the program goes on",
    "the programs end",
]

_done = []


def check(label, ok, detail=""):
    expected = CHECKS[len(_done)] if len(_done) < len(CHECKS) else "(no more checks)"
    if label != expected:
        print(f"{label}: OUT OF ORDER (expected {expected})", flush=True)
    print(f"{label}: {'ok' if ok else 'FAILED ' + str(detail)}", flush=True)
    _done.append(label)
    if not ok and os.environ.get("PQC_PRIOR_WIRE") != "1":   # set to go on after a check that fails
        raise SystemExit(1)


def fp(ek):
    return hashlib.sha384(ek).digest()


class Message:
    """A line of the printer: M <op> <id> <answer> <key_id> <length> <key> <data> <info> <reply_to>."""

    def __init__(self, line):
        parts = line.split(" ")
        if len(parts) != 10 or parts[0] != "M":
            raise SystemExit(f"not a message line: {line[:200]}")
        u = lambda s: b"" if s == "-" else bytes.fromhex(s)
        self.op, self.id, self.answer = parts[1], int(parts[2]), parts[3]
        self.key_id, self.length = int(parts[4]), int(parts[5])
        self.key, self.data, self.info, self.reply_to = u(parts[6]), u(parts[7]), u(parts[8]), parts[9]


class Program:
    def __init__(self, name, exe, cwd):
        self.name = name
        self.p = subprocess.Popen([exe], cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        self.lines, self.pending = queue.Queue(), []
        threading.Thread(target=self._read, daemon=True).start()
        first = self.lines.get(timeout=TIMEOUT)
        if first != "READY":
            raise SystemExit(f"{name} did not start: {first}")

    def _read(self):
        for raw in self.p.stdout:
            self.lines.put(raw.decode().rstrip("\n"))
        self.lines.put(None)

    def request(self, to, op, id=0, key_id=0, length=0, key=b"", data=b"", info=b""):
        h = lambda b: b.hex() if b else "-"
        try:
            self.p.stdin.write(f"R {to} {op} {id} {key_id} {length} {h(key)} {h(data)} {h(info)}\n".encode())
            self.p.stdin.flush()
        except BrokenPipeError:
            raise SystemExit(f"{self.name} ended: " + self.p.stderr.read().decode()[-3000:])

    def wait(self, want, timeout=TIMEOUT, must=True):
        """The first message that `want` takes. When none comes in time: the driver stops, or None when not `must`."""
        for i, m in enumerate(self.pending):
            if want(m):
                return self.pending.pop(i)
        end = time.time() + timeout
        while True:
            try:
                line = self.lines.get(timeout=max(0.1, end - time.time()))
            except queue.Empty:
                if not must:
                    return None
                raise SystemExit(f"{self.name}: nothing came: waited {timeout} s")
            if line is None:
                if not must:
                    self.lines.put(None)
                    return None
                raise SystemExit(f"{self.name} ended: " + self.p.stderr.read().decode())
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

    def quit(self):
        try:
            self.p.stdin.write(b"Q\n")
            self.p.stdin.flush()
        except BrokenPipeError:
            pass
        return self.p.wait(timeout=TIMEOUT)


MAX_ACCEPTED = 32  # max_accepted() of the link


def frame(kind, sender, session=0, body=b""):
    """A frame of the partner protocol (docs/partner-protocol.md, "Frames")."""
    return bytes([1, kind]) + sender + session.to_bytes(8, "big") + len(body).to_bytes(4, "big") + body


class Raw:
    """A TCP connection of the driver's own to a link's port: anyone on the network. It speaks the link's wire
    format, each frame behind a 4-byte big-endian length, and has no key."""

    def __init__(self, port):
        self.s = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.buf, self.closed = b"", False

    def send(self, payload):
        try:
            self.s.sendall(len(payload).to_bytes(4, "big") + payload)
        except OSError:
            self.closed = True

    def read(self, seconds, until=None):
        """The frames that arrive within `seconds`; it returns as soon as one of them satisfies `until`, or the
        link closes the connection (self.closed)."""
        frames, end = [], time.time() + seconds
        while not self.closed:
            while len(self.buf) >= 4 and len(self.buf) >= 4 + int.from_bytes(self.buf[:4], "big"):
                n = int.from_bytes(self.buf[:4], "big")
                frames.append(self.buf[4:4 + n])
                self.buf = self.buf[4 + n:]
            if until and any(until(f) for f in frames):
                break
            left = end - time.time()
            if left <= 0 or not select.select([self.s], [], [], left)[0]:
                break
            try:
                chunk = self.s.recv(65536)
            except OSError:
                chunk = b""
            if not chunk:
                self.closed = True
            self.buf += chunk
        return frames

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


def temporary(conn, party, device_ek, device_fp, token):
    """party, a temporary peer the driver plays (tests/partner_actor_kat/driver.py, Party), finishes pqIK with a
    device over the connection conn: a hail, the device's watchword, message 1 with the token, the device's message
    2, and the confirmation. False when the device did not answer."""
    conn.send(frame(10, party.fp, pd.session_number()))
    words = [f for f in conn.read(10, until=is_frame(11, device_fp)) if is_frame(11, device_fp)(f)]
    if not words:
        return False
    conn.send(party.start("pqIK", device_ek, token, words[0][62:]))
    want = lambda f: is_frame(2, device_fp)(f) and f[50:58] == party.sn.to_bytes(8, "big")
    answers = [f for f in conn.read(20, until=want) if want(f)]
    if not answers:
        return False
    party.finish(pd.Frame(b"", answers[0]))
    conn.send(party.seal(b"\x03"))
    return True


def opened(party, f):
    """The plaintext of a transport frame in party's session, or None."""
    try:
        return party.open(pd.Frame(b"", f))
    except Exception:
        return None


def alive(program, id):
    """Whether the program still answers: its link is asked to listen on one more port."""
    try:
        program.request("pqc_tcp_link", "pqc_tcp_listen", id, data=b"listen:0")
        a = program.wait(lambda m: m.op == "pqc_tcp_listen" and m.id == id and m.reply_to != "none", timeout=20, must=False)
    except SystemExit:
        return False
    return a is not None and port_of(a) > 0


def is_frame(kind, sender):
    return lambda f: len(f) >= 62 and f[0] == 1 and f[1] == kind and f[2:50] == sender


def port_of(a):
    """The port of a listener's answer, info "port:<n>"."""
    text = a.info.decode()
    return int(text.split(":")[1]) if text.startswith("port:") else 0


def scenario(exe, dirs):
    C = Program("C", exe, dirs[0])
    A = Program("A", exe, dirs[1])
    B = Program("B", exe, dirs[2])
    progs = (C, A, B)
    try:
        ids = [p.ask("pqc_session", "pqc_session_new_identity", 1) for p in progs]
        s = C.ask("pqc_signer", "pqc_mldsa_keygen", 2)
        check("each program makes an identity; the controller a signing key",
              all(a.answer == "pqc_done" and len(a.data) == 1568 for a in ids) and s.answer == "pqc_done" and len(s.data) == 2592)
        fp_c, fp_a, fp_b = (fp(a.data) for a in ids)

        for p in progs:
            p.request("pqc_tcp_link", "pqc_tcp_listen", 3, data=b"listen:0")
        ports = [port_of(p.answer("pqc_tcp_listen", 3)) for p in progs]
        check("each link listens on a port of its own", all(ports) and len(set(ports)) == 3, ports)
        port_c, port_a, port_b = ports

        for p, a, n in ((A, ids[1], b"device A"), (B, ids[2], b"device B")):
            p.ask("pqc_partner", "pqc_partner_listen", 4)
        a_set = A.ask("pqc_partner", "pqc_partner_setup", 5, key_id=ids[1].key_id, info=b"manifest A")
        b_set = B.ask("pqc_partner", "pqc_partner_setup", 5, key_id=ids[2].key_id, info=b"manifest B")
        check("the devices are set up", a_set.answer == "pqc_done" and a_set.data == fp_a and b_set.answer == "pqc_done" and b_set.data == fp_b,
              (a_set.answer, b_set.answer))
        c_set = C.ask("pqc_controller", "pqc_controller_setup", 6, key_id=ids[0].key_id, length=s.key_id, key=s.data)
        check("the controller is set up", c_set.answer == "pqc_done" and c_set.data == fp_c, c_set.answer)

        C.request("pqc_tcp_link", "pqc_tcp_connect", 7, data=f"127.0.0.1:{port_a}:5000".encode())
        a = C.answer("pqc_tcp_connect", 7)
        check("the controller connects to A", a.answer == "pqc_done", a.answer)
        # Each program names the other by the fingerprint it expects (given here by the driver, out of band): A arms
        # enrollment for C's offer, and C enrolls the device whose fingerprint is A's.
        armed = A.ask("pqc_partner", "pqc_partner_expect_controller", 30, key=fp_c)
        C.request("pqc_controller", "pqc_controller_enroll", 8, key=fp_a)
        a = C.answer("pqc_controller_enroll", 8)
        check("A is enrolled over TCP, with its manifest", armed.answer == "pqc_done" and a.answer == "pqc_done" and a.key == fp_a and a.data == b"manifest A",
              (armed.answer, a.answer))
        e = A.wait(lambda m: m.op == "pqc_partner_event" and m.answer == "pqc_partner_enrolled")
        check("A's listener is told of the enrollment", e is not None)

        C.request("pqc_tcp_link", "pqc_tcp_connect", 9, data=f"127.0.0.1:{port_b}:5000".encode())
        a = C.answer("pqc_tcp_connect", 9)
        check("the controller connects to B", a.answer == "pqc_done", a.answer)
        armed = B.ask("pqc_partner", "pqc_partner_expect_controller", 30, key=fp_c)
        C.request("pqc_controller", "pqc_controller_enroll", 10, key=fp_b)
        a = C.answer("pqc_controller_enroll", 10)
        check("B is enrolled over TCP, with its manifest", armed.answer == "pqc_done" and a.answer == "pqc_done" and a.key == fp_b and a.data == b"manifest B",
              (armed.answer, a.answer))

        C.request("pqc_controller", "pqc_controller_trust", 11, key=fp_a, data=fp_b, length=5)
        a = C.answer("pqc_controller_trust", 11)
        obeyed = A.wait(lambda m: m.op == "pqc_partner_event" and m.answer == "pqc_partner_obeyed")
        check("A obeys a trust list naming B, sent in a session over TCP", a.answer == "pqc_done" and obeyed.length == 1, a.answer)
        C.request("pqc_controller", "pqc_controller_trust", 12, key=fp_b, data=fp_a, length=6)
        a = C.answer("pqc_controller_trust", 12)
        check("B obeys a trust list naming A", a.answer == "pqc_done", a.answer)

        A.request("pqc_tcp_link", "pqc_tcp_connect", 13, data=f"127.0.0.1:{port_b}:5000".encode())
        a = A.answer("pqc_tcp_connect", 13)
        check("A connects to B", a.answer == "pqc_done", a.answer)
        conn_ab = a.key_id
        A.request("pqc_partner", "pqc_partner_send", 14, key=fp_b, data=b"hello from A")
        sent = A.answer("pqc_partner_send", 14)
        got = B.wait(lambda m: m.op == "pqc_partner_received" and m.data == b"hello from A")
        check("A's message reaches B, from A, with its permissions", sent.answer == "pqc_done" and got.key == fp_a and got.length == 6,
              (sent.answer, got.length))
        B.request("pqc_partner", "pqc_partner_send", 15, key=fp_a, data=b"hello from B")
        sent = B.answer("pqc_partner_send", 15)
        got = A.wait(lambda m: m.op == "pqc_partner_received" and m.data == b"hello from B")
        check("B's answer reaches A over the connection A opened", sent.answer == "pqc_done" and got.key == fp_b and got.length == 5,
              (sent.answer, got.length))

        A.request("pqc_tcp_link", "pqc_tcp_close", 16, key_id=conn_ab)
        a = A.answer("pqc_tcp_close", 16)
        B.request("pqc_partner", "pqc_partner_status", 17)
        time.sleep(1)
        check("A closes the connection; B's link reports it", a.answer == "pqc_done")
        A.request("pqc_partner", "pqc_partner_send", 18, key=fp_b, data=b"nobody hears this")
        a = A.answer("pqc_partner_send", 18)
        check("a message to B with no connection is refused", a.answer != "pqc_done", a.answer)

        A.request("pqc_tcp_link", "pqc_tcp_connect", 19, data=f"127.0.0.1:{port_b}:5000".encode())
        a = A.answer("pqc_tcp_connect", 19)
        A.request("pqc_partner", "pqc_partner_send", 20, key=fp_b, data=b"hello again")
        sent = A.answer("pqc_partner_send", 20)
        got = B.wait(lambda m: m.op == "pqc_partner_received" and m.data == b"hello again")
        check("A connects again, and a new handshake carries a message", a.answer == "pqc_done" and sent.answer == "pqc_done" and got.key == fp_a,
              (a.answer, sent.answer))
        conn_ab = a.key_id

        # From here on the driver is also someone on the network: it connects to the links' ports itself.
        raws = []

        def raw(port):
            raws.append(Raw(port))
            return raws[-1]

        sessions = lambda frames: [f for f in frames if len(f) >= 62 and f[1] == 3]

        # A is connected to B and they have a session. A stranger connects to B and says it is A, with a call, which
        # B answers with a challenge as it would A's. B's next message to A must reach A, and the stranger must get
        # no transport frame: its connection speaks for A's fingerprint, and is not bound to it.
        thief = raw(port_b)
        thief.send(frame(8, fp_a, 1))
        answered = thief.read(10, until=is_frame(9, fp_b))
        B.request("pqc_partner", "pqc_partner_send", 21, key=fp_a, data=b"still for A")
        sent = B.answer("pqc_partner_send", 21)
        got = A.wait(lambda m: m.op == "pqc_partner_received" and m.data == b"still for A", timeout=20, must=False)
        stolen = sessions(thief.read(1))
        check("a connection that speaks for A's fingerprint gets none of A's session, and B's message still reaches A",
              any(map(is_frame(9, fp_b), answered)) and sent.answer == "pqc_done" and got is not None and got.key == fp_b and not stolen and not thief.closed,
              (sent.answer, "A got it" if got else "A got nothing", f"the stranger got {len(stolen)} transport frames", f"closed: {thief.closed}"))
        thief.close()

        # A goes away. A stranger sends B a transport frame under A's fingerprint. Its connection has finished no
        # handshake, so no session can be on it: the link drops the frame, and B's partner, which has nothing with
        # A now and would begin a handshake with A at such a frame, never sees it.
        A.request("pqc_tcp_link", "pqc_tcp_close", 22, key_id=conn_ab)
        A.answer("pqc_tcp_close", 22)
        time.sleep(1)
        first = raw(port_b)
        first.send(frame(3, fp_a, 2, bytes(16)))
        begun = first.read(4)
        check("a transport frame from a connection that finished no handshake is dropped", not begun and not first.closed,
              (f"the stranger got {len(begun)} frames", f"closed: {first.closed}"))

        # The stranger hails B under a fingerprint X, and is answered: the connection speaks for X. A frame too
        # short to have a sender changes nothing: a hail under another fingerprint is still dropped, and one under
        # X is still answered.
        fp_x = os.urandom(48)
        first.send(frame(10, fp_x, 3))
        one = first.read(10, until=is_frame(11, fp_b))
        first.send(b"\x01\x03 short")
        first.send(frame(10, os.urandom(48), 4))
        two = first.read(3)
        first.send(frame(10, fp_x, 5))
        three = first.read(10, until=is_frame(11, fp_b))
        check("a short frame does not make a connection forget whom it speaks for",
              any(map(is_frame(11, fp_b), one)) and not two and any(map(is_frame(11, fp_b), three)),
              (f"answers: {len(one)}, {len(two)}, {len(three)}",))
        first.close()

        # A is away, and B has dialed nobody. A stranger speaks for A's fingerprint at B (a call, answered with a
        # challenge), and B's program then sends to A: B's partner begins a handshake, with a call. What B begins
        # goes only where B's program dialed, so the stranger is sent nothing of it, and B's program is answered
        # that the link is down, at once, as with no connection. The same for a hail: another stranger speaks for
        # the fingerprint of a device Z (a hail, answered with B's watchword), and B's program calls Z as a
        # temporary peer.
        begins = lambda frames: [f for f in frames if len(f) >= 62 and f[1] in (8, 10) and f[2:50] == fp_b]
        spy = raw(port_b)
        spy.send(frame(8, fp_a, 12))
        challenged = spy.read(10, until=is_frame(9, fp_b))
        B.request("pqc_partner", "pqc_partner_send", 40, key=fp_a, data=b"is A there")
        calls = begins(spy.read(4))
        no_a = B.wait(lambda m: m.op == "pqc_partner_send" and m.id == 40 and m.reply_to != "none", timeout=30, must=False)
        ek_z = os.urandom(1568)
        token_z = C.ask("pqc_controller", "pqc_controller_token", 41, key=ek_z, length=9, key_id=10).data
        spy_z = raw(port_b)
        spy_z.send(frame(10, fp(ek_z), 13))
        worded = spy_z.read(10, until=is_frame(11, fp_b))
        B.request("pqc_partner", "pqc_partner_call", 42, key=ek_z, info=token_z, data=b"is Z there")
        hails = begins(spy_z.read(4))
        no_z = B.wait(lambda m: m.op == "pqc_partner_call" and m.id == 42 and m.reply_to != "none", timeout=30, must=False)
        calls += begins(spy.read(0.5))
        check("a stranger that speaks for a peer's fingerprint is sent none of the device's calls and hails to that peer",
              any(map(is_frame(9, fp_b), challenged)) and any(map(is_frame(11, fp_b), worded)) and not calls and not hails
              and not spy.closed and not spy_z.closed,
              (f"the stranger that speaks for A got {len(calls)} calls", f"the one that speaks for Z got {len(hails)} hails"))
        spy.close()
        spy_z.close()

        # The case that is given up: A connects to B and says nothing, and B has dialed nobody. B cannot begin
        # with A over the connection A opened: its program is answered link down (as the two requests above
        # were), and waits for nothing. A begins instead: its call is answered on its connection, the handshake is
        # finished there, and B's messages to A then go on it.
        A.request("pqc_tcp_link", "pqc_tcp_connect", 43, data=f"127.0.0.1:{port_b}:5000".encode())
        a = A.answer("pqc_tcp_connect", 43)
        time.sleep(0.5)
        began = time.time()
        B.request("pqc_partner", "pqc_partner_send", 44, key=fp_a, data=b"B cannot begin")
        no_b = B.wait(lambda m: m.op == "pqc_partner_send" and m.id == 44 and m.reply_to != "none", timeout=30, must=False)
        waited = time.time() - began
        A.request("pqc_partner", "pqc_partner_send", 45, key=fp_b, data=b"A begins")
        sent = A.wait(lambda m: m.op == "pqc_partner_send" and m.id == 45 and m.reply_to != "none", timeout=30, must=False)
        got = B.wait(lambda m: m.op == "pqc_partner_received" and m.data == b"A begins", timeout=20, must=False)
        B.request("pqc_partner", "pqc_partner_send", 46, key=fp_a, data=b"now B can")
        back = A.wait(lambda m: m.op == "pqc_partner_received" and m.data == b"now B can", timeout=20, must=False)
        down = lambda m: m is not None and m.answer == "pqc_partner_link_down"
        check("a send to a peer that has only a connection it opened itself is answered link down; the peer's own call is answered there",
              down(no_a) and down(no_z) and down(no_b) and waited < 3 and a.answer == "pqc_done" and sent is not None and sent.answer == "pqc_done"
              and got is not None and got.key == fp_a and back is not None and back.key == fp_b,
              ([m.answer if m else "no answer" for m in (no_a, no_z, no_b)], f"answered after {waited:.1f} s", sent.answer if sent else "no answer",
               "B got A's" if got else "B got nothing", "A got B's" if back else "A got nothing"))
        A.request("pqc_tcp_link", "pqc_tcp_close", 47, key_id=a.key_id)
        A.answer("pqc_tcp_close", 47)
        time.sleep(1)

        # A dials B and B dials A, and neither has a session with the other. Both programs send at once: each
        # partner's call goes out on the connection its own program dialed, and each answers the other's on the
        # connection it came on. The partners keep the handshake of the lower fingerprint, so there is one session,
        # on the connection the lower one dialed: each message arrives once, and when the other connection is
        # closed nothing ends, and messages still go both ways. When the session's connection is closed too, both
        # are told, and a message is refused.
        A.request("pqc_tcp_link", "pqc_tcp_connect", 48, data=f"127.0.0.1:{port_b}:5000".encode())
        B.request("pqc_tcp_link", "pqc_tcp_connect", 48, data=f"127.0.0.1:{port_a}:5000".encode())
        dial_a, dial_b = A.answer("pqc_tcp_connect", 48), B.answer("pqc_tcp_connect", 48)
        low, high, dial_high = (A, B, dial_b) if fp_a < fp_b else (B, A, dial_a)
        crossed = {A: (fp_b, b"crossed from A"), B: (fp_a, b"crossed from B")}
        for p in (low, high):
            p.request("pqc_partner", "pqc_partner_send", 49, key=crossed[p][0], data=crossed[p][1])
        answered = lambda p, id: p.wait(lambda m: m.op == "pqc_partner_send" and m.id == id and m.reply_to != "none", timeout=40, must=False)
        heard = lambda p, text: p.wait(lambda m: m.op == "pqc_partner_received" and m.data == text, timeout=20, must=False)
        sent_a, sent_b = answered(A, 49), answered(B, 49)
        at_b, at_a = heard(B, b"crossed from A"), heard(A, b"crossed from B")
        high.request("pqc_tcp_link", "pqc_tcp_close", 50, key_id=dial_high.key_id)
        high.answer("pqc_tcp_close", 50)
        time.sleep(1)
        A.request("pqc_partner", "pqc_partner_send", 51, key=fp_b, data=b"one session, from A")
        B.request("pqc_partner", "pqc_partner_send", 51, key=fp_a, data=b"one session, from B")
        again_a, again_b = answered(A, 51), answered(B, 51)
        still_b, still_a = heard(B, b"one session, from A"), heard(A, b"one session, from B")
        twice = [p.wait(lambda m: m.op == "pqc_partner_received" and m.data.startswith((b"crossed", b"one session")), timeout=1, must=False) for p in (A, B)]
        ended = [p.wait(lambda m: m.op == "pqc_partner_event" and m.answer == "pqc_partner_no_session", timeout=0.2, must=False) for p in (A, B)]
        low.request("pqc_tcp_link", "pqc_tcp_close", 52, key_id=(dial_a if low is A else dial_b).key_id)
        low.answer("pqc_tcp_close", 52)
        time.sleep(1)
        B.request("pqc_partner", "pqc_partner_send", 53, key=fp_a, data=b"nobody hears this either")
        after = answered(B, 53)
        done = lambda m: m is not None and m.answer == "pqc_done"
        check("two peers that begin at once, each over the connection it dialed, settle on one session",
              dial_a.answer == "pqc_done" and dial_b.answer == "pqc_done" and done(sent_a) and done(sent_b) and at_b is not None and at_a is not None
              and done(again_a) and done(again_b) and still_b is not None and still_a is not None and twice == [None, None] and ended == [None, None]
              and after is not None and after.answer != "pqc_done",
              ([m.answer if m else "no answer" for m in (sent_a, sent_b, again_a, again_b, after)],
               [bool(m) for m in (at_b, at_a, still_b, still_a)], f"arrived twice: {[bool(m) for m in twice]}", f"sessions lost: {[bool(m) for m in ended]}"))

        # A stranger speaks for A's fingerprint at B while A is away (a call, answered with a challenge). A then
        # connects to B: its handshake is finished on its own connection, which B's link binds to A.
        squatter = raw(port_b)
        squatter.send(frame(8, fp_a, 6))
        held = squatter.read(10, until=is_frame(9, fp_b))
        A.request("pqc_tcp_link", "pqc_tcp_connect", 29, data=f"127.0.0.1:{port_b}:5000".encode())
        a = A.answer("pqc_tcp_connect", 29)
        A.request("pqc_partner", "pqc_partner_send", 30, key=fp_b, data=b"A is back")
        sent = A.wait(lambda m: m.op == "pqc_partner_send" and m.id == 30 and m.reply_to != "none", timeout=30, must=False)
        got = B.wait(lambda m: m.op == "pqc_partner_received" and m.data == b"A is back", timeout=20, must=False)
        B.request("pqc_partner", "pqc_partner_send", 31, key=fp_a, data=b"welcome back")
        back = A.wait(lambda m: m.op == "pqc_partner_received" and m.data == b"welcome back", timeout=20, must=False)
        stolen = sessions(squatter.read(1))
        check("a stranger that speaks for A's fingerprint while A is away does not shut A out when it comes",
              any(map(is_frame(9, fp_b), held)) and a.answer == "pqc_done" and sent is not None and sent.answer == "pqc_done" and got is not None and got.key == fp_a
              and back is not None and not stolen,
              (sent.answer if sent else "no answer", "B got it" if got else "B got nothing", "A got B's" if back else "A got nothing",
               f"the stranger got {len(stolen)} transport frames"))
        squatter.close()

        # The same with a peer the driver plays itself, so that it sees both connections: R, a temporary peer with a
        # token of the controller's. A stranger hails B under R's fingerprint first, and is answered. R then
        # connects and finishes pqIK on its own connection.
        R = pd.Party()
        token = C.ask("pqc_controller", "pqc_controller_token", 32, key=R.ek, length=9, key_id=10).data
        ek_b = ids[2].data
        early = raw(port_b)
        early.send(frame(10, R.fp, 7))
        heard = early.read(10, until=is_frame(11, fp_b))
        genuine = raw(port_b)
        finished = len(token) == 6260 and temporary(genuine, R, ek_b, fp_b, token)
        if finished:
            genuine.send(R.seal(b"\x00from R"))
        got = B.wait(lambda m: m.op == "pqc_partner_received" and m.data == b"from R", timeout=10, must=False) if finished else None
        check("a stranger that speaks for a peer's fingerprint first does not keep it out: its handshake is finished on its own connection",
              any(map(is_frame(11, fp_b), heard)) and finished and got is not None and got.key == R.fp and got.answer == "pqc_partner_temporary",
              (f"token of {len(token)} bytes", f"handshake finished: {bool(finished)}", f"closed: {genuine.closed}"))

        # What B sends R goes to the connection R's handshake was finished on, and to no other: not to the one that
        # spoke for R before, and not to one that speaks for R now.
        late = raw(port_b)
        late.send(frame(10, R.fp, 8))
        late.read(10, until=is_frame(11, fp_b))
        B.request("pqc_partner", "pqc_partner_send", 33, key=R.fp, data=b"for R alone")
        mine = sessions(genuine.read(10, until=is_frame(3, fp_b)))
        others = sessions(early.read(1)) + sessions(late.read(1))
        check("a message for a peer goes only to the connection bound to it", finished and len(mine) == 1 and opened(R, mine[0]) == b"\x00for R alone" and not others,
              (f"R's connection got {len(mine)} transport frames", f"the others got {len(others)}"))
        early.close()
        late.close()

        # On R's bound connection, only R speaks: a hail under another fingerprint is dropped (from a connection that
        # is not bound, B answers it: see the next check but one), and one under R's is answered.
        genuine.send(frame(10, os.urandom(48), 9))
        other = genuine.read(3)
        genuine.send(frame(10, R.fp, 10))
        own = genuine.read(10, until=is_frame(11, fp_b))
        check("a frame on a bound connection under another fingerprint is dropped", finished and not other and any(map(is_frame(11, fp_b), own)),
              (f"another fingerprint's hail got {len(other)} frames", f"R's got {len(own)}"))

        # A call (frame type 8) is a frame like any other to the link. One from a fingerprint B does not know is
        # refused by B's partner, and the refusal comes back on the connection that sent the call.
        nobody = os.urandom(48)
        stranger = raw(port_b)
        stranger.send(frame(8, nobody, 7))
        refused = stranger.read(10, until=is_frame(6, fp_b))
        check("a stranger's call passes the link, and is refused (1: not trusted)",
              any(is_frame(6, fp_b)(f) and f[62:] == b"\x01" for f in refused), f"the stranger got {len(refused)} frames")
        stranger.close()

        # A hail (frame type 10) is how a temporary peer begins, from a fingerprint B has never seen. It passes the
        # link, and B's partner answers it on that connection with its watchword (type 11, 8 bytes).
        caller = raw(port_b)
        caller.send(frame(10, os.urandom(48), 8))
        told = caller.read(10, until=is_frame(11, fp_b))
        check("a temporary peer's hail passes the link, and is answered with the device's watchword",
              any(is_frame(11, fp_b)(f) and len(f) == 70 for f in told), f"the caller got {len(told)} frames")
        caller.close()

        # A stranger connects to the controller, which then makes an offer. The offer goes where the controller last
        # dialed (to B, which has a controller and refuses it), never to a connection the controller accepted.
        lurker = raw(port_c)
        time.sleep(0.5)
        C.request("pqc_controller", "pqc_controller_enroll", 24, key=fp(os.urandom(1568)))
        offered = lurker.read(3)
        check("an enrollment offer goes only to a connection the controller dialed", not offered and not lurker.closed,
              (f"the stranger got {len(offered)} frames", f"closed: {lurker.closed}"))
        lurker.close()
        time.sleep(1)

        # Strangers fill B's link, which keeps 32 accepted connections. Three of those are bound: the controller's,
        # A's and R's. Each stranger beyond the 29 places left makes the link close the stranger that came first, so
        # the last 29 stay and a newcomer always gets in; the bound connections are never closed for room, and
        # still carry messages.
        bound_here = 3
        room = MAX_ACCEPTED - bound_here
        crowd = []
        for _ in range(MAX_ACCEPTED + 8):
            crowd.append(raw(port_b))
            time.sleep(0.03)
        accepted_at = time.time()
        time.sleep(1)
        for r in crowd:
            r.read(0.02)
        gone = [r.closed for r in crowd]
        B.request("pqc_partner", "pqc_partner_send", 34, key=R.fp, data=b"R is still here")
        still_r = sessions(genuine.read(10, until=is_frame(3, fp_b)))
        B.request("pqc_partner", "pqc_partner_send", 35, key=fp_a, data=b"A is still here")
        still_a = A.wait(lambda m: m.op == "pqc_partner_received" and m.data == b"A is still here", timeout=20, must=False)
        check("strangers cannot fill the link: the first of them make room for the last, and bound connections stay",
              gone == [True] * (len(crowd) - room) + [False] * room and len(still_r) == 1 and not genuine.closed and still_a is not None,
              (f"closed: {''.join('x' if g else '.' for g in gone)}", f"R got {len(still_r)}", "A got it" if still_a else "A got nothing"))

        # The strangers that stayed have 30 seconds from when they were accepted, whatever they send (one of them
        # hails, and is answered). After 22 seconds they are all still there; after 36 they are all closed. R's
        # connection, which is bound, is not.
        staying = crowd[len(crowd) - room:]
        time.sleep(max(0, accepted_at + 12 - time.time()))
        staying[0].send(frame(10, os.urandom(48), 11))
        heard = staying[0].read(5, until=is_frame(11, fp_b))
        time.sleep(max(0, accepted_at + 22 - time.time()))
        for r in staying:
            r.read(0.02)
        before = sum(r.closed for r in staying)
        time.sleep(max(0, accepted_at + 36 - time.time()))
        for r in staying:
            r.read(0.02)
        after = sum(r.closed for r in staying)
        B.request("pqc_partner", "pqc_partner_send", 36, key=R.fp, data=b"R outlasts them")
        last = sessions(genuine.read(10, until=is_frame(3, fp_b)))
        check("a connection that finishes no handshake is closed after 30 seconds, whatever it sends; a bound one stays",
              any(map(is_frame(11, fp_b), heard)) and before == 0 and after == len(staying) and len(last) == 1 and not genuine.closed,
              (f"closed after 22 s: {before} of {len(staying)}", f"after 36 s: {after}", f"R got {len(last)}", f"R closed: {genuine.closed}"))

        # What the link's own actors tell it (a connection is up, a frame came, a connection ended, one was
        # accepted) and its own tick are taken only with the link's mark, which no other actor has. B's program
        # sends the link what any of its actors could: 300 ticks, and the end of every connection the link may
        # have numbered. A stranger that has just connected is not closed (300 ticks would be ten times its 30
        # seconds), and the connections bound to R and to A still carry B's messages.
        idle = raw(port_b)
        time.sleep(0.5)
        for n in range(300):
            B.request("pqc_tcp_link", "pqc_tcp_tick", 0, key_id=n)
        for n in range(1, 400):
            B.request("pqc_tcp_link", "pqc_tcp_down", 0, key_id=n)
        time.sleep(3)
        idle.read(0.05)
        B.request("pqc_partner", "pqc_partner_send", 37, key=R.fp, data=b"R after the forgeries")
        kept_r = sessions(genuine.read(10, until=is_frame(3, fp_b)))
        B.request("pqc_partner", "pqc_partner_send", 38, key=fp_a, data=b"A after the forgeries")
        kept_a = A.wait(lambda m: m.op == "pqc_partner_received" and m.data == b"A after the forgeries", timeout=20, must=False)
        check("ticks and connection ends that the program itself sends the link are not taken: no connection is closed or lost",
              not idle.closed and len(kept_r) == 1 and kept_a is not None,
              (f"the stranger closed: {idle.closed}", f"R got {len(kept_r)}", "A got it" if kept_a else "A got nothing"))
        for r in raws:
            r.close()
        raws.clear()

        # A stranger resets its connection (a close with unread bytes behind it, SO_LINGER 0): the link's carrier
        # ends with (:explicit, :link_lost), which the program's failure reporter must not take for a failure.
        rude = raw(port_c)
        rude.send(b"unfinished")
        time.sleep(0.5)
        rude.s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        rude.close()
        time.sleep(1.5)
        check("a connection that a stranger resets does not end the program", alive(C, 25))

        # Nothing listens on port 1: the carrier ends with (:explicit, :link_unavailable).
        C.request("pqc_tcp_link", "pqc_tcp_connect", 26, data=b"127.0.0.1:1:2000")
        a = C.wait(lambda m: m.op == "pqc_tcp_connect" and m.id == 26 and m.reply_to != "none", timeout=20, must=False)
        time.sleep(1.5)
        check("a dial that fails is answered, and the program goes on", a is not None and a.answer == "pqc_tcp_unreachable" and alive(C, 27),
              a.answer if a else "no answer")
    finally:
        codes = [p.quit() for p in progs]
    check("the programs end", codes == [0, 0, 0], codes)


def forget_stores(dirs):
    for d in dirs:
        subprocess.run([sys.executable, str(ROOT / "tools" / "forget_test_store.py"), str(Path(d) / "pqc_keys.sildat"),
                        str(Path(d) / "pqc_partner.sildat")], check=False)


def main():
    if sys.argv[1:] == ["--expected"]:
        for c in CHECKS:
            print(f"{c}: ok")
        return
    exe = str(Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory(dir=HERE) as top:
        dirs = [str(Path(top) / n) for n in ("controller", "device_a", "device_b")]
        for d in dirs:
            Path(d).mkdir()
        try:
            scenario(exe, dirs)
        finally:
            forget_stores(dirs)


if __name__ == "__main__":
    main()
