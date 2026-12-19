#!/usr/bin/env python3
"""Test of the TCP link (lib/links/dangerous_pqc_tcp_link.silica; docs/partner-protocol.md, "The TCP link"): the driver.

    python3 tests/tcp_link_kat/driver.py <program>      prints the checks, one line each
    python3 tests/tcp_link_kat/driver.py --expected     prints what they must be

Three copies of the program (main.silica) run at once, each in a directory of its own: a controller C and two devices
A and B. They speak to each other only over TCP on 127.0.0.1, through the link; the driver only sends each program its
requests and reads its answers. C enrolls A and B, gives each a trust list that names the other, and A and B then
exchange messages over a connection of their own. Then the driver itself connects to the links' ports, as anyone on
the network can, and checks what such a connection cannot do (the link's header, "What the link learns"): take a
connected peer's frames by claiming its fingerprint, make a connection forget its fingerprint with a short frame,
receive an enrollment offer, or be one of more accepted connections than the link keeps. Every line is a check that
passed ("ok") or what went wrong.
Afterwards the stores the programs made are removed, with their KEKs (tools/forget_test_store.py).
"""
import hashlib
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
    "a connection that claims A's fingerprint is turned out, and B's message still reaches A",
    "a short frame does not make a connection forget its fingerprint",
    "an enrollment offer goes only to a connection the controller dialed",
    "a link keeps no more than 32 accepted connections",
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
    if not ok:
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
        C.request("pqc_controller", "pqc_controller_enroll", 8)
        a = C.answer("pqc_controller_enroll", 8)
        check("A is enrolled over TCP, with its manifest", a.answer == "pqc_done" and a.key == fp_a and a.data == b"manifest A", a.answer)
        e = A.wait(lambda m: m.op == "pqc_partner_event" and m.answer == "pqc_partner_enrolled")
        check("A's listener is told of the enrollment", e is not None)

        C.request("pqc_tcp_link", "pqc_tcp_connect", 9, data=f"127.0.0.1:{port_b}:5000".encode())
        a = C.answer("pqc_tcp_connect", 9)
        check("the controller connects to B", a.answer == "pqc_done", a.answer)
        C.request("pqc_controller", "pqc_controller_enroll", 10)
        a = C.answer("pqc_controller_enroll", 10)
        check("B is enrolled over TCP, with its manifest", a.answer == "pqc_done" and a.key == fp_b and a.data == b"manifest B", a.answer)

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

        # A is connected to B and they have a session. A stranger connects to B and says it is A (a transport frame
        # of no session, which :pqc_partner would ignore). B's next message to A must reach A, not the stranger.
        thief = raw(port_b)
        thief.send(frame(3, fp_a, 1, bytes(16)))
        time.sleep(1)
        B.request("pqc_partner", "pqc_partner_send", 21, key=fp_a, data=b"still for A")
        sent = B.answer("pqc_partner_send", 21)
        got = A.wait(lambda m: m.op == "pqc_partner_received" and m.data == b"still for A", timeout=20, must=False)
        stolen = thief.read(1)
        check("a connection that claims A's fingerprint is turned out, and B's message still reaches A",
              sent.answer == "pqc_done" and got is not None and got.key == fp_b and not stolen and thief.closed,
              (sent.answer, "A got it" if got else "A got nothing", f"the stranger got {len(stolen)} frames", f"closed: {thief.closed}"))
        thief.close()

        # A goes away. A stranger takes A's place at B: B answers its frame with a refusal, which shows that B's link
        # learned the fingerprint. The stranger then sends a frame too short to have a sender, and a second stranger
        # connects and says nothing. B's next frame for A (message 1 of a handshake) must still go to the first.
        A.request("pqc_tcp_link", "pqc_tcp_close", 22, key_id=conn_ab)
        A.answer("pqc_tcp_close", 22)
        time.sleep(1)
        first, second = raw(port_b), None
        first.send(frame(3, fp_a, 2, bytes(16)))
        refusal = first.read(20, until=is_frame(6, fp_b))
        first.send(b"\x01\x03 short")
        time.sleep(0.5)
        second = raw(port_b)
        time.sleep(0.5)
        B.request("pqc_partner", "pqc_partner_send", 23, key=fp_a, data=b"for whoever holds A's fingerprint")
        kept = first.read(30, until=is_frame(1, fp_b))
        strayed = second.read(1)
        check("a short frame does not make a connection forget its fingerprint",
              any(map(is_frame(6, fp_b), refusal)) and any(map(is_frame(1, fp_b), kept)) and not strayed,
              (f"refusals: {len(refusal)}", f"the first got {len(kept)} frames", f"the second got {len(strayed)}"))
        first.close()
        second.close()

        # A stranger connects to the controller, which then makes an offer. The offer goes where the controller last
        # dialed (to B, which has a controller and refuses it), never to a connection the controller accepted.
        lurker = raw(port_c)
        time.sleep(0.5)
        C.request("pqc_controller", "pqc_controller_enroll", 24)
        offered = lurker.read(3)
        check("an enrollment offer goes only to a connection the controller dialed", not offered and not lurker.closed,
              (f"the stranger got {len(offered)} frames", f"closed: {lurker.closed}"))
        lurker.close()
        time.sleep(1)

        # Strangers fill the controller's link. Those beyond its limit are closed at once, the others stay; when they
        # leave, there is room again.
        crowd = []
        for _ in range(MAX_ACCEPTED + 8):
            crowd.append(raw(port_c))
            time.sleep(0.03)
        time.sleep(1)
        for r in crowd:
            r.read(0.05)
        turned_away = sum(r.closed for r in crowd)
        for r in crowd:
            r.close()
        time.sleep(1)
        late = raw(port_c)
        late.read(1)
        check("a link keeps no more than 32 accepted connections", turned_away == 8 and not late.closed,
              (f"{turned_away} of {len(crowd)} were closed", f"a later one closed: {late.closed}"))
        late.close()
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
