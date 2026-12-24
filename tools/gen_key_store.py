#!/usr/bin/env python3
"""Generate the key store actor, :pqc_key_store, in its two forms (docs/key-store.md), and the partner store,
:pqc_partner_store, which is the hosted form over a second file (docs/partner-protocol.md).

  lib/actors/dangerous_pqc_key_store.silica             hosts (macOS, Linux): a (:backing) store, the KEK held by
                                                        the platform through dangerous_pqc_platform_key (FFI; the
                                                        C is in each platform pack, platforms/<platform>/: the
                                                        Keychain on macOS, a TPM 2.0 on Linux)
  lib/actors/dangerous_pqc_partner_store.silica         hosts: the partner protocol's records, pqc_partner.sildat
  boards/<board>/lib/pqc_key_store.silica               boards: a (:memory) store, the secrets held in its state,
                                                        until the boards have :flash_region
                                                        (docs/needed-silica-changes.md, item 24)

The two differ only in the medium, the type of the carrier's reference and the platform step that gets, makes
and destroys a KEK; the rest, the log format, the generations and the protocol with :pqc_session, is the same
text, which is why it is generated.

Run from the repository root:  python3 tools/gen_key_store.py
"""
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parent.parent
LICENSE = (ROOT / "lib" / "mac" / "pqc_hmac.silica").read_text().split("-}\n")[0] + "-}\n\n"
# The packs that take the (:memory) form: the boards, which have no storage carrier in flash yet.
# The actors whose secrets each form keeps, with their kinds. On the boards :pqc_signer keeps its keys itself: on the
# Nucleo it has no heap to spare for the store's copies (docs/key-store.md).
HOSTED_OWNERS = "session:1,signer:2"
MEMORY_OWNERS = {"STM32-L476RG_raw": "session:1", "ESP32-S3_raw": "session:1"}
MEMORY_PACKS = [ROOT / "boards" / "STM32-L476RG_raw", ROOT / "boards" / "ESP32-S3_raw"]

REQ = ("{ op: atom, id: int64, reply_to: atom, reply: actor_ref, answer: atom, data: string, key: string, info: string, "
       "nonce: string, length: int64, key_id: int64 }")
TBL = "List[{ id: int64, key: string }, mem(normal)]"
QUEUE = f"List[{REQ}, mem(normal)]"
CARRIER_MSG = ("(:link_up, string) | (:log, int64, int64, int64) | (:tx_credit, int64) | (:synced, int64) | "
               "(:rx, string) | (:rx_end, int64) | (:tx_failed, atom) | (:read_failed, atom) | (:link_down, atom)")
MSG = f"{CARRIER_MSG} | (:pqc, {REQ}) | (:step, int64)"
PLAN = "{ op: atom, a: int64, b: int64 }"
# What the platform step answers: whether it worked, the KEK of generation a and of generation b as four
# big-endian words each (zero when not asked for), whether the program was built to seal a store that has no seal
# (asked only when such a store is read), and the KEKs the actor holds itself (the board form only).
KEKS = ("{ answer: atom, a0: int64, a1: int64, a2: int64, a3: int64, b0: int64, b1: int64, b2: int64, b3: int64, "
        f"seal_unsealed: boolean, held: {TBL} }}")
WORD = "{ ok: boolean, v: int64 }"


KEY_STORE_KEEPS = """\
// What it keeps. The long-term secrets of the extension's actors, so that they outlive the actor that holds
// them: the identities of :pqc_session (kind 1: the 64-byte ML-KEM-1024 seed d | z of FIPS 203 and the 32-byte
// SEEC key) and, where the line above names it, the ML-DSA-87 key pairs of :pqc_signer (kind 2: the 32-byte seed
// xi of FIPS 204). A secret is kept as its seed, never as an expanded key, and never as it is: each is wrapped with
// AES-256-GCM under a key-encryption key (KEK) that the platform holds (pqc_key_wrap; docs/key-store.md)."""

PARTNER_STORE_KEEPS = """\
// What it keeps. The records of the partner protocol (docs/partner-protocol.md, "What is kept, and where"): for
// :pqc_partner, the device's setup, epoch and controller pin (kind 3) and its trust list (kind 4); for
// :pqc_controller, its registry of devices and its epoch (kind 5). They are public, but whoever could change them
// could make a device talk to them, so they are kept as the key store keeps secrets: each is wrapped with
// AES-256-GCM under a key-encryption key (KEK) that the platform holds (pqc_key_wrap; docs/key-store.md), which
// gives them integrity, every commit of the log is sealed, so a record taken out of the file is found, and every
// change moves the store to a new generation, so an older copy of the file cannot be opened (no rollback). This is the key store's own code over a second file: the key store's file, 64 KB, is too
// small for these records, and a store refuses a file of another size, so it could not be made larger without
// losing the identities in it."""


def state(ref):
    return ("{ token: string, id: string, phase: atom, gen: int64, next_seq: int64, mark: int64, "
            f"live: {TBL}, found: {TBL}, queue: {QUEUE}, car: List[{ref}, mem(normal)], keks: {TBL}, idle: {REQ} }}")


HOSTED = {
    "module": "dangerous_pqc_key_store",
    "name": ":pqc_key_store",
    "owners": HOSTED_OWNERS,
    "owner_of": [(2, ":pqc_signer")],
    "default_owner": ":pqc_session",
    "keeps": KEY_STORE_KEEPS,
    "ref": "dangerous_actor_ref",
    "carrier": 'carried_on journal: (:store) (:backing, "pqc_keys.sildat", 65536, :trim);',
    "uses": "use Carrier, wire_etf, pqc_numbers, pqc_key_wrap, dangerous_pqc_platform_key;",
    "medium": """\
// The medium: a (:backing) store, the file pqc_keys.sildat in the program's working directory, 64 KB, :trim
// (a full store refuses a record; nothing is overwritten that the actor has not released). Silica makes the
// file readable and writable by its owner alone (mode 0600) and holds an exclusive lock on it while the store
// is open. The key-encryption key of each generation is held by the platform, reached through
// dangerous_pqc_platform_key, whose C is in the platform pack: on macOS an item of the login Keychain
// (platforms/macos-applesilicon), which is never synchronised but is in a backup of that keychain; on Linux an
// NV index of a TPM 2.0 (platforms/linux), a software TPM where the machine has none (docs/key-store.md).
//
// This module starts a (:backing) carrier and calls foreign functions, so it is a dangerous module, and so is
// every module that uses it, up to the program's own (Silica's rule E4021): on a host the extension's group
// and root are dangerous_PqcKeys and dangerous_PqcEncrypt.""",
}

PARTNER = dict(
    HOSTED,
    module="dangerous_pqc_partner_store",
    name=":pqc_partner_store",
    owners="partner:3,partner:4,controller:5",
    owner_of=[(3, ":pqc_partner"), (4, ":pqc_partner")],
    default_owner=":pqc_controller",
    keeps=PARTNER_STORE_KEEPS,
    carrier='carried_on journal: (:store) (:backing, "pqc_partner.sildat", 1048576, :trim);',
    medium=HOSTED["medium"].replace("the file pqc_keys.sildat in the program's working directory, 64 KB", "the file pqc_partner.sildat in the program's working directory, 1 MiB"),
)

BOARD = {
    "module": "pqc_key_store",
    "name": ":pqc_key_store",
    "owner_of": [(2, ":pqc_signer")],
    "default_owner": ":pqc_session",
    "keeps": KEY_STORE_KEEPS,
    "ref": "actor_ref",
    "memory": True,
    "carrier": "",
    "uses": "",
    "medium": """\
// The medium: memory, the actor's own state. This is the form for the boards until they have a storage carrier in
// flash (:flash_region, docs/needed-silica-changes.md item 24) and, on the ESP32-S3, flash encryption under an
// eFuse key. Silica's own (:memory) carrier is not
// provided on the boards (E2410). Nothing in it survives the program: what it gives is that a secret survives
// a restart of its owner. Its secrets are not wrapped: a key-encryption key held in the same memory as what
// it wraps would protect nothing, and the owner's rule (wrap what goes to a medium) is for what leaves memory.
// A forgotten secret is dropped from the state, and Silica clears memory when it is released. The log, the
// generations and the checks of the hosted form (dangerous_pqc_key_store) have no part here, and leaving them
// out keeps the store small on the Nucleo.""",
}


def header(form):
    if form.get("memory"):
        return memory_header(form)
    what = "key store" if form["name"] == ":pqc_key_store" else "partner store"
    return LICENSE + f"""// {form['module']}: the extension's {what}, registered as {form['name']}.
//
// GENERATED by tools/gen_key_store.py. Do not edit by hand: change the generator and run it again.
//
// The next line tells tools/package.py about this actor: the group that attaches it, and the actors whose
// records it keeps, each with the kind of its records (a package that has one of them has the store).
// pqc-store id={form['name']} behavior=store group=PqcKeys owners={form['owners']}
//
{form['keeps']}
//
{form['medium']}
//
// Who may talk to it. Only the actors of the group PqcKeys: every request carries the group's hand-over token in
// its nonce field, and one without it is dropped unanswered. A program never sends this actor anything, and
// nothing this actor sends a program holds a secret: it answers for the owner with the same public answer
// that actor gives. A secret goes only to the actor that owns it, as a hand-over with the token.
//
// Requests (a tuple (:pqc, record) cast to {form['name']}, the record the extension's one message record)
//   :pqc_store_keep      from an owner after it made a secret. key_id: its handle; length: its kind
//                        (1 an identity, 2 an ML-DSA-87 key pair); data: the secret; key: the public key to answer with; answer: the
//                        program's request op; id, reply_to and reply: the program's. The record is written, in a
//                        commit whose seal covers it, and made
//                        durable first; then the secret is handed back to its owner, which keeps it from
//                        then on, and only then is the program answered (:pqc_done, the public key, the handle).
//                        The commit and the key record are one record of the log, so a secret kept this way
//                        can be 3,876 bytes at most (a longer one is answered :pqc_key_store_full).
//   :pqc_store_forget    from an owner when a program forgets a secret. key_id: its handle. Every other
//                        record is wrapped again under a new KEK, the old KEK is destroyed, and the blocks
//                        that held the old records are released: what was wrapped under the old KEK, the
//                        forgotten secret with it, can no longer be opened by anyone (crypto-erasure). Then
//                        the program is answered :pqc_done: only when the platform has said that the old KEK
//                        is gone. If it has not, the answer is :pqc_key_store_not_erased (below).
//   :pqc_store_restore   from the group's helper when the group has started, and from an owner when it was
//                        started again alone. length: the kind it owns. Each record of that
//                        kind is opened and handed to it, and then :pqc_restore_done (length 0: all are back;
//                        1: the store cannot be read, and the owner goes on without them; key_id: the kind).
//   :pqc_store_set_kinds from an owner whose records changed. length and key_id: the kinds replaced (key_id may be
//                        0: one kind); data: the new records of those kinds, each its kind (1 byte), its handle
//                        (4), its length (4) and its bytes. Every record of those kinds is replaced by these, and
//                        every other is wrapped again, in a new generation, as a forget does. answer, id, reply_to
//                        and reply: what to answer with, and where (:pqc_done once the change is durable and the
//                        old KEK destroyed; :pqc_key_store_not_erased as for a forget).
// A request waits while the one before it is done: the actor does one at a time, in the order they came.
//
// The log. The store is the carrier's log of records, each one of
//   a key record     pqc_key_wrap's record: header (version 1, kind, generation, handle), nonce, ciphertext, tag
//   a commit         header (version 1, kind 17, generation, handle 0), the store's 16-byte identifier, then the
//                    seal: nonce (12), ciphertext (80), tag (16); then, in the commit a keep writes, the key
//                    record that it adds. 142 bytes without one.
// A generation is a KEK and the records wrapped under it. The current generation is the highest one whose
// commit is in the log, and the newest commit of that generation says what the store holds; every record it does
// not cover is dead. A forget writes the records of the next generation and then its commit, waits until they are
// durable, destroys the KEK of the generation before and releases the blocks below. After a crash at any point
// the store is either the old generation (the forget was not answered) or the new one; at its start the actor
// destroys the KEKs of the generations just below and just above the current one, which a crash may have left.
//
// The seal. A commit is authenticated as a whole: its seal is pqc_key_wrap's record of kind 17 (AES-256-GCM
// under the generation's KEK, the header in the additional data) whose 80 bytes are
//     the store's identifier (16) | start (8, big-endian) | count (8, big-endian) | digest (48)
//   start    the log's sequence number of the first record of this generation: the commit covers the key records
//            of its generation from there up to itself, alone in the log or carried by a commit, the newest of
//            each kind and handle. What a change that failed half-way left below start is not covered.
//   count    how many records that is.
//   digest   SHA-384 over the text "PQC_encrypt key store seal v1" and then each of those records, in ascending
//            order of kind and then handle, as its length (8 bytes, big-endian) and its bytes.
// So a record taken out of the file, put into it or exchanged for another is found when the store is read, and
// so is a commit that was changed or made by someone without the KEK: the store is then out of use. What the
// seal does not find is the whole log cut back to an earlier commit of the same generation, which is that
// generation's KEK too: a secret kept since then is lost with no sign. A forget, or a change of kinds, cannot be
// undone that way, because it begins a generation and destroys the KEK of the one before.
//
// A store with no seal. Before v0.3 a commit was its header and the identifier, 34 bytes, and covered nothing.
// A store whose newest commit is one of those is refused like a damaged one, so that nobody can take a seal
// away and have the store read as before. Only a program built to do it (tools/build_app.sh with
// PQC_SEAL_UNSEALED_STORE=1; the platform wrapper says whether it was) reads such a store, as v0.2 read it,
// and writes a sealed commit over what it found before anything else (docs/key-store.md, "A store that v0.2
// wrote").
//
// A KEK that the platform does not destroy. The answer to a forget, and to a change of kinds, depends on the
// platform's answer to the destroy (the wrapper reads the platform again and answers ok only when the KEK is no
// longer there). When the platform fails it, the request is answered :pqc_key_store_not_erased and the store is
// left like this: it is in the new generation, which is durable and does not hold the forgotten secret (its
// owner has dropped it too, so the handle answers :pqc_unknown_key); the blocks of the old generation are
// released; the old KEK may still be in the platform, so a copy of the old records could still be opened by
// whoever can read both; and the store is out of use (every later request is answered
// :pqc_key_store_unavailable) until the program starts again. At its start the actor destroys the KEK of the
// generation just below the current one, which is that KEK, and it does not go on until the platform has said
// that it is gone: a start at which the destroy fails leaves the store out of use again. So the store never
// works past a KEK it could not destroy, and at most one such KEK exists, always where the next start looks.
//
// Checked when the store is read. The newest commit's seal is opened under the KEK and compared with the records
// it covers (their number and their digest), and every one of those records is opened under the KEK, when the
// actor starts. A seal that is missing, does not open or does not agree, or a record that fails (it was changed,
// or made by someone without the KEK), puts the store out of use (:pqc_key_store_damaged here; its owners then
// answer a program :pqc_key_store_unavailable), rather than leaving anything out. The carrier's own checks find
// damaged bytes; these find a log that is whole but not what the store wrote. A replay that gives more or fewer
// records than the log said it holds is refused the same way.

module {form['module']};

{form['uses']}

export store/2;
{(chr(10) + form['carrier'] + chr(10)) if form['carrier'] else ''}"""


def memory_header(form):
    return LICENSE + f"""// {form['module']}: the extension's key store, registered as :pqc_key_store, in its memory form.
//
// GENERATED by tools/gen_key_store.py. Do not edit by hand: change the generator and run it again.
//
// The next line tells tools/package.py about this actor: the group that attaches it, and the actors whose
// secrets it keeps, each with the kind of its records (a package that has one of them has the store).
// pqc-store id=:pqc_key_store behavior=store group=PqcKeys owners={form['owners']}
//
// What it keeps. The long-term secrets of the extension's actors, so that they outlive the actor that holds
// them: the identities of :pqc_session (kind 1: the 64-byte ML-KEM-1024 seed d | z of FIPS 203 and the 32-byte
// SEEC key) and, where the line above names it, the ML-DSA-87 key pairs of :pqc_signer (kind 2: the 32-byte seed
// xi of FIPS 204), each under its handle with its kind (docs/key-store.md).
//
{form['medium']}
//
// Who may talk to it. Only the actors of the group PqcKeys: every request carries the group's hand-over token in
// its nonce field, and one without it is dropped unanswered. A program never sends this actor anything, and
// nothing this actor sends a program holds a secret: it answers for the owner with the same public answer
// that actor gives. A secret goes only to the actor that owns it, as a hand-over with the token.
//
// Requests (a tuple (:pqc, record) cast to :pqc_key_store, the record the extension's one message record), the
// same as the hosted form's:
//   :pqc_store_keep      from an owner after it made a secret. key_id: its handle; length: its kind
//                        (1 an identity, 2 an ML-DSA-87 key pair); data: the secret; key: the public key to answer with; answer: the
//                        program's request op; id, reply_to and reply: the program's. The secret is kept, handed back
//                        to its owner, and the program is answered (:pqc_done, the public key, the handle).
//   :pqc_store_forget    from an owner when a program forgets a secret. key_id: its handle. The secret is
//                        dropped, and the program is answered :pqc_done.
//   :pqc_store_restore   from the group's helper when the group has started, and from an owner when it was
//                        started again alone. length: the kind it owns. Each secret of that kind is handed to
//                        it, and then :pqc_restore_done (length 0).
// The state is the hosted form's, so that the group starts either form the same way; this form uses token and
// live (each secret under its handle, its kind as the first byte) and leaves the rest as it began.

module {form['module']};

export store/2;
"""


SHARED = f"""
// ---- the behavior's pure part: what to do with a message, once the platform step (if any) is done ----

// What the platform must do for this message, decided before it is done: :none; :load the KEK of generation
// a; :load_unsealed, the same, and ask whether this program may seal a store that has none; :create a new KEK
// for generation b (destroying any of that name first); :rekey, both; :destroy the KEKs of generations a and b
// (b may be 0: none).
fn plan(msg: {MSG}, st: @STATE@) -> {PLAN} {{
    case msg of {{
        (:step, n: int64) -> plan_step(st);
        (:synced, n: int64) -> case st.phase == :rekeying of {{
            true -> {{ op: :destroy, a: st.gen, b: 0 }};
            false -> case st.phase == :rekey_failed of {{
                true -> {{ op: :destroy, a: st.gen + 1, b: 0 }};
                false -> {{ op: :none, a: 0, b: 0 }}
            }}
        }};
        _: {MSG} -> {{ op: :none, a: 0, b: 0 }}
    }}
}}

fn plan_step(st: @STATE@) -> {PLAN} {{
    case st.phase of {{
        :init -> {{ op: :create, a: 0, b: 1 }};
        :verify -> case is_sealed(top_commit(st.found, st.gen)) of {{
            true -> {{ op: :load, a: st.gen, b: 0 }};
            false -> {{ op: :load_unsealed, a: st.gen, b: 0 }}
        }};
        :tidy -> {{ op: :destroy, a: st.gen - 1, b: st.gen + 1 }};
        :ready -> plan_request(st, first_request(st.queue, st.idle));
        _: atom -> {{ op: :none, a: 0, b: 0 }}
    }}
}}

fn plan_request(st: @STATE@, req: {REQ}) -> {PLAN} {{
    case req.op of {{
        :pqc_store_keep -> {{ op: :load, a: st.gen, b: 0 }};
        :pqc_store_restore -> {{ op: :load, a: st.gen, b: 0 }};
        :pqc_store_forget -> case has(st.live, slot(req.length, req.key_id)) of {{
            true -> {{ op: :rekey, a: st.gen, b: st.gen + 1 }};
            false -> {{ op: :none, a: 0, b: 0 }}
        }};
        :pqc_store_set_kinds -> {{ op: :rekey, a: st.gen, b: st.gen + 1 }};
        _: atom -> {{ op: :none, a: 0, b: 0 }}
    }}
}}

// The new state after a message, given what the platform step answered.
fn stepped(msg: {MSG}, st0: @STATE@, k: {KEKS}) -> (:no_reply, @STATE@) {{
    st: @STATE@ <- with_held(st0, k.held);
    case msg of {{
        (:pqc, req: {REQ}) -> (:no_reply, on_request(st, req));
        (:step, n: int64) -> (:no_reply, on_step(st, k));
        (:link_up, info: string) -> (:no_reply, st);
        (:log, oldest: int64, nx: int64, capacity: int64) -> (:no_reply, on_log(st, oldest, nx));
        (:tx_credit, n: int64) -> (:no_reply, st);
        (:synced, nx: int64) -> (:no_reply, on_synced(next_at(st, nx), k));
        (:rx, record: string) -> (:no_reply, on_rx(st, record));
        (:rx_end, nx: int64) -> (:no_reply, on_rx_end(st));
        (:tx_failed, why: atom) -> (:no_reply, on_tx_failed(st));
        (:read_failed, why: atom) -> (:no_reply, failed(st, :pqc_key_store_damaged));
        (:link_down, why: atom) -> (:no_reply, failed(st, :pqc_key_store_unavailable))
    }}
}}

fn with_held(st: @STATE@, held: {TBL}) -> @STATE@ {{
    {{ token: st.token, id: st.id, phase: st.phase, gen: st.gen, next_seq: st.next_seq, mark: st.mark, live: st.live, found: st.found, queue: st.queue, car: st.car, keks: held, idle: st.idle }}
}}

// The carrier says with every :synced which number the next record gets. The actor counts them itself as it
// writes, but a record the carrier refused took no number, so the count is put right here: the seal of a
// commit names a sequence number (start), and it must be the log's own.
fn next_at(st: @STATE@, nx: int64) -> @STATE@ {{
    {{ token: st.token, id: st.id, phase: st.phase, gen: st.gen, next_seq: nx, mark: st.mark, live: st.live, found: st.found, queue: st.queue, car: st.car, keks: st.keks, idle: st.idle }}
}}

fn in_phase(st: @STATE@, phase: atom) -> @STATE@ {{
    {{ token: st.token, id: st.id, phase: phase, gen: st.gen, next_seq: st.next_seq, mark: st.mark, live: st.live, found: st.found, queue: st.queue, car: st.car, keks: st.keks, idle: st.idle }}
}}

// A request: one without the group's token is dropped. A good one waits its turn; if the actor is idle it
// begins now, and if the store has not been opened since the actor started, it is opened first.
fn on_request(st: @STATE@, req: {REQ}) -> @STATE@ {{
    case same_token(req.nonce, st.token) of {{
        false -> st;
        true -> queued(st, req)
    }}
}}

fn queued(st0: @STATE@, req: {REQ}) -> @STATE@ {{
    st: @STATE@ <- {{ token: st0.token, id: st0.id, phase: st0.phase, gen: st0.gen, next_seq: st0.next_seq, mark: st0.mark, live: st0.live, found: st0.found, queue: appended(st0.queue, req), car: st0.car, keks: st0.keks, idle: st0.idle }};
    case st.phase of {{
        :closed -> opened(st);
        :ready -> kicked(st, length_of_queue(st.queue) == 1);
        :failed -> refused_all(st);
        _: atom -> st
    }}
}}

fn kicked(st: @STATE@, now: boolean) -> @STATE@ {{
    case now of {{
        true -> {{
            _: boolean <- step_self();
            st
        }};
        false -> st
    }}
}}

fn step_self() -> boolean {{
    sequence proc[concurrency]
        r: boolean <- cast_registered(@NAME@, (:step, 0) impl ActorMessage {{}})
    produces
        pure r
    end
}}

// The carrier's log, once it is open: an empty one is a new store, which begins at generation 1; any other is
// read from its oldest record to its last.
fn on_log(st: @STATE@, oldest: int64, nx: int64) -> @STATE@ {{
    case st.phase == :opening of {{
        false -> st;
        true -> case nx == oldest of {{
            true -> begun_new(st, nx);
            false -> replay(st, oldest, nx)
        }}
    }}
}}

fn begun_new(st: @STATE@, nx: int64) -> @STATE@ {{
    sequence proc[mem(normal), entropy]
        LI: lifetime <- fresh_lifetime();
        ri: region(LI, normal) <- alloc_region(normal);
        drawn: buf(LI, normal, uint8, 16) <- alloc_buf(ri, 16);
        _: atom <- random_bytes(ri, drawn, 16);
        id: string <- text_of_16((ri, drawn));
        _: boolean <- step_self()
    produces
        pure {{ token: st.token, id: id, phase: :init, gen: 0, next_seq: nx, mark: nx, live: st.live, found: st.found, queue: st.queue, car: st.car, keks: st.keks, idle: st.idle }}
    end
}}

fn replay(st: @STATE@, oldest: int64, nx: int64) -> @STATE@ {{
    _: boolean <- to_carrier_read(st.car, oldest, nx - oldest);
    {{ token: st.token, id: st.id, phase: :replaying, gen: 0, next_seq: nx, mark: nx - oldest, live: st.live, found: st.found, queue: st.queue, car: st.car, keks: st.keks, idle: st.idle }}
}}

fn on_rx(st: @STATE@, record: string) -> @STATE@ {{
    case st.phase == :replaying of {{
        false -> st;
        true -> {{ token: st.token, id: st.id, phase: st.phase, gen: st.gen, next_seq: st.next_seq, mark: st.mark, live: st.live, found: with_key(st.found, length_of_table(st.found), record), queue: st.queue, car: st.car, keks: st.keks, idle: st.idle }}
    }}
}}

// The replay is over: exactly the records the log said it holds, or the store is refused. The current
// generation is the highest one committed. What its newest commit covers is the contents, found and checked next
// (:verify), when the platform has given the KEK. Until then found keeps what was read, and mark how many
// records that is, so that the oldest one's sequence number is next_seq - mark.
fn on_rx_end(st: @STATE@) -> @STATE@ {{
    case st.phase == :replaying of {{
        false -> st;
        true -> case length_of_table(st.found) == st.mark of {{
            false -> failed(st, :pqc_key_store_damaged);
            true -> read_back(st, highest_commit(st.found, 0, ""))
        }}
    }}
}}

fn read_back(st: @STATE@, top: {{ gen: int64, id: string }}) -> @STATE@ {{
    case top.gen == 0 of {{
        true -> failed(st, :pqc_key_store_damaged);
        false -> {{
            _: boolean <- step_self();
            {{ token: st.token, id: top.id, phase: :verify, gen: top.gen, next_seq: st.next_seq, mark: st.mark, live: st.live, found: st.found, queue: st.queue, car: st.car, keks: st.keks, idle: st.idle }}
        }}
    }}
}}

// A step: the platform has done what plan asked for this phase.
fn on_step(st: @STATE@, k: {KEKS}) -> @STATE@ {{
    case st.phase of {{
        :init -> init_written(st, k);
        :verify -> verified(st, k);
        :tidy -> tidied(st, k);
        :ready -> begun_request(st, k, first_request(st.queue, st.idle));
        _: atom -> st
    }}
}}

// A new store: the KEK of generation 1 is made; its commit, with the store's identifier and a seal that covers
// no record, is written. mark is the commit's own sequence number, where generation 1 starts.
fn init_written(st: @STATE@, k: {KEKS}) -> @STATE@ {{
    case k.answer == :pqc_done of {{
        false -> failed(st, k.answer);
        true -> {{
            _: boolean <- to_carrier_tx(st.car, commit_b(k, {{ gen: 1, id: st.id, start: st.mark }}, empty_table()));
            _: boolean <- to_carrier_sync(st.car);
            {{ token: st.token, id: st.id, phase: :init_sync, gen: 0, next_seq: st.next_seq + 1, mark: st.mark, live: st.live, found: st.found, queue: st.queue, car: st.car, keks: st.keks, idle: st.idle }}
        }}
    }}
}}

// The KEK of the current generation is here: the newest commit of that generation is checked. One with a seal
// must open under the KEK; one without is a store that v0.2 wrote.
fn verified(st: @STATE@, k: {KEKS}) -> @STATE@ {{
    case k.answer == :pqc_done of {{
        false -> failed(st, :pqc_key_store_damaged);
        true -> case is_sealed(top_commit(st.found, st.gen)) of {{
            true -> seal_opened(st, k, opened_a(k, seal_of(top_commit(st.found, st.gen))));
            false -> unsealed(st, k, records_of(st.found, st.gen, empty_table()))
        }}
    }}
}}

// The seal opened, or it did not: a commit that was changed, or that someone without the KEK made, ends here.
// start is read from the seal, and with it the records the commit covers.
fn seal_opened(st: @STATE@, k: {KEKS}, seal: {{ answer: atom, data: string }}) -> @STATE@ {{
    case seal.answer == :pqc_done and length_bytes(seal.data) == 80 of {{
        false -> failed(st, :pqc_key_store_damaged);
        true -> seal_compared(st, k, seal.data, covered(from_top(st.found, st.gen), {{ gen: st.gen, oldest: st.next_seq - st.mark, start: record_be64(seal.data, 16) }}, empty_table()))
    }}
}}

// The seal must be the one this store would make of the records found: the same identifier, start, count and
// digest. Then every record must open. Only then are they the store's contents; mark is the generation's start.
fn seal_compared(st: @STATE@, k: {KEKS}, seal: string, live: {TBL}) -> @STATE@ {{
    case same_text(seal, seal_body(st.id, record_be64(seal, 16), live)) and all_open(live, k) of {{
        false -> failed(st, :pqc_key_store_damaged);
        true -> {{
            _: boolean <- step_self();
            {{ token: st.token, id: st.id, phase: :tidy, gen: st.gen, next_seq: st.next_seq, mark: record_be64(seal, 16), live: live, found: empty_table(), queue: st.queue, car: st.car, keks: st.keks, idle: st.idle }}
        }}
    }}
}}

// A store with no seal (v0.2 wrote it): refused, unless this program was built to seal such a store
// (k.seal_unsealed). Then its records are the ones v0.2 would have read, every key record of the generation in
// the log, and when each opens under the KEK a sealed commit that covers them is written, from the log's oldest
// record on. The store goes on when that commit is durable (:sealing).
fn unsealed(st: @STATE@, k: {KEKS}, live: {TBL}) -> @STATE@ {{
    case k.seal_unsealed and all_open(live, k) of {{
        false -> failed(st, :pqc_key_store_damaged);
        true -> {{
            _: boolean <- to_carrier_tx(st.car, commit_a(k, {{ gen: st.gen, id: st.id, start: st.next_seq - st.mark }}, live));
            _: boolean <- to_carrier_sync(st.car);
            {{ token: st.token, id: st.id, phase: :sealing, gen: st.gen, next_seq: st.next_seq + 1, mark: st.next_seq - st.mark, live: live, found: empty_table(), queue: st.queue, car: st.car, keks: st.keks, idle: st.idle }}
        }}
    }}
}}

fn sealed_now(st: @STATE@) -> @STATE@ {{
    _: boolean <- step_self();
    in_phase(st, :tidy)
}}

// The KEKs a crash, or a destroy that failed, may have left are gone: the store is ready. If the platform did not
// destroy them, the store stays out of use: it does not work past a KEK that should not exist.
fn tidied(st: @STATE@, k: {KEKS}) -> @STATE@ {{
    case k.answer == :pqc_done of {{
        true -> ready_next(in_phase(st, :ready));
        false -> failed(st, :pqc_key_store_not_erased)
    }}
}}

// The store is ready: the request at the head of the queue, if any, begins.
fn ready_next(st: @STATE@) -> @STATE@ {{
    kicked(st, length_of_queue(st.queue) > 0)
}}

fn begun_request(st: @STATE@, k: {KEKS}, req: {REQ}) -> @STATE@ {{
    case req.op of {{
        :pqc_store_keep -> keep_written(st, k, req);
        :pqc_store_restore -> restored(st, k, req);
        :pqc_store_forget -> case has(st.live, slot(req.length, req.key_id)) of {{
            true -> rekey_written(st, k, req);
            false -> answered_and_next(st, req, :pqc_done)
        }};
        :pqc_store_set_kinds -> set_written(st, k, req);
        _: atom -> ready_next(done_with_head(st))
    }}
}}

// A keep: the secret wrapped, and written as one record of the log with a commit whose seal covers it and
// every record there was. One record, so that the log never holds the key record without its commit.
fn keep_written(st: @STATE@, k: {KEKS}, req: {REQ}) -> @STATE@ {{
    case k.answer == :pqc_done of {{
        false -> answered_and_next(st, req, k.answer);
        true -> {{
            record: string <- sealed_a(k, pqc_key_wrap@header_of(req.length, st.gen, req.key_id, 0), req.data);
            _: boolean <- to_carrier_tx(st.car, carrying(commit_a(k, {{ gen: st.gen, id: st.id, start: st.mark }}, with_key(without(st.live, slot(req.length, req.key_id)), slot(req.length, req.key_id), record)), record));
            _: boolean <- to_carrier_sync(st.car);
            {{ token: st.token, id: st.id, phase: :keeping, gen: st.gen, next_seq: st.next_seq + 1, mark: st.mark, live: st.live, found: with_key(empty_table(), req.key_id, record), queue: st.queue, car: st.car, keks: st.keks, idle: st.idle }}
        }}
    }}
}}

// Each record of the owner's kind, opened and handed to its owner, then :pqc_restore_done.
fn restored(st: @STATE@, k: {KEKS}, req: {REQ}) -> @STATE@ {{
    case k.answer == :pqc_done of {{
        false -> {{
            _: boolean <- restore_done(st, req.length, 1);
            ready_next(done_with_head(st))
        }};
        true -> {{
            _: boolean <- handed_back(st, k, req.length, st.live);
            _: boolean <- restore_done(st, req.length, 0);
            ready_next(done_with_head(st))
        }}
    }}
}}

// A forget: every other record wrapped again under the new KEK, then the new generation's commit, whose seal
// covers them. The new generation starts at the next sequence number. mark stays the start of the current one
// until the change is durable (rekeyed), since a change that fails leaves the store in it.
fn rekey_written(st: @STATE@, k: {KEKS}, req: {REQ}) -> @STATE@ {{
    case k.answer == :pqc_done of {{
        false -> answered_and_next(st, req, k.answer);
        true -> {{
            moved: {TBL} <- rewrapped(k, without(st.live, slot(req.length, req.key_id)), st.gen + 1, empty_table());
            _: boolean <- tx_all(st.car, moved);
            _: boolean <- to_carrier_tx(st.car, commit_b(k, {{ gen: st.gen + 1, id: st.id, start: st.next_seq }}, moved));
            _: boolean <- to_carrier_sync(st.car);
            {{ token: st.token, id: st.id, phase: :rekeying, gen: st.gen, next_seq: st.next_seq + length_of_table(moved) + 1, mark: st.mark, live: st.live, found: moved, queue: st.queue, car: st.car, keks: st.keks, idle: st.idle }}
        }}
    }}
}}

// A change of whole kinds: every record of the other kinds wrapped again under the new KEK, the new records of
// these kinds sealed under it, then the new generation's commit. It ends as a forget does.
fn set_written(st: @STATE@, k: {KEKS}, req: {REQ}) -> @STATE@ {{
    case k.answer == :pqc_done of {{
        false -> answered_and_next(st, req, k.answer);
        true -> {{
            moved: {TBL} <- new_records(k, req.data, 0, {{ gen: st.gen + 1, a: req.length, b: req.key_id }}, rewrapped(k, without_kinds(st.live, req.length, req.key_id), st.gen + 1, empty_table()));
            _: boolean <- tx_all(st.car, moved);
            _: boolean <- to_carrier_tx(st.car, commit_b(k, {{ gen: st.gen + 1, id: st.id, start: st.next_seq }}, moved));
            _: boolean <- to_carrier_sync(st.car);
            {{ token: st.token, id: st.id, phase: :rekeying, gen: st.gen, next_seq: st.next_seq + length_of_table(moved) + 1, mark: st.mark, live: st.live, found: moved, queue: st.queue, car: st.car, keks: st.keks, idle: st.idle }}
        }}
    }}
}}

fn without_kinds(live: {TBL}, a: int64, b: int64) -> {TBL} {{
    case live of {{
        []: {TBL} -> live;
        [e: {{ id: int64, key: string }}, rest: {TBL}] -> case e.id / 4294967296 == a or (b > 0 and e.id / 4294967296 == b) of {{
            true -> without_kinds(rest, a, b);
            false -> with_key(without_kinds(rest, a, b), e.id, e.key)
        }}
    }}
}}

// The records in data (kind, handle, length, bytes), each sealed under KEK b with the header of generation w.gen,
// if its kind is w.a or w.b. A record of another kind, or one that runs past the end, ends the list.
fn new_records(k: {KEKS}, data: string, at: int64, w: {{ gen: int64, a: int64, b: int64 }}, out: {TBL}) -> {TBL} {{
    case at + 9 > length_bytes(data) of {{
        true -> out;
        false -> new_record(k, data, at, w, out, {{ kind: byte_of(data, at), handle: word_at(data, at + 1), n: word_at(data, at + 5) }})
    }}
}}

fn new_record(k: {KEKS}, data: string, at: int64, w: {{ gen: int64, a: int64, b: int64 }}, out: {TBL}, r: {{ kind: int64, handle: int64, n: int64 }}) -> {TBL} {{
    case (r.kind == w.a or r.kind == w.b) and r.kind > 0 and r.handle > 0 and at + 9 + r.n <= length_bytes(data) of {{
        false -> out;
        true -> new_records(k, data, at + 9 + r.n, w, with_key(without(out, slot(r.kind, r.handle)), slot(r.kind, r.handle), sealed_b(k, pqc_key_wrap@header_of(r.kind, w.gen, r.handle, 0), slice_of(data, at + 9, at + 9 + r.n))))
    }}
}}

fn byte_of(data: string, at: int64) -> int64 {{
    sequence proc[transport]
        v: int64 <- byte_at(data, at)
    produces
        pure v
    end
}}

fn word_at(data: string, at: int64) -> int64 {{
    ((byte_of(data, at) * 256 + byte_of(data, at + 1)) * 256 + byte_of(data, at + 2)) * 256 + byte_of(data, at + 3)
}}

fn slice_of(data: string, start: int64, stop: int64) -> string {{
    sequence proc[mem(normal), transport]
        p: string <- byte_slice(data, start, stop)
    produces
        pure p
    end
}}

// The records written are durable.
fn on_synced(st: @STATE@, k: {KEKS}) -> @STATE@ {{
    case st.phase of {{
        :sealing -> sealed_now(st);
        :init_sync -> ready_next({{ token: st.token, id: st.id, phase: :ready, gen: 1, next_seq: st.next_seq, mark: st.mark, live: st.live, found: st.found, queue: st.queue, car: st.car, keks: st.keks, idle: st.idle }});
        :keeping -> kept(st, first_request(st.queue, st.idle));
        :keep_failed -> answered_and_next(in_phase(st, :ready), first_request(st.queue, st.idle), :pqc_key_store_full);
        :rekeying -> rekeyed(st, k, first_request(st.queue, st.idle));
        :rekey_failed -> answered_and_next(in_phase(st, :ready), first_request(st.queue, st.idle), :pqc_key_store_full);
        _: atom -> st
    }}
}}

// A kept secret is durable: its owner gets it back and keeps it, and then the program is answered.
fn kept(st: @STATE@, req: {REQ}) -> @STATE@ {{
    _: boolean <- hand_over(st, req.length, req.key_id, req.data);
    answered_and_next({{ token: st.token, id: st.id, phase: :ready, gen: st.gen, next_seq: st.next_seq, mark: st.mark, live: with_key(without(st.live, slot(req.length, req.key_id)), slot(req.length, req.key_id), first_key(st.found)), found: empty_table(), queue: st.queue, car: st.car, keks: st.keks, idle: st.idle }}, req, :pqc_done)
}}

// The new generation is durable, and plan asked the platform to destroy the old KEK with this :synced: the blocks
// of the old generation are released, and the store is in the new generation, which starts (mark) at the first of
// the records just written: the commit is the last of them, so that is their number and one below next_seq. The answer is :pqc_done only if
// the platform said the old KEK is gone (k.answer). If it did not, the request is answered
// :pqc_key_store_not_erased and the store goes out of use until the program starts again, when :tidy destroys
// that KEK before anything else is done (the header, "A KEK that the platform does not destroy").
fn rekeyed(st: @STATE@, k: {KEKS}, req: {REQ}) -> @STATE@ {{
    _: boolean <- to_carrier_trim(st.car, st.next_seq - length_of_table(st.found) - 1);
    moved: @STATE@ <- {{ token: st.token, id: st.id, phase: :ready, gen: st.gen + 1, next_seq: st.next_seq, mark: st.next_seq - length_of_table(st.found) - 1, live: st.found, found: empty_table(), queue: st.queue, car: st.car, keks: st.keks, idle: st.idle }};
    case k.answer == :pqc_done of {{
        true -> answered_and_next(moved, req, :pqc_done);
        false -> not_erased(moved, req)
    }}
}}

fn not_erased(st: @STATE@, req: {REQ}) -> @STATE@ {{
    _: boolean <- answer_program(req, :pqc_key_store_not_erased);
    failed(done_with_head(st), :pqc_key_store_not_erased)
}}

fn on_tx_failed(st: @STATE@) -> @STATE@ {{
    case st.phase of {{
        :keeping -> in_phase(st, :keep_failed);
        :rekeying -> in_phase(st, :rekey_failed);
        _: atom -> failed(st, :pqc_key_store_unavailable)
    }}
}}

// The store cannot be used: every request waiting is refused, and every later one.
fn failed(st: @STATE@, why: atom) -> @STATE@ {{
    refused_all({{ token: st.token, id: st.id, phase: :failed, gen: st.gen, next_seq: st.next_seq, mark: st.mark, live: empty_table(), found: empty_table(), queue: st.queue, car: st.car, keks: st.keks, idle: st.idle }})
}}

fn refused_all(st: @STATE@) -> @STATE@ {{
    case length_of_queue(st.queue) == 0 of {{
        true -> st;
        false -> refused_all(refused_head(st, first_request(st.queue, st.idle)))
    }}
}}

fn refused_head(st: @STATE@, req: {REQ}) -> @STATE@ {{
    case req.op == :pqc_store_restore of {{
        true -> {{
            _: boolean <- restore_done(st, req.length, 1);
            done_with_head(st)
        }};
        false -> {{
            _: boolean <- answer_program(req, :pqc_key_store_unavailable);
            done_with_head(st)
        }}
    }}
}}

// The head request is answered and taken off the queue; the next one, if any, begins.
fn answered_and_next(st: @STATE@, req: {REQ}, answer: atom) -> @STATE@ {{
    _: boolean <- answer_program(req, answer);
    ready_next(done_with_head(st))
}}

fn done_with_head(st: @STATE@) -> @STATE@ {{
    {{ token: st.token, id: st.id, phase: st.phase, gen: st.gen, next_seq: st.next_seq, mark: st.mark, live: st.live, found: st.found, queue: rest_of(st.queue), car: st.car, keks: st.keks, idle: st.idle }}
}}

// ---- answers and hand-overs ----

// The answer the owner would have given: from the owner, the program's op and id, the public key and the
// handle when the answer is :pqc_done.
fn answer_program(req: {REQ}, answer: atom) -> boolean {{
    sequence
        r: boolean <- answered_to(req.reply_to, req.reply, {{ op: req.answer, id: req.id, reply_to: owner_of(req.length), reply: req.reply, answer: answer, data: case answer == :pqc_done of {{ true -> req.key; false -> "" }}, key: "", info: "", nonce: "", length: 0, key_id: case answer == :pqc_done of {{ true -> req.key_id; false -> 0 }} }})
    produces
        pure r
    end
}}

fn hand_over(st: @STATE@, kind: int64, handle: int64, secret: string) -> boolean {{
    sequence proc[concurrency]
        r: boolean <- cast_registered(owner_of(kind), {{ op: :pqc_restore_key, id: 0, reply_to: @NAME@, reply: st.idle.reply, answer: :pqc_handoff, data: secret, key: "", info: "", nonce: st.token, length: kind, key_id: handle }} impl ActorMessage {{}})
    produces
        pure r
    end
}}

fn restore_done(st: @STATE@, kind: int64, status: int64) -> boolean {{
    sequence proc[concurrency]
        r: boolean <- cast_registered(owner_of(kind), {{ op: :pqc_restore_done, id: 0, reply_to: @NAME@, reply: st.idle.reply, answer: :pqc_handoff, data: "", key: "", info: "", nonce: st.token, length: status, key_id: kind }} impl ActorMessage {{}})
    produces
        pure r
    end
}}

fn handed_back(st: @STATE@, k: {KEKS}, kind: int64, live: {TBL}) -> boolean {{
    case live of {{
        []: {TBL} -> true;
        [e: {{ id: int64, key: string }}, rest: {TBL}] -> {{
            _: boolean <- case record_kind(e.key) == kind of {{
                true -> hand_over(st, kind, handle_of(e.id), opened_a(k, e.key).data);
                false -> true
            }};
            handed_back(st, k, kind, rest)
        }}
    }}
}}

// An answer goes to the actor named in reply_to or, when reply_to is :none, to the reference in reply. A cast to
// a reference whose actor has ended returns false and changes nothing here, so a program whose asking actor
// has gone does not stop this actor.
fn answered_to(name: atom, back: actor_ref, message: {REQ}) -> boolean {{
    case name == :none of {{
        true -> answered_by_ref(back, message);
        false -> answered_by_name(name, message)
    }}
}}

fn answered_by_ref(back: actor_ref, message: {REQ}) -> boolean {{
    sequence proc[concurrency]
        sent: boolean <- cast(back, message impl ActorMessage {{}})
    produces
        pure sent
    end
}}

fn answered_by_name(name: atom, message: {REQ}) -> boolean {{
    sequence proc[concurrency]
        sent: boolean <- cast_registered(name, message impl ActorMessage {{}})
    produces
        pure sent
    end
}}

// Where a secret is in the table: its kind and its handle, as one number, since each owner numbers its own
// handles from 1. A record's header holds the two apart.
fn slot(kind: int64, handle: int64) -> int64 {{
    kind * 4294967296 + handle
}}

fn handle_of(at: int64) -> int64 {{
    at % 4294967296
}}

// The registered name of the actor that owns the records of a kind.
fn owner_of(kind: int64) -> atom {{
    case kind of {{
@OWNER_OF@
    }}
}}

// ---- records ----

// A commit of generation c.gen: the header, the store's identifier, and the seal over the records in live,
// which is pqc_key_wrap's record of kind 17 without its header (the header is the commit's own). Sealed under KEK
// a of the step (commit_a) or KEK b (commit_b).
fn commit_a(k: {KEKS}, c: {{ gen: int64, id: string, start: int64 }}, live: {TBL}) -> string {{
    with_id(sealed_a(k, pqc_key_wrap@header_of(17, c.gen, 0, 0), seal_body(c.id, c.start, live)), c.id)
}}

fn commit_b(k: {KEKS}, c: {{ gen: int64, id: string, start: int64 }}, live: {TBL}) -> string {{
    with_id(sealed_b(k, pqc_key_wrap@header_of(17, c.gen, 0, 0), seal_body(c.id, c.start, live)), c.id)
}}

// What a seal holds: the store's identifier, where the generation starts in the log, how many records the commit
// covers, and their digest.
fn seal_body(id: string, start: int64, live: {TBL}) -> string {{
    sequence proc[mem(normal)]
        parts: List[string, mem(normal)] <- [id, pqc_key_wrap@be64(start), pqc_key_wrap@be64(length_of_table(live)), pqc_key_wrap@digest_of(seal_text(live))];
        body: string <- join_bytes(parts)
    produces
        pure body
    end
}}

// What the digest is taken of: a label, then every record as its length (8 bytes, big-endian) and its bytes, in
// ascending order of kind and then handle, which is the order of their places in the table (slot). The order
// the table holds them in changes nothing.
fn seal_text(live: {TBL}) -> string {{
    sequence proc[mem(normal)]
        parts: List[string, mem(normal)] <- with_part("PQC_encrypt key store seal v1", seal_parts(descending(live, empty_table()), no_parts()));
        text: string <- join_bytes(parts)
    produces
        pure text
    end
}}

// records is in descending order and each record goes in front of what is there, so parts ends in ascending order.
fn seal_parts(records: {TBL}, parts: List[string, mem(normal)]) -> List[string, mem(normal)] {{
    case records of {{
        []: {TBL} -> parts;
        [e: {{ id: int64, key: string }}, rest: {TBL}] -> seal_parts(rest, with_part(pqc_key_wrap@be64(length_bytes(e.key)), with_part(e.key, parts)))
    }}
}}

fn with_part(part: string, parts: List[string, mem(normal)]) -> List[string, mem(normal)] {{
    sequence proc[mem(normal)]
        longer: List[string, mem(normal)] <- prepend[string, mem(normal)](part, parts)
    produces
        pure longer
    end
}}

fn no_parts() -> List[string, mem(normal)] {{
    sequence proc[mem(normal)]
        parts: List[string, mem(normal)] <- empty[string, mem(normal)]()
    produces
        pure parts
    end
}}

// The table with the highest place first: each record is put where it belongs in what is sorted so far.
fn descending(live: {TBL}, sorted: {TBL}) -> {TBL} {{
    case live of {{
        []: {TBL} -> sorted;
        [e: {{ id: int64, key: string }}, rest: {TBL}] -> descending(rest, placed(sorted, e.id, e.key))
    }}
}}

fn placed(sorted: {TBL}, id: int64, key: string) -> {TBL} {{
    case sorted of {{
        []: {TBL} -> with_key(sorted, id, key);
        [s: {{ id: int64, key: string }}, rest: {TBL}] -> case id > s.id of {{
            true -> with_key(sorted, id, key);
            false -> with_key(placed(rest, id, key), s.id, s.key)
        }}
    }}
}}

// A sealed record of kind 17 with the store's identifier put after its header: a commit.
fn with_id(sealed: string, id: string) -> string {{
    sequence proc[mem(normal)]
        head: string <- byte_slice(sealed, 0, pqc_key_wrap@header_length());
        tail: string <- byte_slice(sealed, pqc_key_wrap@header_length(), length_bytes(sealed));
        parts: List[string, mem(normal)] <- [head, id, tail];
        commit: string <- join_bytes(parts)
    produces
        pure commit
    end
}}

// The seal of a commit as pqc_key_wrap's record again: the commit without the identifier and without the key
// record it may carry.
fn seal_of(commit: string) -> string {{
    sequence proc[mem(normal)]
        head: string <- byte_slice(commit, 0, pqc_key_wrap@header_length());
        tail: string <- byte_slice(commit, pqc_key_wrap@header_length() + 16, commit_length());
        parts: List[string, mem(normal)] <- [head, tail];
        seal: string <- join_bytes(parts)
    produces
        pure seal
    end
}}

// A sealed commit without a key record: header (18), identifier (16), nonce (12), the seal's 80 bytes, tag (16).
fn commit_length() -> int64 {{
    142
}}

// A commit, then the key record it adds: what a keep writes, as one record of the log.
fn carrying(commit: string, record: string) -> string {{
    sequence proc[mem(normal)]
        parts: List[string, mem(normal)] <- [commit, record];
        both: string <- join_bytes(parts)
    produces
        pure both
    end
}}

// The key record a record of the log holds: itself, or the one a sealed commit carries; "" when it holds none.
fn record_in(entry: string) -> string {{
    case is_key_record(entry) of {{
        true -> entry;
        false -> case is_commit(entry) and length_bytes(entry) > commit_length() of {{
            true -> slice_of(entry, commit_length(), length_bytes(entry));
            false -> ""
        }}
    }}
}}

// Whether two texts are the same, byte for byte.
fn same_text(a: string, b: string) -> boolean {{
    case length_bytes(a) == length_bytes(b) of {{
        false -> false;
        true -> text_difference(a, b, 0, 0) == 0
    }}
}}

fn text_difference(a: string, b: string, i: int64, sum: int64) -> int64 {{
    case i >= length_bytes(a) of {{
        true -> sum;
        false -> text_difference(a, b, i + 1, sum + byte_difference(a, b, i))
    }}
}}

fn record_kind(record: string) -> int64 {{
    sequence proc[transport]
        k: int64 <- byte_at(record, 1)
    produces
        pure k
    end
}}

fn record_be64(record: string, at: int64) -> int64 {{
    sequence proc[transport]
        b0: int64 <- byte_at(record, at);
        b1: int64 <- byte_at(record, at + 1);
        b2: int64 <- byte_at(record, at + 2);
        b3: int64 <- byte_at(record, at + 3);
        b4: int64 <- byte_at(record, at + 4);
        b5: int64 <- byte_at(record, at + 5);
        b6: int64 <- byte_at(record, at + 6);
        b7: int64 <- byte_at(record, at + 7)
    produces
        pure ((((((b0 * 256 + b1) * 256 + b2) * 256 + b3) * 256 + b4) * 256 + b5) * 256 + b6) * 256 + b7
    end
}}

fn record_version(record: string) -> int64 {{
    sequence proc[transport]
        v: int64 <- byte_at(record, 0)
    produces
        pure v
    end
}}

// The store's identifier in a commit.
fn id_of(record: string) -> string {{
    sequence proc[mem(normal)]
        id: string <- byte_slice(record, pqc_key_wrap@header_length(), pqc_key_wrap@header_length() + 16)
    produces
        pure id
    end
}}

// A commit: one with a seal, which may carry a key record, or one of v0.2, which is its header and the identifier.
fn is_commit(record: string) -> boolean {{
    case length_bytes(record) == pqc_key_wrap@header_length() + 16 or length_bytes(record) >= commit_length() of {{
        false -> false;
        true -> record_version(record) == 1 and record_kind(record) == 17
    }}
}}

// Whether a commit has a seal. "" (no commit) has none.
fn is_sealed(commit: string) -> boolean {{
    length_bytes(commit) >= commit_length()
}}

fn is_key_record(record: string) -> boolean {{
    case length_bytes(record) > pqc_key_wrap@header_length() + 28 of {{
        false -> false;
        true -> record_version(record) == 1 and record_kind(record) > 0 and record_kind(record) < 17
    }}
}}

// The highest committed generation in the records read, and the store's identifier from its commit.
fn highest_commit(found: {TBL}, gen: int64, id: string) -> {{ gen: int64, id: string }} {{
    case found of {{
        []: {TBL} -> {{ gen: gen, id: id }};
        [e: {{ id: int64, key: string }}, rest: {TBL}] -> case is_commit(e.key) and record_be64(e.key, 2) > gen of {{
            true -> highest_commit(rest, record_be64(e.key, 2), id_of(e.key));
            false -> highest_commit(rest, gen, id)
        }}
    }}
}}

// The newest commit of generation gen in the records read (found is newest first); "" when there is none.
fn top_commit(found: {TBL}, gen: int64) -> string {{
    case found of {{
        []: {TBL} -> "";
        [e: {{ id: int64, key: string }}, rest: {TBL}] -> case is_commit(e.key) and record_be64(e.key, 2) == gen of {{
            true -> e.key;
            false -> top_commit(rest, gen)
        }}
    }}
}}

// The records read from that commit back: what came after it is not covered by it.
fn from_top(found: {TBL}, gen: int64) -> {TBL} {{
    case found of {{
        []: {TBL} -> found;
        [e: {{ id: int64, key: string }}, rest: {TBL}] -> case is_commit(e.key) and record_be64(e.key, 2) == gen of {{
            true -> found;
            false -> from_top(rest, gen)
        }}
    }}
}}

// The key records a sealed commit covers. found begins with that commit and goes back in the log, and a record's
// place in found (its id) is how far it is from the oldest record read, so its sequence number is w.oldest + id.
// Covered are the key records of generation w.gen from sequence number w.start on, alone or carried by a
// commit, each under its kind and handle; the first one met is the newest, and older ones are passed over.
fn covered(found: {TBL}, w: {{ gen: int64, oldest: int64, start: int64 }}, live: {TBL}) -> {TBL} {{
    case found of {{
        []: {TBL} -> live;
        [e: {{ id: int64, key: string }}, rest: {TBL}] -> case w.oldest + e.id < w.start of {{
            true -> live;
            false -> covered(rest, w, with_record(live, w.gen, record_in(e.key)))
        }}
    }}
}}

fn with_record(live: {TBL}, gen: int64, record: string) -> {TBL} {{
    case is_key_record(record) of {{
        false -> live;
        true -> case record_be64(record, 2) == gen and not has(live, slot(record_kind(record), record_be64(record, 10))) of {{
            true -> with_key(live, slot(record_kind(record), record_be64(record, 10)), record);
            false -> live
        }}
    }}
}}

// A store with no seal, as v0.2 read it: the key records of generation gen, each under its handle. found was
// built newest first, so the first record of a handle met is its latest, and later ones are passed over.
fn records_of(found: {TBL}, gen: int64, live: {TBL}) -> {TBL} {{
    case found of {{
        []: {TBL} -> live;
        [e: {{ id: int64, key: string }}, rest: {TBL}] -> case is_key_record(e.key) and record_be64(e.key, 2) == gen and not has(live, slot(record_kind(e.key), record_be64(e.key, 10))) of {{
            true -> records_of(rest, gen, with_key(live, slot(record_kind(e.key), record_be64(e.key, 10)), e.key));
            false -> records_of(rest, gen, live)
        }}
    }}
}}

fn all_open(live: {TBL}, k: {KEKS}) -> boolean {{
    case live of {{
        []: {TBL} -> true;
        [e: {{ id: int64, key: string }}, rest: {TBL}] -> case opened_a(k, e.key).answer == :pqc_done of {{
            true -> all_open(rest, k);
            false -> false
        }}
    }}
}}

// Every record opened under KEK a and sealed under KEK b, with the header of generation gen.
fn rewrapped(k: {KEKS}, live: {TBL}, gen: int64, out: {TBL}) -> {TBL} {{
    case live of {{
        []: {TBL} -> out;
        [e: {{ id: int64, key: string }}, rest: {TBL}] -> rewrapped(k, rest, gen, with_key(out, e.id, sealed_b(k, pqc_key_wrap@header_of(record_kind(e.key), gen, handle_of(e.id), 0), opened_a(k, e.key).data)))
    }}
}}

// Sealing and opening with KEK a or b of the step: the words go into a buffer, which is cleared after.
fn sealed_a(k: {KEKS}, header: string, secret: string) -> string {{
    sequence proc[mem(normal)]
        LK: lifetime <- fresh_lifetime();
        rk: region(LK, normal) <- alloc_region(normal);
        kek: buf(LK, normal, uint8, 32) <- alloc_buf(rk, 32);
        _: atom <- kek_words((rk, kek), k.a0, k.a1, k.a2, k.a3);
        record: string <- pqc_key_wrap@seal_record((rk, kek), header, secret);
        _: atom <- zeroize(rk, kek)
    produces
        pure record
    end
}}

fn sealed_b(k: {KEKS}, header: string, secret: string) -> string {{
    sequence proc[mem(normal)]
        LK: lifetime <- fresh_lifetime();
        rk: region(LK, normal) <- alloc_region(normal);
        kek: buf(LK, normal, uint8, 32) <- alloc_buf(rk, 32);
        _: atom <- kek_words((rk, kek), k.b0, k.b1, k.b2, k.b3);
        record: string <- pqc_key_wrap@seal_record((rk, kek), header, secret);
        _: atom <- zeroize(rk, kek)
    produces
        pure record
    end
}}

fn opened_a(k: {KEKS}, record: string) -> {{ answer: atom, data: string }} {{
    sequence proc[mem(normal)]
        LK: lifetime <- fresh_lifetime();
        rk: region(LK, normal) <- alloc_region(normal);
        kek: buf(LK, normal, uint8, 32) <- alloc_buf(rk, 32);
        _: atom <- kek_words((rk, kek), k.a0, k.a1, k.a2, k.a3);
        r: {{ answer: atom, data: string }} <- pqc_key_wrap@open_record((rk, kek), record);
        _: atom <- zeroize(rk, kek)
    produces
        pure r
    end
}}

fn kek_words(kek_p: (region(LK, normal), buf(LK, normal, uint8, 32)), w0: int64, w1: int64, w2: int64, w3: int64) -> atom {{
    sequence proc[mem(normal)]
        (_: region(LK, normal), kek: buf(LK, normal, uint8, 32)) <- kek_p;
        _: atom <- write_buf_be64(kek, 0, word_of_int(w0));
        _: atom <- write_buf_be64(kek, 8, word_of_int(w1));
        _: atom <- write_buf_be64(kek, 16, word_of_int(w2));
        o: atom <- write_buf_be64(kek, 24, word_of_int(w3))
    produces
        pure o
    end
}}

// The 64 bits of v as a uint64. Silica has no type conversions: v's eight bytes, low first (bytes_of keeps the low
// byte of each value), make an ETF SMALL_BIG_EXT of 8 digits, which the wire decoder reads in its own type. The
// same steps whatever v is, so it carries the words of a KEK.
//
// The decoder cannot refuse that frame. Were it to, there is no word to give: a 0 in its place would make part of
// a KEK zeros, and records would be sealed under a key anyone can guess. So that arm fails the actor (no_word).
fn word_of_int(v: int64) -> uint64 {{
    sequence proc[mem(normal), transport]
        parts: List[int64, mem(normal)] <- [110, 8, 0, v, v sar 8, v sar 16, v sar 24, v sar 32, v sar 40, v sar 48, v sar 56];
        frame: string <- bytes_of(parts)
    produces
        pure case wire_etf@dec_uint64(frame, 0) of {{
            (:ok, u: uint64, _: int64) -> u;
            (:rejected, _: atom) -> no_word(v)
        }}
    end
}}

// Never answers: it fails the actor that runs it, with an integer division by zero (Silica's specification,
// section 14.4.2; a plain function may not call fail_self, E2091). The divisor is v - v, which is 0 whatever v is.
fn no_word(v: int64) -> uint64 {{
    _: int64 <- 1 / (v - v);
    0
}}

fn text_of_16(drawn_p: (region(LI, normal), buf(LI, normal, uint8, 16))) -> string {{
    sequence proc[mem(normal)]
        (_: region(LI, normal), drawn: buf(LI, normal, uint8, 16)) <- drawn_p;
        a: uint64 <- read_buf_be64(drawn, 0);
        b: uint64 <- read_buf_be64(drawn, 8);
        parts: List[string, mem(normal)] <- [word_text(a), word_text(b)];
        text: string <- join_bytes(parts)
    produces
        pure text
    end
}}

// The eight bytes of u, high first, as a string. u is a record's random handle, which is not secret.
fn word_text(u: uint64) -> string {{
    sequence proc[mem(normal), transport]
        octets: List[int64, mem(normal)] <- [low_byte(u shr 56), low_byte(u shr 48), low_byte(u shr 40), low_byte(u shr 32), low_byte(u shr 24), low_byte(u shr 16), low_byte(u shr 8), low_byte(u)];
        text: string <- bytes_of(octets)
    produces
        pure text
    end
}}

fn low_byte(u: uint64) -> int64 {{
    pqc_numbers@int_of_u64(u band 255)
}}

// ---- the carrier ----

fn to_carrier_tx(cs: List[@REF@, mem(normal)], record: string) -> boolean {{
    case cs of {{
        []: List[@REF@, mem(normal)] -> false;
        [c: @REF@, rest: List[@REF@, mem(normal)]] -> {{
            sequence proc[concurrency]
                me: actor_ref <- self();
                r: boolean <- cast(c, (:tx, record, me) impl ActorMessage {{}})
            produces
                pure r
            end
        }}
    }}
}}

fn tx_all(cs: List[@REF@, mem(normal)], records: {TBL}) -> boolean {{
    case records of {{
        []: {TBL} -> true;
        [e: {{ id: int64, key: string }}, rest: {TBL}] -> {{
            _: boolean <- to_carrier_tx(cs, e.key);
            tx_all(cs, rest)
        }}
    }}
}}

fn to_carrier_sync(cs: List[@REF@, mem(normal)]) -> boolean {{
    case cs of {{
        []: List[@REF@, mem(normal)] -> false;
        [c: @REF@, rest: List[@REF@, mem(normal)]] -> {{
            sequence proc[concurrency]
                r: boolean <- cast(c, :sync impl ActorMessage {{}})
            produces
                pure r
            end
        }}
    }}
}}

fn to_carrier_trim(cs: List[@REF@, mem(normal)], upto: int64) -> boolean {{
    case cs of {{
        []: List[@REF@, mem(normal)] -> false;
        [c: @REF@, rest: List[@REF@, mem(normal)]] -> {{
            sequence proc[concurrency]
                r: boolean <- cast(c, (:trim, upto) impl ActorMessage {{}})
            produces
                pure r
            end
        }}
    }}
}}

fn to_carrier_read(cs: List[@REF@, mem(normal)], from: int64, n: int64) -> boolean {{
    case cs of {{
        []: List[@REF@, mem(normal)] -> false;
        [c: @REF@, rest: List[@REF@, mem(normal)]] -> {{
            sequence proc[concurrency]
                _: boolean <- cast(c, (:read, from) impl ActorMessage {{}});
                r: boolean <- cast(c, (:credit, n) impl ActorMessage {{}})
            produces
                pure r
            end
        }}
    }}
}}

// ---- the token, the table and the queue ----

// Compares every byte whatever the two hold. A token is 32 bytes: with none, nothing is accepted.
fn same_token(given: string, token: string) -> boolean {{
    case length_bytes(token) == 32 and length_bytes(given) == 32 of {{
        false -> false;
        true -> token_difference(given, token, 0, 0) == 0
    }}
}}

fn token_difference(given: string, token: string, i: int64, sum: int64) -> int64 {{
    case i >= 32 of {{
        true -> sum;
        false -> token_difference(given, token, i + 1, sum + byte_difference(given, token, i))
    }}
}}

fn byte_difference(given: string, token: string, i: int64) -> int64 {{
    sequence proc[transport]
        a: int64 <- byte_at(given, i);
        b: int64 <- byte_at(token, i)
    produces
        pure (a - b) * (a - b)
    end
}}

fn empty_table() -> {TBL} {{
    sequence proc[mem(normal)]
        t: {TBL} <- empty[{{ id: int64, key: string }}, mem(normal)]()
    produces
        pure t
    end
}}

fn with_key(keys: {TBL}, id: int64, key: string) -> {TBL} {{
    sequence proc[mem(normal)]
        longer: {TBL} <- prepend[{{ id: int64, key: string }}, mem(normal)]({{ id: id, key: key }}, keys)
    produces
        pure longer
    end
}}

fn without(keys: {TBL}, id: int64) -> {TBL} {{
    case keys of {{
        []: {TBL} -> keys;
        [k: {{ id: int64, key: string }}, rest: {TBL}] -> case k.id == id of {{
            true -> rest;
            false -> with_key(without(rest, id), k.id, k.key)
        }}
    }}
}}

fn has(keys: {TBL}, id: int64) -> boolean {{
    case keys of {{
        []: {TBL} -> false;
        [k: {{ id: int64, key: string }}, rest: {TBL}] -> case k.id == id of {{
            true -> true;
            false -> has(rest, id)
        }}
    }}
}}

fn first_key(keys: {TBL}) -> string {{
    case keys of {{
        []: {TBL} -> "";
        [k: {{ id: int64, key: string }}, rest: {TBL}] -> k.key
    }}
}}

fn length_of_table(keys: {TBL}) -> int64 {{
    case keys of {{
        []: {TBL} -> 0;
        [k: {{ id: int64, key: string }}, rest: {TBL}] -> 1 + length_of_table(rest)
    }}
}}

fn no_request(idle: {REQ}) -> {REQ} {{
    {{ op: :none, id: 0, reply_to: :none, reply: idle.reply, answer: :none, data: "", key: "", info: "", nonce: "", length: 0, key_id: 0 }}
}}

fn first_request(queue: {QUEUE}, idle: {REQ}) -> {REQ} {{
    case queue of {{
        []: {QUEUE} -> no_request(idle);
        [r: {REQ}, rest: {QUEUE}] -> r
    }}
}}

fn rest_of(queue: {QUEUE}) -> {QUEUE} {{
    case queue of {{
        []: {QUEUE} -> queue;
        [r: {REQ}, rest: {QUEUE}] -> rest
    }}
}}

fn length_of_queue(queue: {QUEUE}) -> int64 {{
    case queue of {{
        []: {QUEUE} -> 0;
        [r: {REQ}, rest: {QUEUE}] -> 1 + length_of_queue(rest)
    }}
}}

// The queue with req at its end.
fn appended(queue: {QUEUE}, req: {REQ}) -> {QUEUE} {{
    case queue of {{
        []: {QUEUE} -> one_request(req);
        [r: {REQ}, rest: {QUEUE}] -> {{
            sequence proc[mem(normal)]
                longer: {QUEUE} <- prepend[{REQ}, mem(normal)](r, appended(rest, req))
            produces
                pure longer
            end
        }}
    }}
}}

fn one_request(req: {REQ}) -> {QUEUE} {{
    sequence proc[mem(normal)]
        q: {QUEUE} <- [req]
    produces
        pure q
    end
}}
"""
MEMORY_BEHAVIOR = f"""
// The behavior: a request with the group's token is done at once; anything else is dropped.
fn store(msg: (:pqc, {REQ}) | (:step, int64), state: @STATE@) -> (:no_reply, @STATE@) {{
    case msg of {{
        (:pqc, req: {REQ}) -> case same_token(req.nonce, state.token) of {{
            false -> (:no_reply, state);
            true -> (:no_reply, done(state, req))
        }};
        (:step, n: int64) -> (:no_reply, state)
    }}
}}

fn done(st: @STATE@, req: {REQ}) -> @STATE@ {{
    case req.op of {{
        :pqc_store_keep -> kept_here(st, req);
        :pqc_store_forget -> forgotten_here(st, req);
        :pqc_store_restore -> restored_here(st, req);
        _: atom -> st
    }}
}}

fn kept_here(st: @STATE@, req: {REQ}) -> @STATE@ {{
    _: boolean <- hand_over(st, req.length, req.key_id, req.data);
    _: boolean <- answer_program(req, :pqc_done);
    with_live(st, with_key(without(st.live, slot(req.length, req.key_id)), slot(req.length, req.key_id), with_kind(req.length, req.data)))
}}

fn forgotten_here(st: @STATE@, req: {REQ}) -> @STATE@ {{
    _: boolean <- answer_program(req, :pqc_done);
    with_live(st, without(st.live, slot(req.length, req.key_id)))
}}

fn restored_here(st: @STATE@, req: {REQ}) -> @STATE@ {{
    _: boolean <- given_back(st, req.length, st.live);
    _: boolean <- restore_done(st, req.length, 0);
    st
}}

fn given_back(st: @STATE@, kind: int64, live: {TBL}) -> boolean {{
    case live of {{
        []: {TBL} -> true;
        [e: {{ id: int64, key: string }}, rest: {TBL}] -> {{
            _: boolean <- case kind_of(e.key) == kind of {{
                true -> hand_over(st, kind, handle_of(e.id), secret_of(e.key));
                false -> true
            }};
            given_back(st, kind, rest)
        }}
    }}
}}

fn with_live(st: @STATE@, live: {TBL}) -> @STATE@ {{
    {{ token: st.token, id: st.id, phase: st.phase, gen: st.gen, next_seq: st.next_seq, mark: st.mark, live: live, found: st.found, queue: st.queue, car: st.car, keks: st.keks, idle: st.idle }}
}}

// A kept secret: its kind (one byte), then the secret.
fn with_kind(kind: int64, secret: string) -> string {{
    sequence proc[mem(normal), transport]
        kinds: List[int64, mem(normal)] <- [kind];
        parts: List[string, mem(normal)] <- [bytes_of(kinds), secret];
        kept: string <- join_bytes(parts)
    produces
        pure kept
    end
}}

fn kind_of(kept: string) -> int64 {{
    sequence proc[transport]
        k: int64 <- byte_at(kept, 0)
    produces
        pure k
    end
}}

fn secret_of(kept: string) -> string {{
    sequence proc[mem(normal), transport]
        secret: string <- byte_slice(kept, 1, length_bytes(kept))
    produces
        pure secret
    end
}}
"""


# The hosted platform step: the foreign calls must be in the behavior's own sequence (Silica's rule E4042), and
# what they answer is foreign until recreate makes it a Silica value.
HOSTED_BEHAVIOR = f"""
// The behavior. The platform step first: the foreign calls plan asked for, each only when asked for; then the
// pure part.
fn store(msg: {MSG}, state: @STATE@) -> (:no_reply, @STATE@) {{
    sequence proc[external_danger, transport]
        p: {PLAN} <- plan(msg, state);
        name_a: string <- kek_name(state.id, p.a);
        name_b: string <- kek_name(state.id, p.b);
        do_load: boolean <- p.op == :load or p.op == :load_unsealed or p.op == :rekey;
        r_seal: {{ tag: int64, value: int64, error_code: int64 }} <- case p.op == :load_unsealed of {{ true -> dangerous_pqc_platform_key@seal_unsealed(0); false -> none_res() }};
        seal_unsealed: boolean <- clean_int(recreate(r_seal.tag)) == 0 and clean_int(recreate(r_seal.value)) == 1;
        do_create: boolean <- p.op == :create or p.op == :rekey;
        do_destroy_a: boolean <- p.op == :destroy and p.a > 0;
        do_destroy_b: boolean <- (p.op == :destroy and p.b > 0) or do_create;
        r_load: {{ tag: int64, value: int64, error_code: int64 }} <- case do_load of {{ true -> dangerous_pqc_platform_key@load(name_a); false -> none_res() }};
        loaded: boolean <- clean_int(recreate(r_load.tag)) == 0;
        ra0: {{ tag: int64, value: int64, error_code: int64 }} <- case loaded of {{ true -> dangerous_pqc_platform_key@word(0); false -> none_res() }};
        ra1: {{ tag: int64, value: int64, error_code: int64 }} <- case loaded of {{ true -> dangerous_pqc_platform_key@word(1); false -> none_res() }};
        ra2: {{ tag: int64, value: int64, error_code: int64 }} <- case loaded of {{ true -> dangerous_pqc_platform_key@word(2); false -> none_res() }};
        ra3: {{ tag: int64, value: int64, error_code: int64 }} <- case loaded of {{ true -> dangerous_pqc_platform_key@word(3); false -> none_res() }};
        wa0: {WORD} <- kek_word(recreate(ra0.tag), recreate(ra0.value));
        wa1: {WORD} <- kek_word(recreate(ra1.tag), recreate(ra1.value));
        wa2: {WORD} <- kek_word(recreate(ra2.tag), recreate(ra2.value));
        wa3: {WORD} <- kek_word(recreate(ra3.tag), recreate(ra3.value));
        r_gone_b: {{ tag: int64, value: int64, error_code: int64 }} <- case do_destroy_b of {{ true -> dangerous_pqc_platform_key@destroy(name_b); false -> none_res() }};
        r_create: {{ tag: int64, value: int64, error_code: int64 }} <- case do_create of {{ true -> dangerous_pqc_platform_key@create(name_b); false -> none_res() }};
        created: boolean <- clean_int(recreate(r_create.tag)) == 0;
        rb0: {{ tag: int64, value: int64, error_code: int64 }} <- case created of {{ true -> dangerous_pqc_platform_key@word(0); false -> none_res() }};
        rb1: {{ tag: int64, value: int64, error_code: int64 }} <- case created of {{ true -> dangerous_pqc_platform_key@word(1); false -> none_res() }};
        rb2: {{ tag: int64, value: int64, error_code: int64 }} <- case created of {{ true -> dangerous_pqc_platform_key@word(2); false -> none_res() }};
        rb3: {{ tag: int64, value: int64, error_code: int64 }} <- case created of {{ true -> dangerous_pqc_platform_key@word(3); false -> none_res() }};
        wb0: {WORD} <- kek_word(recreate(rb0.tag), recreate(rb0.value));
        wb1: {WORD} <- kek_word(recreate(rb1.tag), recreate(rb1.value));
        wb2: {WORD} <- kek_word(recreate(rb2.tag), recreate(rb2.value));
        wb3: {WORD} <- kek_word(recreate(rb3.tag), recreate(rb3.value));
        r_gone_a: {{ tag: int64, value: int64, error_code: int64 }} <- case do_destroy_a of {{ true -> dangerous_pqc_platform_key@destroy(name_a); false -> none_res() }};
        gone_a: boolean <- clean_int(recreate(r_gone_a.tag)) == 0;
        gone_b: boolean <- clean_int(recreate(r_gone_b.tag)) == 0;
        had_a: boolean <- loaded and wa0.ok and wa1.ok and wa2.ok and wa3.ok;
        had_b: boolean <- created and wb0.ok and wb1.ok and wb2.ok and wb3.ok;
        k: {KEKS} <- {{ answer: step_answer(p.op, had_a, had_b, gone_a or not do_destroy_a, gone_b or not do_destroy_b or do_create), a0: wa0.v, a1: wa1.v, a2: wa2.v, a3: wa3.v, b0: wb0.v, b1: wb1.v, b2: wb2.v, b3: wb3.v, seal_unsealed: seal_unsealed, held: state.keks }}
    produces
        pure stepped(msg, state, k)
    end
}}

fn none_res() -> {{ tag: int64, value: int64, error_code: int64 }} {{
    {{ tag: 2, value: 0, error_code: 0 }}
}}

// A wrapper's tag as a Silica value. One that cannot be recreated is -1, which is no tag the wrapper gives: every
// caller compares the tag with 0 (ok), so it counts as a failure.
fn clean_int(r: (:ok, int64) | (:rejected, atom)) -> int64 {{
    case r of {{
        (:ok, v: int64) -> v;
        (:rejected, why: atom) -> 0 - 1
    }}
}}

// One word of a KEK, from the wrapper's answer to word(i): ok only when its tag is 0 and both the tag and the
// value could be recreated. A KEK is used only when all four of its words are ok (had_a, had_b above), so a word
// the wrapper did not give (tag 1: the thread holds no KEK) or that Silica could not read never stands in a KEK
// as a 0; the step is then answered :pqc_key_store_no_platform_key.
fn kek_word(tag: (:ok, int64) | (:rejected, atom), value: (:ok, int64) | (:rejected, atom)) -> {WORD} {{
    case tag of {{
        (:rejected, why: atom) -> {{ ok: false, v: 0 }};
        (:ok, t: int64) -> case value of {{
            (:rejected, why: atom) -> {{ ok: false, v: 0 }};
            (:ok, v: int64) -> {{ ok: t == 0, v: v }}
        }}
    }}
}}

// Whether the platform did what was asked. A KEK that cannot be had is :pqc_key_store_no_platform_key, and so is
// one that could not be destroyed, here: tidied and rekeyed, which asked for the destroy, say what follows.
fn step_answer(op: atom, loaded: boolean, created: boolean, gone_a: boolean, gone_b: boolean) -> atom {{
    case op of {{
        :load -> case loaded of {{ true -> :pqc_done; false -> :pqc_key_store_no_platform_key }};
        :load_unsealed -> case loaded of {{ true -> :pqc_done; false -> :pqc_key_store_no_platform_key }};
        :create -> case created of {{ true -> :pqc_done; false -> :pqc_key_store_no_platform_key }};
        :rekey -> case loaded and created of {{ true -> :pqc_done; false -> :pqc_key_store_no_platform_key }};
        :destroy -> case gone_a and gone_b of {{ true -> :pqc_done; false -> :pqc_key_store_no_platform_key }};
        _: atom -> :pqc_done
    }}
}}

// The platform's name for the KEK of a generation: "PQC_encrypt/", the store's identifier in hex, "/", the
// generation in decimal.
fn kek_name(id: string, gen: int64) -> string {{
    sequence proc[mem(normal)]
        parts: List[string, mem(normal)] <- ["PQC_encrypt/", hex_of(id, 0), "/", decimal_of(gen)];
        name: string <- join_bytes(parts)
    produces
        pure name
    end
}}

fn hex_of(id: string, i: int64) -> string {{
    case i >= length_bytes(id) of {{
        true -> "";
        false -> {{
            sequence proc[mem(normal), transport]
                b: int64 <- byte_at(id, i);
                digits: List[int64, mem(normal)] <- [hex_digit(b / 16), hex_digit(b % 16)];
                parts: List[string, mem(normal)] <- [bytes_of(digits), hex_of(id, i + 1)];
                text: string <- join_bytes(parts)
            produces
                pure text
            end
        }}
    }}
}}

fn hex_digit(v: int64) -> int64 {{
    case v < 10 of {{
        true -> 48 + v;
        false -> 87 + v
    }}
}}

fn decimal_of(n: int64) -> string {{
    case n < 10 of {{
        true -> digit_text(n);
        false -> {{
            sequence proc[mem(normal)]
                parts: List[string, mem(normal)] <- [decimal_of(n / 10), digit_text(n % 10)];
                text: string <- join_bytes(parts)
            produces
                pure text
            end
        }}
    }}
}}

fn digit_text(d: int64) -> string {{
    sequence proc[mem(normal), transport]
        ds: List[int64, mem(normal)] <- [48 + d];
        text: string <- bytes_of(ds)
    produces
        pure text
    end
}}
"""

TRANSPORT_OPS = re.compile(r"\b(join_bytes|bytes_of|byte_at|byte_slice|recreate|encode|decode)\(")
SEQUENCE = re.compile(r"sequence proc\[([^\]]*)\](.*?)\n(\s*)produces", re.S)


def with_transport(text):
    """Adds the transport effect to every sequence that does one of Silica's transport operations."""
    def fix(m):
        effects = [e.strip() for e in m.group(1).split(",") if e.strip()]
        if TRANSPORT_OPS.search(m.group(2)) and "transport" not in effects:
            effects.append("transport")
        return f"sequence proc[{', '.join(effects)}]{m.group(2)}\n{m.group(3)}produces"
    return SEQUENCE.sub(fix, text)


HOSTED_CARRIER = """
fn opened(st: @STATE@) -> @STATE@ {{
    sequence proc[concurrency, mem(normal)]
        c: @REF@ <- spawn_dangerous_carrier(journal, stack_policy(0, :keep_last_message), state_policy(:keep_state_area));
        me: actor_ref <- self();
        _: boolean <- cast(c, (:open, me, \"\") impl ActorMessage {{}});
        cs: List[@REF@, mem(normal)] <- [c]
    produces
        pure {{ token: st.token, id: st.id, phase: :opening, gen: st.gen, next_seq: st.next_seq, mark: st.mark, live: st.live, found: st.found, queue: st.queue, car: cs, keks: st.keks, idle: st.idle }}
    end
}}

"""


def section(text, start, end):
    """The part of text from the line that starts a section to the line that starts the next."""
    i = text.index(start)
    return text[i:text.index(end, i)] if end else text[i:]


def render(form, behavior):
    st = state(form["ref"])
    if form.get("memory"):
        # The answers and hand-overs (without handed_back, which opens wrapped records) and the token and table.
        answers = section(SHARED, "// ---- answers and hand-overs ----", "// ---- records ----")
        answers = answers[:answers.index("fn handed_back(")] + answers[answers.index("// An answer goes to the actor named in reply_to"):]
        common = answers + section(SHARED, "// ---- the token, the table and the queue ----", "fn no_request(")
        text = header(form) + MEMORY_BEHAVIOR + "\n" + common
    else:
        text = header(form) + behavior + SHARED + HOSTED_CARRIER.replace("{{", "{").replace("}}", "}")
    owner_of = "\n".join(f"        {kind} -> {name};" for kind, name in form["owner_of"]) + f"\n        _: int64 -> {form['default_owner']}"
    return with_transport(text.replace("@STATE@", st).replace("@REF@", form["ref"]).replace("@NAME@", form["name"]).replace("@OWNER_OF@", owner_of))


def main():
    out = ROOT / "lib" / "actors" / "dangerous_pqc_key_store.silica"
    out.write_text(render(HOSTED, HOSTED_BEHAVIOR))
    partner = ROOT / "lib" / "actors" / "dangerous_pqc_partner_store.silica"
    partner.write_text(render(PARTNER, HOSTED_BEHAVIOR))
    written = [out, partner]
    for pack in MEMORY_PACKS:
        target = pack / "lib" / "pqc_key_store.silica"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(render(dict(BOARD, owners=MEMORY_OWNERS[pack.name]), None))
        written.append(target)
    for path in written:
        print(f"wrote {path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
