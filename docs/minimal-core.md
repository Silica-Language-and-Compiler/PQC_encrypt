# What is minimal, and what you are free to build

PQC_encrypt is deliberately small. It does a few things and does them completely: it makes and keeps secrets, it runs
CNSA 2.0 algorithms on them, and it runs one published protocol. It makes no decision about trust, owns no link, and
imposes no framing or architecture. **Everything outside that small core is yours, and so is responsibility for it.**
This is what makes it usable by very different programs. What "yours" means in practice is listed in
[developer-responsibilities.md](developer-responsibilities.md).

## 1. The minimal core: what PQC_encrypt guarantees

| It guarantees | Where |
|---|---|
| CNSA 2.0 algorithms only: ML-KEM-1024, ML-DSA-87, AES-256(-GCM), SHA-384, SHA-512, HMAC and HKDF over them, HSS/LMS verification | spec §6–§10 |
| Secrets are made inside, kept inside, and named by handles; no request takes a secret in or gives one out | spec §1.2, §4.3 |
| Every secret is used only for the purpose it was made for (key-derivation keys never make tags) | spec §7.2 |
| Nonces are chosen by the cipher, never by a requester | spec §8 |
| PQNoise pqKK and pqIK, message for message, and sessions that refuse altered, replayed or out-of-order messages | spec §11 |
| Identities kept across restarts, wrapped under a platform key (Keychain on macOS, TPM 2.0 on Linux), in a store whose every commit is sealed, so a changed or shortened file does not load | spec §5 |
| Every refusal is named by an atom, and a refused request changes nothing | spec §1.2, §16 |
| Secrets are cleared when forgotten | spec §4.2 |

That is the whole promise. It does not choose peers, carry bytes, time anything out (outside the partner protocol),
limit load, or name anyone.

## 2. Take only what you need

`tools/package.py` builds a package with only the actors a program asks for, and the hosted package exports only
their behaviours:

```
python3 tools/package.py --list
python3 tools/package.py --target hosted --actors hasher --out ../my_app/pqc
python3 tools/package.py --target hosted --actors session --out ../my_app/pqc
python3 tools/package.py --target hosted --actors all --out ../my_app/pqc
```

## 3. Ways to use it, and what each leaves to you

| How you use it | What PQC_encrypt does | What you own |
|---|---|---|
| **Hashing** (`:pqc_hasher`) | SHA-384 and SHA-512 | Everything else |
| **Signing and verifying** (`:pqc_signer`; LMS verification) | Key pairs kept by handle; ML-DSA-87 with a context string; HSS/LMS verification of firmware signed elsewhere | What is signed, its format, distributing public keys, refusing replays |
| **Your own protocol from parts** (`:pqc_kem`, `:pqc_key_deriver`, `:pqc_cipher`) | Encapsulation, HKDF and HMAC under per-purpose keys, AES-256-GCM with its own nonces, all by handle | The protocol's design and its security proof, the transcript and what is bound to it, authentication, replay, framing. Prefer a published construction: a homemade protocol is the program's risk |
| **PQNoise sessions** (`:pqc_session`), with your own link | Handshakes and sessions, identities kept across restarts | Trust (which keys you accept), the link and framing, timers, load limits, ending and forgetting every session. One session per connection with a length prefix is the simplest design to secure |
| **The partner protocol** (`:pqc_partner`, `:pqc_controller`, the TCP link) | Frames for shared links, listed and temporary peers, a controller that decides trust, enrollment, commands, calls and challenges, timers and probes | The controller's policy, carrying each side's fingerprint for enrollment over a channel an attacker cannot change, token lifetimes, limits on the listener, and the items in developer-responsibilities.md §7 |

You can combine these: for example `:pqc_session` for connections and `:pqc_signer` for signing records the
program stores.

## 4. What is flexible

- **Links:** any link that carries bytes: Silica's `(:tcp)` carrier, serial, radio, a file, a queue. PQC_encrypt
  never sees the link.
- **Framing:** none is required. The partner protocol has its own frames; a program using `:pqc_session` frames as
  it likes. CNSA 2.0 defines no wire format.
- **Trust models:** a fixed whitelist, keys pinned on first contact, a directory, signed tokens, or the partner
  protocol's controller.
- **Architecture:** ask from one actor or from many (one per connection): answers go to the asking actor's own
  reference, so no registered name is needed. The tree can be started on its own or as a child of your supervisor.
- **Prologues and context strings:** bind your own application and version into each handshake (the prologue) and
  each signature (the context).
- **Platforms:** macOS and Linux are supported; boards are not currently supported (README, "Supported platforms").

## 5. What is not flexible

These are fixed because loosening them would let a program expose a key or weaken CNSA 2.0:

- No secret goes in or out: a program cannot import a key, read one, or choose a nonce. This is said of the
  running actors. A hosted package also exports each actor's behaviour (`pqc_*_serve/2`), which its supervisor
  needs to start it; a program that calls one as a function gives it a state of its own and reaches only that
  copy, never a running actor's keys (docs/developer-responsibilities.md, section 6).
- Only CNSA 2.0 algorithms and parameter sets. No smaller ML-KEM or ML-DSA sets; SHA-256 appears only in HSS/LMS verification, as NIST SP 800-208 allows.
- The handshakes are PQNoise as published: patterns, hash and cipher are fixed.
- A secret is used only for its purpose, and an HKDF expand gives no fewer than 32 bytes.
- Requests that would add a protocol of PQC_encrypt's own design for one application, or hand a program a secret's
  handle that could re-derive protocol secrets, are declined; such needs are met in the program.

## 6. Where the line is drawn

If a question is "is this key, nonce or message cryptographically right?", PQC_encrypt answers it. If the question is
"should I talk to this peer, now, over this link, this often, and what may it do?", your program answers it. When in
doubt, the program owns it.

The line was drawn again on 2026-12-22, for the gaps the second security review left. PQC_encrypt closed those in
what it owns: enrollment now takes only the fingerprints the programs named, and an offer is believed only once
the controller confirms it inside the first session; every store commit is sealed, the macOS
Keychain item is never synchronised, and two controller faults were fixed. It left these with the program,
because each is a decision about a deployment: how fingerprints are carried between machines, where the store file
lives and how it and the macOS login Keychain are backed up, the TPM's authorization on Linux and who may open the TPM, and what code runs inside
the program. developer-responsibilities.md, section 9, gives each decision and its rating.
