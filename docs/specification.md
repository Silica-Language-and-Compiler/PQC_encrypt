# The PQC_encrypt Specification

The API and the behavior of the PQC_encrypt extension for Silica: what a program may send to it, what it answers,
the formats it puts on a wire or a medium, and the guarantees it gives. It is written for people and for AI agents
that write programs which use the extension.

**This document is normative.** "Must" and "must not" are requirements, on the extension or on a program as the
sentence says. Where this document and an actor's module header disagree, one of them is wrong and is fixed in the
next commit: this document is kept up to date with every change to a request, an answer, a format or a behavior
(§15).

## Related documents

| Document | Purpose |
|---|---|
| [README.md](../README.md) | What the extension is, who is responsible for what, and its state |
| [packaging.md](packaging.md) | Building a package for one program: `tools/package.py`, `silica.config`, linking |
| [key-store.md](key-store.md) | How long-term secrets are kept: wrapping, platform keys, generations |
| [partner-protocol.md](partner-protocol.md) | The design of the handshake and the partner protocol, and the reasons for each decision |
| [boards.md](boards.md) | The Nucleo and ESP32-S3 packs |
| [developer-responsibilities.md](developer-responsibilities.md) | What a program using the extension is responsible for, including gaps not yet closed |
| [minimal-core.md](minimal-core.md) | The small core the extension guarantees, the ways it can be used, and that everything outside it is the program's |
| [../contract/cryptography.md](../contract/cryptography.md), [../contract/cbom.cdx.json](../contract/cbom.cdx.json) | Every algorithm, key and surface, for review; the CBOM |
| [needed-silica-changes.md](needed-silica-changes.md) | What the extension asks of Silica |
| each actor's module header (`lib/actors/*.silica`) | The same requests as §6 to §13, beside the code |

---

## 1. Introduction

### 1.1 Overview

PQC_encrypt gives Silica programs the cryptography of the NSA's CNSA 2.0 suite: ML-KEM-1024 (FIPS 203), ML-DSA-87
(FIPS 204), HSS/LMS verification (SP 800-208), AES-256-GCM, SHA-384 and SHA-512, HMAC and HKDF. On top of those it
offers PQNoise sessions (the Noise Protocol Framework with ML-KEM in place of Diffie-Hellman) and an optional partner
protocol in which a controller decides whom each device may talk to.

A program uses the extension as a **supervision tree of actors**. It starts the tree, and sends each actor requests
by message. Every request and every answer is one record (§3). On the boards a program may also call the buffer
functions directly (§14).

### 1.2 Design principles

- **Secrets stay inside.** Every secret is made inside the extension and kept there. A program holds handles
  (numbers that name a secret in the actor that keeps it), public keys and ciphertexts, never a private key, a
  shared secret or a session key. No request takes a secret in or gives one out (§4.3).
- **One message record.** Every actor takes and answers the same record (§3), so a program needs one message type
  for all of them.
- **Ask, never block.** A request is cast and its answer cast back. The requester is never blocked while the work
  is done.
- **Every refusal is named.** An answer that is not `:pqc_done` is an atom that says why (§16), and a request that is
  refused changes nothing unless its section says otherwise.
- **Published protocols, unchanged.** The handshakes are PQNoise's pqKK and pqIK, message for message. Nothing is
  homemade where a published, analysed construction exists.
- **No decision about trust.** `:pqc_session` checks that keys are well formed and that messages open, and nothing
  else. Whom to trust is the program's decision, or a controller's through the partner protocol (§12, §13).
- **Never claimed approved.** The extension is not a FIPS 140-3 validated module and must not be described as one.

### 1.3 Conventions of this document

These keep the document easy to read for people and for language models, as Silica's own specification does.

- **Atoms** are written with their colon: `:pqc_done`. Every request op and every answer is an atom.
- **Fields** are the record's field names in code font: `key_id`, `data`.
- **Byte layouts** are tables of (bytes, field), or a line `a (n) ‖ b (m)` where `‖` joins bytes and `(n)` is a
  length in bytes. Every integer on a wire or a medium is **big-endian**.
- **Each request** is given in the same shape: what it does, the fields it reads, the answer's fields when it is
  `:pqc_done`, and the other answers it can give.
- **Fields a request does not name are not read**, and an answer field not named is empty (`""` or 0), except
  `op`, `id` and `reply_to`, which every answer sets (§3.3).
- **Status notes** are dated: "**Status (2026-12-12).**" says what is built and tested at that date.

### 1.4 Targets

| Target | Actors | Key store | Partner protocol |
|---|---|---|---|
| macOS (Apple Silicon) | all | file and Keychain (§5.2) | yes |
| Linux AArch64 and x86-64 | all | file and TPM 2.0 (§5.2) | yes |
| NUCLEO-L476RG | all but `:pqc_partner`, `:pqc_controller`; buffer functions | memory (§5.3) | no (it does not fit) |
| ESP32-S3 | as the Nucleo | memory (§5.3) | no |

**Status (2026-12-17).** The modules use no type conversion (§14.1), which Silica compilers from 999884 on
require. Every actor is tested on macOS, Linux AArch64 and Linux x86-64. On the boards the actors of
§6 to §10 are tested where they fit (docs/boards.md). A board session (§11) fits the Nucleo's flash but not yet its memory: one program cannot be both parties of a handshake there (docs/boards.md, "The session actor on the Nucleo").

**Supported (2026-12-19).** macOS and Linux are supported. The NUCLEO-L476RG, the ESP32-S3 and other devices with little RAM are not currently supported; the rows above say what was built and tested on them. The suggested minimum is 16 MB of RAM free for the program (README, "Supported platforms").

---

## 2. Starting the extension

### 2.1 The tree

```
PqcEncrypt                 the root supervisor, registered as :pqc_encrypt (the program chooses the name)
 ├─ PqcDigests             :pqc_hasher
 └─ PqcKeys                :pqc_kem, :pqc_key_deriver, :pqc_cipher, :pqc_signer, :pqc_session,
                           :pqc_partner, :pqc_controller, :pqc_key_store, :pqc_partner_store
```

A package (packaging.md) holds only the actors a program asked for, and the ones they need. On macOS and Linux the
stores reach the platform through foreign functions, so the group and the root are **`dangerous_PqcKeys`** and
**`dangerous_PqcEncrypt`**, and the program's module that uses the root must be a `dangerous_` module too (Silica's
rule E4021): name its file `dangerous_main.silica`.

### 2.2 Starting it

A program must register its failure reporter first, then start the tree in one of two ways, and must wait before
its first request:

- **As a tree of its own:**
  ```silica
  pqc: supervisor_ref <- spawn_registered_supervisor(dangerous_PqcEncrypt, 0, :pqc_encrypt, stack_policy(0, :keep_last_message), state_policy(:keep_state_area));
  _: atom <- PqcReady@root_ready(pqc);
  ```
- **As a child** of one of its supervisors: a row whose behavior is `dangerous_PqcEncrypt@dangerous_PqcEncrypt_child_start`,
  then `PqcReady@child_ready(child)`.

On the boards the root is `PqcEncrypt` (no store reaches the platform there), and the stack policy should be `:release_on_return`, the board pack's setting (packaging.md). `PqcReady@root_ready` and `PqcReady@child_ready` return `:pqc_done` when every group has all its children. `PqcReady`
is a plain module, because Silica lets no program call into a `dangerous_` module.

### 2.3 Restarts

Every supervisor is `one_for_one`, at most 5 restarts in 10 seconds. An actor that fails is started again alone. A
request it was working on gets no answer. An actor started again has lost what it kept in memory: handles to
non-durable things (a `:pqc_kem` key pair, a `:pqc_key_deriver` secret, a `:pqc_cipher` key, a session, a handshake)
answer `:pqc_unknown_key`, and go on doing so: an actor does not number its handles from 1 again, where a handle
from before the restart would come to name a key made after it. Each actor that gives handles draws where they
begin from the system's random source every time it starts (§4.1). `:pqc_cipher` keeps a key under the handle
`:pqc_key_deriver` gave, so the same holds for its keys whichever of the two was started again. What the stores keep
(§5) comes back under the handles it had. `:pqc_partner` forgets a session of its own when `:pqc_session` answers a
seal or an open in it with `:pqc_unknown_key` (or says its store is not ready, or out of use), and tells the listener
`:pqc_partner_no_session`; the next message to that peer begins a new handshake.

---

## 3. The message record

### 3.1 The record

Every request and every answer is this record:

```silica
{ op: atom, id: int64, reply_to: atom, reply: actor_ref, answer: atom, data: string, key: string, info: string, nonce: string, length: int64, key_id: int64 }
```

| Field | In a request | In an answer |
|---|---|---|
| `op` | the operation | echoed |
| `id` | any number the program chooses | echoed: this is how a program matches an answer to its request |
| `reply_to` | where the answer goes: a registered name, or `:none` (§3.2) | the registered name of the actor that answered |
| `reply` | the program's own reference (`self()`), used when `reply_to` is `:none` | echoed, not used |
| `answer` | not read, except that `:pqc_handoff` marks a hand-over between the extension's actors (§4.3); a program should put `:none` (any other atom is ignored) | `:pqc_done`, or an atom that says why not (§16) |
| `data` | the main bytes: a message, a plaintext, a key to check | the main result |
| `key` | a public key, a fingerprint | a public key, a fingerprint |
| `info` | a context, a prologue, additional data, a manifest | a handshake hash, a context |
| `nonce` | must be empty, except where §8 says | `:pqc_cipher`'s nonce |
| `length` | a length, a kind, permissions | a length, an epoch, permissions |
| `key_id` | a handle | a handle |

### 3.2 Where answers go

A program puts a registered name in `reply_to`, or `:none` there and `self()` in `reply`. The second lets any actor
ask, registered or not, such as one actor per connection. The extension's actor casts the answer by name or by
reference. A cast to a reference whose actor has ended is dropped, and the extension's actor goes on. A cast to a
registered name that nobody holds fails the extension's actor (Silica's `cast_registered`), so a program must not
name a registered actor that may have ended.

### 3.3 Answers

- Every request is answered exactly once, unless its actor fails while working on it (§2.3).
- An answer echoes `op` and `id` and sets `reply_to` to the answering actor. That is not always the actor the
  request went to: §6 to §13 say where another actor answers.
- Answers to one requester from one actor arrive in the order the requests were sent.
- An answer other than `:pqc_done` carries no result.

### 3.4 Messages are copies

Silica copies a message when it is sent, and the runtime clears a message's memory when it is released. A secret in
a message would be left in copies that nothing else clears, which is why no request or answer carries one (§4.3).
Data a program encrypts is its own: it is in its messages to `:pqc_cipher` and `:pqc_session`.

---

## 4. Rules for every actor

### 4.1 Handles

A handle is an `int64` that names something an actor keeps, and means something only to the actor that answered it.
Handles 0 and below are never a program's. A handle is not a secret, and a program must not read anything into its
value:

- a handle for something a store keeps (an identity, a `:pqc_signer` key on a host) counts up from 1, is below
  2^32, and is the same after a restart. After a restart, a new one can take the handle of one that was forgotten,
  if that was the highest: the store holds nothing under it any more;
- every other handle counts up from a number the actor draws when it starts: 2^32 plus 56 random bits (so a handle
  is below 2^61). An actor that is started again alone draws again, so a handle from before names nothing
  afterwards, and not a key made since (§2.3). The chance that it does is 2^-56 for each handle still held.

### 4.2 Forgetting

`:pqc_forget_key` with a handle in `key_id` removes what that actor keeps under it, and with it every secret it held.
Afterwards the handle answers `:pqc_unknown_key`. Forgetting a handle that names nothing is answered
`:pqc_unknown_key` and changes nothing. Silica clears the memory of what leaves an actor's state. Where a store keeps
the thing (§5), it is forgotten there too, by crypto-erasure, before the answer: `:pqc_done` says that the platform
has destroyed the key the record was wrapped under. If the platform did not, the answer is
`:pqc_key_store_not_erased` (§5.2): the handle is gone all the same, and the erasure is finished at the next start.

### 4.3 Secrets in, secrets out

No request brings a secret in, and no answer carries one. Secrets pass between the extension's actors only as
**hand-overs**: messages whose `answer` is `:pqc_handoff` and whose `nonce` is the group's 32-byte token, which the
PqcKeys supervisor draws at each start and gives only to its own actors. A program does not have the token. A message
marked as a hand-over without it is refused (`:pqc_unknown_operation`) or dropped, and nothing is kept.

Nor does an answer carry bytes from which a secret can be worked out. The one answer of `:pqc_key_deriver` that is
computed from a secret and carries bytes is an HMAC tag, and a tag is made only with a key kept for that purpose,
from which nothing is derived (§7.2).

### 4.4 Not ready

An actor whose records are in a store (§5) answers `:pqc_key_store_not_ready` until the store has given them back.
A program that gets this answer must send the request again. `:pqc_session_check_peer_key` and `:pqc_mldsa_verify`
are always served.

When the store could not give them back (it is out of use, §5.2), the actor answers `:pqc_key_store_unavailable`
to those same requests from then on, until the program starts again. It does not answer as an actor that has nothing
would (`:pqc_unknown_key`, `:pqc_partner_not_set_up`, `:pqc_controller_not_set_up`): the records exist, and cannot
be had. `:pqc_partner` and `:pqc_controller` answer the same when `:pqc_session` cannot give them their own key for
that reason.

### 4.5 Unknown operations

A request whose `op` the actor does not have is answered `:pqc_unknown_operation`.

---

## 5. The stores

The stores are not addressed by programs. This section says what a program can rely on.

### 5.1 What they keep

| Store | File (hosts) | Kind | Record | Owner |
|---|---|---|---|---|
| `:pqc_key_store` | `pqc_keys.sildat`, 64 KB | 1 | an identity: ML-KEM-1024 seed `d ‖ z` (64) and SEEC key (32) | `:pqc_session` |
| | | 2 | an ML-DSA-87 seed `ξ` (32) | `:pqc_signer` (hosts) |
| `:pqc_partner_store` | `pqc_partner.sildat`, 1 MiB | 3 | a device's setup, epoch and pin (§12.9) | `:pqc_partner` |
| | | 4 | a device's trust list, one record per peer | `:pqc_partner` |
| | | 5 | a controller's registry and epoch (§13.6) | `:pqc_controller` |

Files are in the program's working directory, mode 0600, locked while open.

### 5.2 Hosts

Every record is wrapped with AES-256-GCM under a **key-encryption key** (KEK) that the platform holds: an item of
the login Keychain (macOS), or an NV index of a TPM 2.0 in the owner range (Linux; a software TPM where the
machine has none; the build fails on a machine without either, docs/key-store.md). A new secret is answered only
once its record is durable. A forget, and every change of kinds 3, 4 or 5, wraps every remaining record again under a
new KEK and destroys the old one, so a copy of the file from before it can never be opened again (crypto-erasure; no
rollback past a forget or a change). A record that fails to open puts the store out of use.

**The seal.** Every commit of a store's log carries a seal under the KEK (AES-256-GCM): the store's identifier,
where its generation starts in the log, the number of records the commit covers, and their SHA-384 digest
(docs/key-store.md, "The seal"). When the store is read, the newest commit's seal must open and must agree with the
records found. A record taken out of the file, put into it or exchanged, a commit that was changed, and a commit
with no seal each put the store out of use: its owners answer `:pqc_key_store_unavailable` (§4.4), and nothing of
what is left is read. The seal does not find the file put back as it was earlier in the *same* generation: in the
key store a secret kept since then is lost with no sign (nothing forgotten comes back); in the partner store every
change begins a generation, so no older copy is read.

**A store that v0.2 wrote** has no seal, and is refused in the same way. Only a program built with
`PQC_SEAL_UNSEALED_STORE=1` (`tools/build_app.sh`) reads such a store, as v0.2 read it, and seals it before
anything else; a store is then a v0.3 store, and the program is built without the variable again. No request,
file or environment variable does this (docs/key-store.md, "A store that v0.2 wrote").

**A backup (macOS).** The login Keychain is a file, and a backup of the user's home folder holds it. A KEK that a
forget destroyed is still in a backup made before the forget, and restoring that backup brings it back: a forget
erases a secret from the machine, not from such a backup. The Keychain that keeps an item on the device and out of
backups (the data-protection keychain) takes only a signed program with an entitlement, which the build does not
make (docs/key-store.md, "macOS"). The KEK is never synchronised to another device.

**Status (2026-12-22).** The seal, the refusal of a store with no seal and its sealing by a program built for it
are tested on macOS (`tests/key_store_kat`, nine runs on one store, the file changed between them).

**The answer waits for the destroy.** The platform's wrapper destroys the old KEK, reads the platform again, and
says it is gone only if it is; `:pqc_done` is answered only then. If the platform fails the destroy, the request is
answered `:pqc_key_store_not_erased`, and the store is left like this:

- the change itself is durable: the store is in the new generation, which does not hold the forgotten record, and
  the owner has dropped it too (the handle answers `:pqc_unknown_key`);
- the old KEK may still be in the platform, so a copy of the old file could still be opened by whoever can read
  both;
- the store is out of use: every later request that writes or forgets is answered `:pqc_key_store_unavailable`,
  until the program starts again;
- at each start the store first destroys the KEK just below its generation, which is that one, and it stays out of
  use if the platform fails that too. It never works past a KEK it could not destroy.

A program that gets `:pqc_key_store_not_erased` restarts, once the platform is in order. On the boards (§5.3) a
forget has no KEK to destroy and is always `:pqc_done`.

**Which TPM (Linux).** A program uses the machine's TPM, `device:/dev/tpmrm0`, and does not read its environment
for another. Only a program built with `PQC_TPM_TCTI_FROM_ENV=1` reads `PQC_TPM_TCTI`: the tests are built so, and a
program for a machine with no TPM (docs/key-store.md).

### 5.3 Boards

The store is the actor's memory: records survive a restart of their owner but not of the program, and are not
wrapped (a key held in the same memory would protect nothing).

### 5.4 What a program sees

`:pqc_key_store_not_ready` and `:pqc_key_store_unavailable` from an owner whose records are not back (§4.4), and for
a request that writes or forgets:

| Answer | Meaning |
|---|---|
| `:pqc_key_store_unavailable` | the store cannot be opened or written; or it is out of use, as when its seal is missing or does not agree with its records (§5.2) |
| `:pqc_key_store_damaged` | a record failed its checks; the store is out of use |
| `:pqc_key_store_no_platform_key` | the platform gave no KEK |
| `:pqc_key_store_full` | there is no room |
| `:pqc_key_store_not_erased` | the forget or the change is durable, but the platform did not destroy the old KEK; the store is out of use until the program starts again (§5.2) |

---

## 6. `:pqc_hasher`

SHA-384 and SHA-512 of public data. Group PqcDigests. It keeps nothing.

| Request | Reads | Answer when `:pqc_done` |
|---|---|---|
| `:pqc_sha384` | `data`: the message | `data`: the 48-byte digest |
| `:pqc_sha512` | `data`: the message | `data`: the 64-byte digest |

Other answers: `:pqc_unknown_operation`. SHA-256, SHA-3 and SHAKE are inside the extension but not offered.

---

## 7. `:pqc_kem` and `:pqc_key_deriver`

### 7.1 `:pqc_kem`

ML-KEM-1024 key establishment. Shared secrets never come back: they go to `:pqc_key_deriver`, **which answers**.

| Request | Reads | Answer when `:pqc_done` |
|---|---|---|
| `:pqc_mlkem_keygen` | | from `:pqc_kem`: `data` the encapsulation key (1,568); `key_id` the decapsulation key |
| `:pqc_mlkem_encaps` | `data`: the other side's encapsulation key | from `:pqc_key_deriver`: `data` the ciphertext (1,568); `key_id` the shared secret, in `:pqc_key_deriver` |
| `:pqc_mlkem_decaps` | `key_id`: a decapsulation key; `data`: the ciphertext | from `:pqc_key_deriver`: `key_id` the shared secret there |
| `:pqc_forget_key` | `key_id` | |

Other answers (from `:pqc_kem`): `:pqc_unknown_key`, `:pqc_bad_key_length`, `:pqc_bad_ciphertext_length`,
`:pqc_mlkem_bad_encapsulation_key` (FIPS 203 §7.2), `:pqc_mlkem_bad_decapsulation_key` (§7.3), `:pqc_unknown_operation`.
A wrong ciphertext is not refused: it gives a secret nobody else has (implicit rejection), and the two sides' first
sealed message fails to open.

### 7.2 `:pqc_key_deriver`

Keeps secrets under handles and derives from them. `x` is 384 or 512.

| Request | Reads | Answer when `:pqc_done` |
|---|---|---|
| `:pqc_hkdf_extract_shax` | `key_id`: keying material; `data`: salt (may be empty) | `key_id`: the PRK |
| `:pqc_hkdf_expand_shax` | `key_id`: a PRK of that hash; `info`: context; `length`: bytes wanted, 32 or more | `key_id`: the output, kept as keying material |
| `:pqc_derive_cipher_key_shax` | `key_id`: a PRK of that hash; `info`: context | `key_id`: a 32-byte AES-256 key, **in `:pqc_cipher`** |
| `:pqc_derive_mac_key_shax` | `key_id`: a PRK of that hash; `info`: context | `key_id`: a MAC key of 48 (SHA-384) or 64 (SHA-512) bytes |
| `:pqc_hmac_shax` | `key_id`: a MAC key of that hash; `data`: the message | `data`: the tag (48 or 64 bytes) |
| `:pqc_hmac_verify_shax` | `key_id`: a MAC key of that hash; `data`: the message; `info`: the tag | `:pqc_done` or `:pqc_hmac_tag_mismatch` |
| `:pqc_forget_key` | `key_id` | |

Other answers: `:pqc_unknown_key`, `:pqc_wrong_key_purpose` (below), `:pqc_bad_key_length` (a PRK or a MAC key made
with the other hash), `:pqc_length_out_of_range` (an expand of fewer than 32 bytes), `:pqc_hkdf_output_too_long` (over
255 blocks, RFC 5869), `:pqc_unknown_operation`. A refusal answers `key_id` 0 and keeps nothing.

**Every secret is kept for one purpose**, the one it was made for, and a request that names a secret of another
purpose is answered `:pqc_wrong_key_purpose`. A program names a secret by its handle and cannot set or change its
purpose.

| Purpose | Made by | Taken by |
|---|---|---|
| keying material | `:pqc_mlkem_encaps`, `:pqc_mlkem_decaps` (the shared secret); `:pqc_hkdf_expand_shax` | `:pqc_hkdf_extract_shax` |
| a PRK | `:pqc_hkdf_extract_shax` | `:pqc_hkdf_expand_shax`, `:pqc_derive_cipher_key_shax`, `:pqc_derive_mac_key_shax` |
| a MAC key | `:pqc_derive_mac_key_shax` | `:pqc_hmac_shax`, `:pqc_hmac_verify_shax` |
| a cipher key (in `:pqc_cipher`, §8) | `:pqc_derive_cipher_key_shax` | `:pqc_aes256_gcm_seal`, `:pqc_aes256_gcm_open` |

`:pqc_forget_key` takes any of them. So a tag is only ever made or checked with a MAC key, a MAC key is derived from a
PRK as a cipher key is, and nothing is derived from a MAC key.

The reason: a tag is computed from a secret and given to the program, and HKDF is made of HMAC. HKDF-Expand(PRK, info,
n) begins with HMAC(PRK, info ‖ 0x01), so a tag made with a PRK over info ‖ 0x01 would be the cipher key derived from
that PRK and info. No request computes HMAC with a key-derivation key over bytes the program chose and answers with
the result. An expanded output is keying material, not a PRK, so that it is never the key of an HMAC: it may have the
bytes of a MAC key (the same PRK and info), and tags of that MAC key must say nothing about what is derived from it.
An expand gives at least 32 bytes because HKDF-Expand does not bind the length: a shorter output is the beginning of a
longer one, and a short one could be guessed, byte by byte, from the tags of a MAC key derived from it.

The derivations are RFC 5869's and nothing more, so the other side derives the same keys with any HKDF: a cipher key is
HKDF-Expand(PRK, info, 32), a MAC key HKDF-Expand(PRK, info, 48 or 64). Give each key derived from one PRK an `info`
of its own (RFC 5869 §3.2); the rules above keep secrets in the extension even when a program does not.

---

## 8. `:pqc_cipher`

AES-256-GCM under keys it keeps. Every key arrives from `:pqc_key_deriver` (§7.2). **The actor chooses every nonce.**

| Request | Reads | Answer when `:pqc_done` |
|---|---|---|
| `:pqc_aes256_gcm_seal` | `key_id`; `info`: additional data; `data`: plaintext; `nonce`: must be empty | `data`: ciphertext ‖ tag (16); `nonce`: the 12-byte nonce, which must go with the message |
| `:pqc_aes256_gcm_open` | `key_id`; `info`; `nonce`: the 12 bytes; `data`: ciphertext ‖ tag | `data`: the plaintext |
| `:pqc_forget_key` | `key_id` | |

Other answers: `:pqc_unknown_key`, `:pqc_bad_nonce_length`, `:pqc_seal_takes_no_nonce`, `:pqc_gcm_key_used_up`
(after 4,294,967,295 messages), `:pqc_data_too_short`, `:pqc_gcm_message_too_long`, `:pqc_gcm_tag_mismatch`,
`:pqc_unknown_operation`. A message that fails to open is not decrypted at all.

**Nonces.** 8 random bytes drawn when the key arrives, then a 4-byte count from 0 (SP 800-38D §8.2.1). A program
should give each direction of a conversation its own key (derived with a different `info`).

---

## 9. `:pqc_signer`

ML-DSA-87, pure (not pre-hashed), with a FIPS 204 context string. On hosts its key pairs are kept in the key store
(kind 2); on the boards in its own memory.

| Request | Reads | Answer when `:pqc_done` |
|---|---|---|
| `:pqc_mldsa_keygen` | | `data`: the public key (2,592); `key_id`: the private key |
| `:pqc_mldsa_sign` | `key_id`; `data`: the message; `info`: the context (at most 255 bytes) | `data`: the signature (4,627) |
| `:pqc_mldsa_verify` | `key`: the public key; `info`: the context; `data`: signature ‖ message | `:pqc_mldsa_valid` or `:pqc_mldsa_invalid` |
| `:pqc_forget_key` | `key_id` | |

Signing is hedged: two signatures of one message differ, and both verify. Other answers: `:pqc_unknown_key`,
`:pqc_bad_key_length`, `:pqc_data_too_short`, `:pqc_mldsa_context_too_long` (sign only; a verify with such a context
answers `:pqc_mldsa_invalid`), `:pqc_unknown_operation`, §5.4.

---

## 10. HSS/LMS verification

Verification only, as a buffer function (`lib/sig/pqc_lms.silica`), for a hardware maker who signs its own firmware.
There is no actor. Every SHA-256/256 and SHA-256/192 parameter set, one to eight levels. Nothing in the extension
signs with LMS.

---

## 11. `:pqc_session`

PQNoise handshakes and the sessions they make.

### 11.1 Protocols

`Noise_pqKK_MLKEM1024_AESGCM_SHA512` (both sides know each other's long-term key) and
`Noise_pqIK_MLKEM1024_AESGCM_SHA512` (only the responder's is known; the initiator's travels, encrypted, in message
1), exactly as PQNoise defines them, with Noise's AESGCM and SHA512 and PRP-SEEC with AES-256 for the random bytes.
partner-protocol.md, "The handshake as built", gives every token and decision.

### 11.2 Identities

An **identity** is a long-term ML-KEM-1024 key pair and a SEEC key, made here, kept here and in the key store (kind
1), named by a handle. It survives the program on hosts. It cannot be loaded or read.

### 11.3 Requests

| Request | Reads | Answer when `:pqc_done` |
|---|---|---|
| `:pqc_session_new_identity` | | **from the key store**, once durable: `data` the encapsulation key (1,568); `key_id` the identity |
| `:pqc_session_identity` | `key_id`: an identity | `data`: its encapsulation key; `key_id`: the same |
| `:pqc_session_check_peer_key` | `key`: an encapsulation key | `:pqc_done`, `:pqc_mlkem_bad_encapsulation_key` or `:pqc_bad_key_length` |
| `:pqc_handshake_start_kk`, `:pqc_handshake_start_ik` | `key_id`: own identity; `key`: responder's key; `info`: prologue; `data`: payload of message 1 | `data`: message 1; `key_id`: the handshake |
| `:pqc_handshake_accept_kk`, `:pqc_handshake_accept_ik` | `key_id`: own identity; `info`: prologue; `data`: message 1; `key` (kk only): initiator's key | `data`: payload of message 1; `key_id`: the handshake; `key` (ik): the key message 1 carried |
| `:pqc_handshake_answer` | `key_id`: the handshake; `data`: payload of message 2 | `data`: message 2; `info`: handshake hash; `key_id`: now the session |
| `:pqc_handshake_finish` | `key_id`: the handshake; `data`: message 2 | `data`: payload of message 2; `info`: handshake hash; `key_id`: now the session. A message 2 that does not open leaves the handshake as it was (§11.5) |
| `:pqc_session_seal` | `key_id`: a session; `data`: plaintext (at most 65,519) | `data`: the transport message (ciphertext ‖ tag) |
| `:pqc_session_open` | `key_id`: a session; `data`: a transport message | `data`: the plaintext |
| `:pqc_forget_key` | `key_id`: an identity, handshake or session | for an identity, **from the key store** once erased |
| `:pqc_session_decaps` | **the extension's own actors only** (`nonce`: the group's token; a program is answered `:pqc_unknown_operation`). `key_id`: an identity; `data`: an ML-KEM-1024 ciphertext | **from `:pqc_key_deriver`**: `key_id`: the shared secret's handle there (keying material, §8). `:pqc_partner` answers a challenge with it (§12.5.2) |

### 11.4 Authentication

The initiator knows the responder when `:pqc_handshake_finish` answers `:pqc_done`. The responder knows the initiator
only when `:pqc_session_open` first answers `:pqc_done`. Until then every answer to the responder that would be
`:pqc_done` is **`:pqc_done_initiator_unauthenticated`**: the work is done, but the responder must not act on the
payload of message 1, treat a pqIK key as the peer's, or send anything meant only for that peer.

### 11.5 Other answers

| Answer | Meaning |
|---|---|
| `:pqc_unknown_key` | nothing under `key_id` |
| `:pqc_noise_out_of_turn` | `key_id` names something this request does not work on |
| `:pqc_bad_key_length` | a peer key is not 1,568 bytes |
| `:pqc_noise_bad_message_length` | a handshake message shorter than any of its kind |
| `:pqc_noise_message_too_long` | over Noise's 65,535 bytes |
| `:pqc_data_too_short` | a transport message shorter than a tag |
| `:pqc_gcm_tag_mismatch` | not a message the peer made for this point: altered, replayed, out of order, or a different key, prologue or pattern |
| `:pqc_mlkem_bad_encapsulation_key`, `:pqc_mlkem_bad_decapsulation_key` | a key fails FIPS 203's check |
| `:pqc_noise_session_used_up` | a direction's key has done 2^32 messages: start a new session |
| §4.4, §5.4 | not ready; store answers |

A responder's handshake that answers `:pqc_gcm_tag_mismatch` or an ML-KEM answer (to accept or to
`:pqc_handshake_answer`) is over and its handle forgotten. An initiator's handshake is not ended by a message 2 that
does not open: `:pqc_handshake_finish` answers `:pqc_gcm_tag_mismatch` and the handle names the handshake as it was,
so that the responder's own message 2 is still read after one that someone else sent (message 2 is read in a copy;
the copy is cleared). A program that gives up forgets the handshake. After any other refusal a handle names what it
named before. A transport message that fails to open does not end its session:
the message that is due still opens.

### 11.6 Limits and ending

Messages open only in the order sealed. There is no limit on how much is held: about 3.2 KB per identity, 8 KB per
handshake, 152 bytes per session, and a request costs time in proportion to what is held. A program limits its own
connections and must `:pqc_forget_key` a session or handshake on every path that ends it. Forgetting twice is
harmless. On a board, memory is the limit long before a count is: a message is held as its string, its buffer and
the copy in the answer, and the whole table is copied when a request ends (docs/boards.md).

---

## 12. `:pqc_partner`

A device's side of the partner protocol (partner-protocol.md, "The partner protocol as built"): frames for a link,
sessions with peers by fingerprint, enrollment, and the controller's commands. Hosts only. Optional: a program that
decides trust itself uses §11 alone.

### 12.1 Names

A device is named by its **fingerprint**: SHA-384 of its ML-KEM-1024 encapsulation key (48 bytes).

### 12.2 Requests from the device's program

| Request | Reads | Answer when `:pqc_done` |
|---|---|---|
| `:pqc_partner_setup` | `key_id`: the identity in `:pqc_session`; `info`: the manifest (at most 2,048 bytes) | `data`: the device's fingerprint. Kept (kind 3) |
| `:pqc_partner_expect_controller` | `key`: the fingerprint of the controller the program expects (48 bytes), or empty to take the arming back | enrollment is **armed** for that fingerprint: an offer from it is held, and becomes the pin only when that controller confirms it in a session (§12.8). Arming again, or taking the arming back, drops an offer that is held. Refused `:pqc_partner_enrolled` when the device has a pin, `:pqc_bad_key_length` for a key that is neither 48 bytes nor empty |
| `:pqc_partner_listen` | the answer route | from then on messages and events go to that route |
| `:pqc_partner_send` | `key`: a peer's fingerprint; `data`: the message (at most 65,518) | once the frame is with the link, after a handshake if one was needed |
| `:pqc_partner_call` | `key`: a device's encapsulation key; `info`: a token (§12.7); `data`: the message | as send, as a temporary peer (pqIK): the device is hailed first, and message 1 is made with its watchword (§12.5.4) |
| `:pqc_partner_end` | `key`: a fingerprint | the session and any handshake with that peer are forgotten; what waited for it is answered `:pqc_partner_ended` |
| `:pqc_partner_status` | | `data`: own fingerprint; `key`: the controller's; `length`: the epoch; `info`: the listed fingerprints |

A message may be sent to the controller's fingerprint, a listed peer's, or a temporary peer's that has a session.
A controller whose offer is held and not yet confirmed (§12.8) is not the controller: a message to it is refused
(`:pqc_partner_not_trusted`), and `:pqc_partner_status` names no controller.

### 12.3 What the listener is sent

| Op | Fields |
|---|---|
| `:pqc_partner_received` | `key`: the sender; `data`: the message; `length`: the sender's permissions; `answer`: `:pqc_done` (controller or listed) or `:pqc_partner_temporary` |
| `:pqc_partner_event` | `answer`: `:pqc_partner_enrolled` (`key`: the controller; it confirmed the offer the device held, and the pin is kept: §12.8), `:pqc_partner_enrollment_rejected` (`key`: the fingerprint the program expected; what that controller confirmed is not the offer the device held: nothing is kept, and the device is no longer armed: §12.8), `:pqc_partner_obeyed` (`length`: the command), `:pqc_partner_wiped` (the wipe is complete: the key store has erased the identity; when it has not, `answer` is the key store's own, such as `:pqc_key_store_not_erased`, in its place: §12.8), `:pqc_partner_no_session` (`key`: a peer that did not answer, inside the session, when asked whether it still has it: the session **is ended**. A refusal alone never causes this event: §12.5.3) |

### 12.4 The link

The link is the program's or the platform pack's actor, and carries whole frames (§12.6).

| Message | Direction | Fields |
|---|---|---|
| `:pqc_link_attach` | link → partner | `reply`: the link |
| `:pqc_link_frame` | link → partner | `data`: a frame received; `key_id`: the number of the connection it came on, for a link that keeps several (0: the link names none) |
| `:pqc_link_down` | link → partner | `key`: a fingerprint it can no longer reach; its session ends (a frame lost on the way would leave the two sides' counters apart), and so does a handshake the device began with it; what waited is answered `:pqc_partner_link_down`. A handshake that peer began and has not confirmed stays (it is answered on the connection it came on) |
| `:pqc_link_send` | partner → link | `data`: a frame; `key`: the fingerprint it is for (empty: an enrollment offer, for whoever the link reaches: the other end of a cable, or §12.4.1); `key_id`: the connection of the frame this one answers, or 0 |
| `:pqc_link_bound` | partner → link | `key`: a fingerprint; `key_id`: a connection. That peer finished a handshake and was authenticated by a frame that came on that connection. Sent only when the link named a connection |

**Connections.** A link with one cable gives no connection number, and nothing below concerns it: `key_id` is 0
both ways and `:pqc_link_bound` is never sent. A link whose connections anyone can open (§12.4.1) cannot check a
fingerprint; only the partner can, by finishing a handshake. So such a link names the connection of every frame, and
the partner does two things with the number, which it keeps while it works on the frame and through every request
it makes of another actor on the way:

- every frame it sends in answer goes back with it, so that the answer returns on the connection the frame came on.
  What the partner sends for its program, or on a tick, has 0, and the link sends it by fingerprint;
- when a handshake is finished and the peer authenticated (the initiator has read message 2; the responder has
  opened the confirmation), it tells the link that the connection is that peer's (`:pqc_link_bound`). Nothing else
  tells a link who is on a connection, and no frame's header does.

### 12.4.1 The TCP link (hosts)

`lib/links/dangerous_pqc_tcp_link.silica` is a link for macOS and Linux. It carries each frame behind a 4-byte
big-endian length over Silica's `(:tcp)` carrier. It is not part of the package's supervision tree: the program starts
it once the extension is ready. It is a dangerous module, so the program spawns its behavior rather than calling it:

```silica
spawn_registered({ attached: false, conns: none, next: 1, waits: nobody, clock: 0, ticking: false, mark: 0 },
                 dangerous_pqc_tcp_link@serve, :pqc_tcp_link, stack_policy(0, :keep_last_message),
                 state_policy(:keep_state_area))
```

where `mark: 0` means that the link has not drawn its mark yet (below), `none` is an empty
`List[{ n: int64, fp: string, ref: actor_ref, up: boolean, dialed: boolean, stage: int64, born: int64 }, mem(normal)]`
and `nobody` an empty list of the message record. Requests to `:pqc_tcp_link` (answers go to `reply_to`, or `reply`):

| Request | Fields | Answer |
|---|---|---|
| `:pqc_tcp_listen` | `data`: `"listen:<port>"` (127.0.0.1; port 0: any free one), `"listen:any:<port>"`, `"listen:<ipv4>:<port>"` | `:pqc_done`, `info` `"port:<n>"`; or `:pqc_tcp_unavailable` |
| `:pqc_tcp_connect` | `data`: `"<ipv4>:<port>:<timeout ms>"` | `:pqc_done`, `info` the peer, `key_id` the connection's number; or `:pqc_tcp_unreachable` |
| `:pqc_tcp_close` | `key_id`: a connection's number | `:pqc_done`; :pqc_partner is told the peer it was bound to is down |

On its first request the link attaches itself to `:pqc_partner`.

**The link works by connection.** The content of a frame is protected from end to end by the partner protocol, so
the link adds no cryptography; its work is to keep peers reachable. As protocols with one session to a connection
do, it treats a connection as nobody until a handshake is finished on it: the partner then says whose it is
(`:pqc_link_bound`, §12.4), and from then on the connection is **bound** to that fingerprint. What is for that peer
goes to its bound connection and to no other. A connection that is not bound **speaks for** a fingerprint (the
sender of the first frame taken from it), which proves nothing and reserves nothing.

1. A frame that is not well formed is dropped: it is not given to the partner and nothing is kept of it. Well
   formed is §12.6's frame: at least the 62-byte header, version 1, a type from 1 to 11, and a body exactly as long as
   the header says. The connection stays. (A 4-byte length beyond the largest frame breaks the stream; that
   connection is closed.)
2. A connection speaks for one fingerprint: the one it is bound to, or, until it is bound, the sender of the first
   frame taken from it. A frame on it from another sender is dropped. Any number of connections may speak for the
   same fingerprint, beside the one bound to it: none stands in another's way.
3. Every frame taken goes to the partner with the number of its connection, and what the partner answers goes back
   on that connection and nowhere else.
4. A transport frame (type 3) is taken only from a bound connection, or from one that has been sent a message 2
   (which may have a confirmation to send). So a connection that has finished no handshake puts handshake frames
   before the partner and nothing else.
5. **Time.** An accepted connection that is not bound 30 seconds after it was accepted is closed, whatever it has
   sent. (The link counts seconds with `send_after`, as the partner does, and only while it keeps such a
   connection.)
6. **Room.** The link keeps at most 32 accepted connections. When one more is accepted, the connection that was
   accepted first among those that are not bound is closed to make room; when all 32 are bound, the new one is
   closed. Connections the program dials are not counted and have no time: the program opened them and closes them.
7. A peer has one bound connection. When a handshake with it is finished on another connection, that one is bound
   and the earlier one no longer is (if it was accepted, rule 5 begins again for it).

*Why the first is closed, and the newcomer not refused.* A link that refuses when it is full can be kept full: 32
silent connections shut every peer out until their time is up, and whoever reopens them at that moment shuts the
peers out for good. Closing the one accepted first always lets the newcomer in. A peer needs its place only for as
long as its handshake takes (well under a second on a host) and loses it only if 32 more connections are accepted in
that time. A bound connection is never closed for room, and each peer has one, so authenticated peers cannot be
pushed out by connections that are not.

**Where a frame goes.**

- A transport frame (type 3) goes to the connection bound to its fingerprint, and to no other. With none it is
  dropped and the partner told `:pqc_link_down`.
- A handshake frame that answers a frame (a challenge, a watchword, a refusal, message 1, message 2, the answer to
  an enrollment offer) goes to the connection that frame came on. If that connection is gone, it is dropped and
  nothing is said: nothing was proved on it.
- A handshake frame that answers nothing (the device begins: a call or a hail, types 8 and 10, when the program
  sends to a peer, and again every second) goes to the connection bound to its fingerprint. With none, it goes to
  a connection the program dialed, and never to one it accepted: to the newest dialed connection that speaks for
  the fingerprint or, when none does, to the newest dialed connection that has not spoken yet, so a program dials
  a peer and then speaks to it. With no such connection it is dropped and the partner told `:pqc_link_down`,
  whatever accepted connections speak for the fingerprint: anyone can open one and speak for it.
- A frame for an empty fingerprint (an enrollment offer) goes to the newest dialed connection.

The partner is told `:pqc_link_down` for a fingerprint when the connection bound to it ends. A connection that is not
bound takes no peer down with it.

**What the device begins, and where.** So a device begins a handshake with a peer only over a connection its program
dialed (or one already bound to the peer). Over a connection the peer opened, the peer begins: its call arrives on
that connection and is answered there, and once its handshake is finished the connection is bound and carries what
either side sends. One thing is given up: a device cannot begin a handshake with a peer that has opened a connection
to it and says nothing, when its program has dialed none to that peer. The program's request is then answered
`:pqc_partner_link_down` at once, as it is with no connection at all, and nothing is left waiting. The program dials
the peer and sends again, or sends again once the peer has begun.

**Two peers that begin at once.** Each one's call goes out on the connection its own program dialed, and each answers
the other's on the connection it came on, so each handshake stays on one connection. The partner with the lower
fingerprint drops the other's message 1 (§12.5), so the handshake the lower one began is the one that is finished, on
the connection the lower one dialed: both links bind that connection, the session is on it, and the other connection
carries nothing more. When only one of the two has dialed, the other's call has nowhere to go: its program is answered
`:pqc_partner_link_down`, its own handshake is forgotten with that, and the handshake of the one that dialed is
finished: `:pqc_link_down` does not end a handshake the peer began (§12.4), whatever moment it comes at, so the
peer's confirmation opens. The program that was answered sends again, in that session.

**What an unauthenticated connection can and cannot do.** The carrier is plain TCP: anyone who can reach a listening
port can connect and send frames. Without the secret key of a peer the device trusts (or a token of its controller,
as a temporary peer) they finish no handshake, and their connection is never bound.

| It cannot | Because |
|---|---|
| receive a session's frames | transport frames go only to the bound connection |
| put a frame before the partner in a session's place, or make the partner begin a handshake with a peer by a transport frame in its name | rule 4 |
| keep a peer out by speaking for its fingerprint first, whether the peer is connected or not | rule 2: speaking for a fingerprint reserves nothing, and the peer's handshake is answered on the peer's own connection (rule 3) |
| end a peer's session by leaving | only the end of a bound connection is reported |
| receive an enrollment offer, or the first frame for a peer the program has just dialed | those go only to dialed connections |
| be sent the calls and hails the device makes to a peer, by speaking for that peer's fingerprint: learn from the device that it is calling that peer, when, and the session number, and so time false challenges or watchwords (§12.5.1) | what the device begins goes only to a bound connection or to one its program dialed |
| hold one of the 32 places for more than 30 seconds, or at all once 32 others have come | rules 5 and 6; a connection's actor ends with it |

| It can | What that costs |
|---|---|
| send handshake frames under any fingerprint | they are answered on its own connection, as the protocol says: a call from a listed fingerprint is answered with a challenge the partner already holds (at most 4 a second); a message 1 without the tag of that challenge costs one HMAC; a hail is answered with the watchword; a pqIK message 1 that carries the watchword and was not taken before costs one decapsulation, one at a time, and a recorded one nothing (§12.5.4). None of them ends, replaces or delays a session or a handshake (§12.5.1) |
| connect faster than a peer's handshake takes, 32 times over, for as long as it keeps that up | new peers are kept out while it lasts; bound peers are not touched. Limiting connections by address is a firewall's work |
| send an enrollment offer to a device that has no controller yet | the device refuses it (1), and nothing changes, unless its program armed enrollment for the fingerprint the offer comes under (§12.8). While a device is armed, someone who has the expected controller's public encapsulation key can send an offer under its fingerprint with an ML-DSA-87 key and an epoch of their own: the device holds it and believes none of it, and the controller's confirmation, inside a session, rejects it (§12.8, "What the fingerprints cover"). What that costs is the enrollment: the program arms again |
| reset its connection | the connection's carrier ends with `(:explicit, :link_lost)`: see the failure reporter, below |

Someone **on the path** between two peers, who can hold a peer's frames back and send them on a connection of their
own, can have that connection bound in the peer's place. They read nothing and gain nothing over dropping the frames,
which they could already do. They also see every frame's header, which is not encrypted: who calls whom, when, and
the session number. The link hides that from someone who only connects to a port, not from someone on the path.

A dialed connection is trusted for one thing more than an accepted one: with no bound connection, the frames the
device begins a handshake with go to the dialed connection that speaks for the fingerprint, or to one that has not
spoken. Whoever is at the address the program dialed is sent them, and learns that the device is calling that peer;
no session traffic follows until the handshake is finished there. When a program has dialed several peers that have
not spoken yet, its first call goes to the newest of them, whoever it is for; the call goes again a second later,
to the right connection once the other has answered (an answer is under the answerer's own fingerprint). A program
that dials a peer and sends to it before it dials the next avoids this.

**For the program.** A controller that dials a device should send its first command (which begins the handshake)
within 30 seconds of connecting: the device closes an accepted connection that is not bound by then, and the next
command is answered `:pqc_partner_link_down` until the controller dials again. A program that wants to begin with a
peer dials it; a peer that only wants to be called keeps a bound connection. With neither a dialed connection nor
a bound one, a message for the peer is answered `:pqc_partner_link_down`, whether or not the peer has opened a
connection of its own.

**Who may send the link what.** The program sends the link `:pqc_tcp_listen`, `:pqc_tcp_connect` and
`:pqc_tcp_close`, and starts it with `mark: 0`. Everything else the link takes is not the program's to send:

- What the link's own actors tell it (a connection is up, a frame came, a connection ended, a listener is bound or
  failed, a connection was accepted) and its own tick are taken only with the link's **mark**, a number the link
  draws from the system's random source at its first message and gives only to the actors it starts. Another
  actor's `:pqc_tcp_frame`, `:pqc_tcp_down`, `:pqc_tcp_accepted` or `:pqc_tcp_tick` is dropped. A tick also carries
  the count it was asked for at, and only that one is acted on, so there is one tick a second whatever is sent.
- `:pqc_link_send` and `:pqc_link_bound` come from `:pqc_partner`, and `:pqc_link_frame`, `:pqc_link_down` and
  `:pqc_link_attach` go to it. The link and the partner share no secret (the link is the program's module, outside
  the group that has the token), so neither can tell the other from another actor of the program: **no actor of
  the program may send these** (developer-responsibilities.md, section 7).

**The failure reporter.** The link's carriers and per-connection actors are not supervised, so the program's failure
reporter hears of their ends. It must drop them, and not take them for failures of the program: `:normal` (a
connection closed by either side, and a connection's actor), `(:explicit, :link_lost)` (a connection reset or
broken, which anyone who can reach a port can cause), and `(:explicit, :link_timeout)` and
`(:explicit, :link_unavailable)` (a dial that failed, which the link also answers with `:pqc_tcp_unreachable`).
A program that ends on such a report can be stopped by anyone who can reach its port.

Tested by `tests/tcp_link_kat`: a controller and two devices, three programs over 127.0.0.1, and connections of the
test's own that speak for a peer's fingerprint (while the peer is connected, and first, while it is away, and while
the device calls and hails that peer), send a transport frame, send a short frame, wait for an enrollment offer, fill the link, stay without a handshake, and
reset; a temporary peer of the test's own, whose handshake binds its connection; a peer that has only opened a
connection, which the device cannot call; and two devices that dial each other and begin at once.

### 12.5 Sessions

- pqKK with the controller and with listed peers; pqIK for temporary peers. The prologue of every handshake is
  `"PQC_encrypt partner v1" ‖ initiator fingerprint (48) ‖ responder fingerprint (48) ‖ session number (8)`, and
  for pqIK then `‖ the responder's watchword (8)` (§12.5.4).
- **A pqKK handshake begins with a call** (§12.5.2): the responder reads message 1 only when it carries a tag that
  the holder of the initiator's long-term key alone can make. PQNoise's two messages are as published; the call, the
  challenge and the tag are a layer before them.
- **One session per peer.** A device begins a handshake with a peer only when it holds nothing with that peer.
  When two devices begin at once, the handshake begun by the lower fingerprint (byte by byte) goes on: the lower
  device drops the other's message 1, and the higher keeps its own handshake until the lower's is confirmed.
- **Message 1 from a fingerprint that is neither the controller's nor listed** is refused before any work
  (refusal 1), and so is its call. A listed peer's handshakes are read side by side, at most one for each peer. A
  **pqIK** message 1 cannot be checked before it is read (the device does not know the caller's key), so one is read
  at a time, and another meanwhile is refused (refusal 2); the caller hails again every second and sends its
  message 1 again when it is answered. A pqIK message 1 is read only when it carries the device's watchword and
  the device has not taken it before (§12.5.4). A temporary peer has at most 2 handshakes that wait for their
  confirmation, side by side; a third is refused (2).
- **Confirmation.** The initiator sends an empty message on channel 3 as soon as its handshake is finished. The
  responder delivers and obeys nothing from a session, and sends nothing waiting for it, until that opens.
- **What a message waits for.** A message for a peer with no session waits while a handshake is under way that the
  device began, or that a listed peer began (it is held only once its tag was checked: §12.5.2). It does not wait
  for a temporary peer's handshake, which proves nothing until it is confirmed, and which anyone who has the
  device's watchword can make it hold for a moment under any fingerprint: the device begins its own handshake as
  if that one were not there. When a handshake a peer began ends without a session (it failed, or its time is up),
  what waited for it goes in a handshake of the device's own, or is answered.
- A session ends on `:pqc_partner_end`, `:pqc_link_down`, `rekey`, `revoke`, a trust list without the peer,
  `new_controller` (the old controller's, every listed peer's and every temporary peer's the device took: §12.8),
  `wipe`, a temporary peer's token passing (§12.7), a restart of the device or of `:pqc_session` alone (§2.3), when a
  new handshake with the same peer is finished and authenticated (§12.5.1), or when the peer does not answer a
  probe inside it (§12.5.3). On nothing else.

### 12.5.1 What a frame can do

Whoever can reach a link can send any frame under any fingerprint, and can have seen every frame and session
number. So a frame is believed only when it opens in a session, finishes a handshake, or carries the tag of a
challenge, with that peer.

| Frame, under a peer's fingerprint | What the device does |
|---|---|
| a call (type 8) | sends the challenge it holds for that fingerprint (made once, with one encapsulation, when the fingerprint first calls, and again only after a message 1 with its tag has used it): nothing is read or replaced (§12.5.2) |
| a challenge (type 9), while it waits for message 2 of a handshake it began with that peer | answers it: one decapsulation, one tag, message 1 sent again. At most 4 between two of its own calls. Otherwise dropped |
| message 1 (type 1) with no tag, a wrong tag, or the tag of a challenge already used | drops it, after one HMAC and before any ML-KEM work. Nothing waits for it and nothing gives way to it |
| message 1 with the tag, while it has a session or a handshake of its own with that peer | reads and answers it as a handshake **beside** what it has, which stays as it was and goes on carrying messages. The new session takes the old one's place only when its **confirmation** opens in it (§11). At most one such handshake is held for a peer: the peer's later message 1 takes the place of its earlier one |
| message 1 that repeats the session number of something held with that peer (a recording) | drops it |
| message 2 (type 2) that does not open in the handshake it names | drops it; the handshake stays as it was in `:pqc_session` (§11.5), and the peer's own message 2 is read when it comes |
| a transport message that does not open in the session it names (altered, sent again, out of order, forged) | drops it. `:pqc_session` moves no counter for a message that does not open (§11), so the message that is due still opens |
| a transport message that names no session of that peer, while something is held with the peer | drops it |
| a transport message from a peer it holds nothing with (the device was started again, or ended the session) | if it may talk to that peer (the controller, a listed peer), begins a handshake with it, whose session takes the old one's place at the peer once finished. Otherwise answers refusal 4. (The TCP link gives the partner a transport frame only from a connection that is bound, or was sent a message 2: §12.4.1) |
| a refusal with the number of a handshake the device began and has not finished | notes its reason; the handshake goes on (§12.5.3) |
| a refusal 4 with the number of a session | asks the peer inside the session (a probe, §12.5.3). Any other refusal with a session's number: nothing |
| a hail (type 10) | sends its watchword (type 11): nothing is read, kept or replaced (§12.5.4). A device that takes no temporary peers answers refusal 5 |
| a pqIK message 1 (type 7) with another watchword than the device's, or one the device took before (a recording), or one that repeats the session number of something held | drops it, before any work |
| a pqIK message 1 with the watchword, not taken before | reads it (one decapsulation, one at a time) **beside** what is held with that fingerprint, which stays as it was: a session, and at most one other handshake that waits (with two, refusal 2). It takes nothing's place. With a good token (§12.7) it is answered and remembered; its session takes the place of the rest only when its **confirmation** opens |
| a watchword (type 11), while it waits as a temporary peer for message 2 of that device, the first after each of its hails | makes message 1 with it; sends message 1 again if it is the one it used; if it is another, makes message 1 again as a new handshake. Otherwise dropped |

So someone who can put frames on the link and read it, and holds no key, **cannot** end or replace a session, stop
or replace a handshake that is not finished, make a device's messages wait, or make a responder do ML-KEM work for
a listed peer's fingerprint beyond the one encapsulation of its challenge. What is left:

- **Work in proportion to the frames sent.** Each false frame costs what the table says and no more, and nothing
  lasts once the frames stop: one HMAC for a message 1; a decapsulation and a tag, at most 4 a second, for false
  challenges sent to a device that is calling; at most two decapsulations for a false message 2 to a handshake under way; one
  decapsulation, one at a time, for a pqIK message 1 that carries the watchword and is not a recording (a device
  that takes temporary peers reads message 1 from keys it does not know: that is what pqIK is). A flood faster
  than a device can read slows it, as on any protocol.
- **Out-racing a caller.** A caller answers at most 4 challenges between two of its calls, one a second. Someone who,
  for the whole 8 seconds of a handshake, puts 4 false challenges on the link after each call and before the
  responder's own keeps that handshake from being answered. The program is told (`:pqc_partner_no_answer`) and sends
  again.
  The same holds for a temporary peer's call: someone who answers each of its hails with a false watchword before
  the device's own keeps that handshake from being answered.
- **A recorded message 1 does nothing.** A recorded pqKK message 1 carries the tag of a challenge that is used up.
  A recorded pqIK message 1 that the device took is dropped before any work: by the device's memory while its
  watchword is the same, by its watchword afterwards, and after a restart (§12.5.4). It cannot take the place of
  a session or of a handshake, or begin one. Two things are left there, neither of which displaces anything:
  a pqIK message 1 the device **never took** (the link lost it, or the device was busy until the caller gave up)
  is new to the device, and is read once if it is sent while the watchword is still the same: it holds one of
  that fingerprint's two places for at most 12 seconds and is then remembered. And someone who **holds a temporary
  peer's token and public key** (but not its secret key) can make messages 1 of their own under its fingerprint:
  none can be confirmed, but while they keep sending them they hold that fingerprint's two places, so that the
  peer's own message 1 is refused (2), and every 32 of them change the watchword. The controller ends that with
  commands that take the device's epoch past the token's last epoch (§12.7).
- **A session cannot survive a lost frame.** The counters are implicit, so a link that loses a frame must report
  the peer down (`:pqc_link_down`); the TCP link does when the connection bound to the peer ends. Someone who can remove frames from
  the link can stop anything on it.

### 12.5.2 The call: a challenge before message 1 (pqKK)

PQNoise's message 1 can be made by anyone who has the two public keys, and the responder learns who made it only
from the confirmation, after it has done the ML-KEM work and kept a handshake. Without more, someone on the link
could keep the responder busy, put a false handshake in the place of a peer's real one before it is confirmed, and
make messages wait for a confirmation that never comes. So a pqKK handshake has two frames before message 1:

```
initiator                                              responder
  call (type 8, session number, no body)        →
                                                ←      challenge (type 9): ct, 1,568 bytes
  message 1 (type 1): PQNoise message 1 ‖ tag (48)  →
                                                ←      message 2 (type 2), as before
```

- **The challenge** is an ML-KEM-1024 ciphertext `ct` that the responder encapsulated to the caller's long-term key
  (the one its controller listed), with shared secret `ss`. The responder makes one for a fingerprint when it first
  calls, keeps it (the ciphertext, and a handle for the key below), and sends the same one to every call from that
  fingerprint until a message 1 has used it or its time is up: a call costs it nothing but the sending. At most 4
  challenges go to one fingerprint between two ticks of a second. A challenge lasts 16 ticks from the fingerprint's
  first call (§12.5.3), and is also forgotten when the check of a tag under it answers anything but done or
  mismatch (`:pqc_key_deriver` was started again and no longer has its key): the next call has a new one made.
- **The tag.** `K = HKDF-Expand-SHA-384(HKDF-Extract-SHA-384(salt = "PQC_encrypt partner v1 call", ss), info =
  initiator fingerprint ‖ responder fingerprint, 48)`, and `tag = HMAC-SHA-384(K, session number (8) ‖ PQNoise
  message 1)`. Only the holder of the caller's decapsulation key can find `ss`.
- **The responder** checks the tag before anything else is done with message 1, and then forgets the challenge: the
  same message 1, or another under the same challenge, is not taken again, so a recording is worth nothing. A
  message 1 with a good tag was made by the peer, for this responder, after the challenge was made.
- **The initiator** makes message 1 first, sends the call, and sends it again every second until message 2 is read.
  It answers a challenge by decapsulating it with its identity; a challenge that someone else made costs it that and
  a message 1 its peer drops, so it answers at most 4 between two calls. The challenge's session number is not read.
- The secrets stay where secrets are kept: `ss` is made by `:pqc_kem` (responder) or by `:pqc_session` with the
  identity (initiator, `:pqc_session_decaps`), handed to `:pqc_key_deriver`, and used there by handle;
  `:pqc_partner` sees ciphertexts, tags and handles.
- The algorithms are CNSA 2.0's: ML-KEM-1024, HKDF and HMAC with SHA-384. Nothing of PQNoise is changed: its
  messages, prologue and keys are those of §11, and the handshake's own authentication does not rest on the tag.
- pqIK has no call: the responder does not know a temporary peer's key until it has read message 1. It has the
  watchword instead (§12.5.4).

### 12.5.3 Time: handshakes that end by themselves, and the probe

Silica gives an actor no clock, but it has `send_after`. `:pqc_partner` sends itself a tick every second (carrying
the group's token, so that no program can move it) for as long as it holds something that has a time, and counts
them. A limit of n ticks is between n and n + 1 seconds.

| What | Limit | When it passes |
|---|---|---|
| a handshake the device began (its call, or its hail as a temporary peer, goes again every second): message 2 read | 8 | the handshake is forgotten; what waited for it is answered `:pqc_partner_no_answer`, with `length` the reason of a refusal if one came for it (not authenticated: a hint), else 0 |
| a handshake a peer began: its confirmation | 12 | the handshake is forgotten; messages that waited for it begin a handshake of the device's own (a peer it may call), or are answered `:pqc_partner_no_answer` |
| a probe: its answer | 4 | the session is ended and the listener told `:pqc_partner_no_session` |
| a challenge kept for a caller (§12.5.2), used or not, made or still being made | 16 | it is forgotten, with its key in `:pqc_key_deriver`; a caller still calling is sent a new one |

**Refusals end nothing.** A refusal is not authenticated, so one that names a handshake the device began is only
noted, and the handshake goes on to its limit: a peer that truly refused costs the program 8 seconds, and a false
refusal costs it nothing.

**The probe.** A refusal 4 ("no such session") that names a session may be true: the peer was started again. It may
also be anyone's. So the device asks the peer inside the session: it seals an empty message on channel 4, and a peer
that has the session answers on channel 5. An answer opens only if the peer made it, and then nothing more happens:
the program hears nothing of a false refusal. If no answer opens within the limit, the peer does not have the
session (or is gone): the device **ends the session** and tells the listener. It is ended, not left, because every
message sent in it afterwards would be sealed, answered `:pqc_done` and read by nobody; ended, the next message to
a peer the device may call begins a new handshake, and a program that is the peer's temporary peer calls again.
Nobody who can only add frames to the link can cause it, since only silence does. One probe is out at a time for
a session, and at most one is sent a second, whatever the number of refusals.

### 12.5.4 The watchword: a recorded message 1 (pqIK)

PQNoise reads a recorded message 1 again, payload included (partner-protocol.md, "What protects each payload"),
and a token is good until an epoch passes it (§12.7). So without more, every message 1 a temporary peer ever sent
to a device would be read, and its token found good, whenever anyone sent it again. Before 2026-12-19 such a
recording took the place of that peer's handshake that was waiting for its confirmation.

```
temporary peer                                         device
  hail (type 10, session number, no body)       →
                                                ←      watchword (type 11): 8 bytes
  message 1 (type 7): watchword (8) ‖ PQNoise pqIK message 1  →
                                                ←      message 2 (type 2), as before
```

- **The watchword** is a random number below 2^62 that the device draws when it starts, and tells to whoever hails
  it. It is not secret. Answering a hail costs the device a frame of 70 bytes, and it keeps nothing for it.
- **Where it goes.** In front of PQNoise's message 1 in the frame, and at the end of the handshake's **prologue**
  (§12.5), which is PQNoise's place for what both sides must agree on: pqIK is as published, and so is its message.
- **The device reads a pqIK message 1 only when** the frame's watchword is its own now, **and** it has not taken
  that message before. A frame with another watchword is dropped unread. A recording whose frame was given the
  watchword of now does not open (its prologue has the old one): that costs one decapsulation, as any false
  message 1 does, and nothing is held for it.
- **What it remembers.** For the watchword of now, the fingerprint and session number (56 bytes) of each message 1
  whose token was good, 32 at most. Such a message is dropped before any work when it comes again. When 32 are
  remembered, the device draws a new watchword and empties the memory: all 32, and everything before them, are then
  dropped by their watchword. A caller whose message 1 was on its way hails again (a second later) and makes it
  again.
- **After a restart** the device draws another watchword. Nothing has to be kept in a store.
- **Nothing gives way.** A temporary peer's message 1 never takes the place of anything, whatever its token: it is
  held beside that fingerprint's session and beside one other handshake that waits (a third is refused, 2), and
  becomes the session when its confirmation opens, which only the holder of that peer's key can make. The others
  are forgotten then, or when their 12 seconds pass.
- **The caller** hails first and again every second, makes message 1 when a watchword comes, and takes one
  watchword after each hail (the first): the same again sends message 1 again; another makes message 1 again, as a
  new handshake under a new session number.

**Why this, and not a memory alone.** Remembering every message 1 read (by hash, or by its ephemeral key) cannot be
both bounded and sound: what is remembered would have to last as long as the token, which no clock ends. A memory
that makes room lets in again what it forgot, and that pushes out what it holds: one recording more than it has
places makes each of them good again in turn. A memory that refuses when it is full lets recordings lock the peer
out: after a restart it is empty, the recordings fill it, and the peer's own message 1 is the one refused. Giving
way only to a confirmed handshake stops the displacement by itself, since a recording cannot be confirmed, and is
part of this fix; but alone, recordings would fill the places kept for handshakes that wait, for as long as they
were sent. A counter in the payload would have to be kept by the peer across restarts, and its highest value by
the device for every temporary peer. With the watchword the device decides what is fresh, so its memory need only
cover the messages it took under one watchword, and it chooses when that ends.

**What is left** is in §12.5.1: a message 1 the device never took is read once; a holder of a temporary peer's
token can fill that peer's places; a false watchword, sent before the device's own after every hail, keeps a call
from being answered. None of them ends or replaces a session or a handshake.

### 12.6 Frames

| Bytes | Field |
|---|---|
| 1 | version: 1 |
| 1 | type: 1 pqKK message 1 with its tag, 2 message 2, 3 transport, 4 enrollment offer, 5 enrollment answer, 6 refusal, 7 pqIK message 1 after the watchword, 8 call, 9 challenge, 10 hail, 11 watchword |
| 48 | the sender's fingerprint |
| 8 | the session number (the initiator's random number below 2^62; 0 in types 4, 5, 9 and 11) |
| 4 | the body's length (at most 65,535) |
| n | the body |

A frame is at most 65,597 bytes. A frame that is not whole, or of another version, is dropped.

- **Transport plaintext**: channel (1) ‖ body. Channel 0 a program's message, 1 a command, 2 a command's answer, 3 the
  confirmation (empty), 4 a probe (empty), 5 a probe's answer (empty) (§12.5.3), 6 the confirmation of an offer
  (SHA-384 of the offer's body, 48 bytes), 7 its answer (one byte: 0 the pin is made, 1 not the offer held, 2 no
  offer is held, 3 the store refused the pin) (§12.8).
- **Message 1 (type 1)**: PQNoise's pqKK message 1 ‖ tag (48) (§12.5.2). **Call (type 8)**: no body. **Challenge
  (type 9)**: an ML-KEM-1024 ciphertext (1,568).
- **pqIK message 1 (type 7)**: the device's watchword (8) ‖ PQNoise's pqIK message 1 (§12.5.4). **Hail (type 10)**:
  no body. **Watchword (type 11)**: 8 bytes.
- **Refusal body**: one byte: 1 not trusted (also an offer the device is not armed for, §12.8), 2 busy, 3 already enrolled, 4 no such session, 5 the token is not good.
  Refusals are not authenticated; they end nothing (§12.5.3).
- **Offer (type 4)**: controller's encapsulation key (1,568) ‖ ML-DSA-87 key length (2: 0 or 2,592) ‖ the key ‖
  enrollment number (8) ‖ the controller's epoch (8, below 2^63). An offer of another length is dropped. A device
  holds an offer only from the fingerprint its program armed it for, and makes its pin of it only when that
  controller confirms it in a session (channel 6, §12.8).
- **Enrollment answer (type 5)**: the device's encapsulation key (1,568) ‖ the offer's number (8) ‖ the manifest
  (at most 2,048). It says the offer is held, not that the device is enrolled. A controller goes on to confirm
  only if the fingerprint is the one its program expected (§13.1).

### 12.7 Tokens and temporary peers

```
token = version 1 (1) ‖ controller fingerprint (48) ‖ peer's encapsulation key (1,568) ‖ permissions (8)
        ‖ last epoch (8) ‖ ML-DSA-87 signature of the first 1,633 bytes (4,627)          = 6,260 bytes
```

The signature is pure ML-DSA-87 with the context `PQC_encrypt token v1` under the controller's key given with the
pin. The token is the payload of pqIK message 1 (frame type 7). The device reads a message 1 that carries its
watchword and that it has not taken before (§12.5.4; one decapsulation), then checks, before any other ML-KEM work:
the carried key hashes to the frame's sender; the token names its controller and that key; **its epoch is not past
the token's last epoch**; the signature. Any failure, or a pin without an ML-DSA key, is refusal 5. A message 1
with a good token is answered and remembered. It takes nothing's place: that fingerprint's session, and a
handshake of its that waits, stay until this one is confirmed. A token ends at a device when that device's epoch passes it: every command
raises the epoch, so a controller ends tokens at a device by sending it any command. Nothing about a temporary peer
is kept across a restart.

### 12.8 Enrollment and commands

**Enrollment is armed, and authenticated by fingerprints.** Frames 4 and 5 travel in the clear, on whatever the
link is (a cable, TCP), and anyone who reaches the link can send them. What authenticates an enrollment is the two
fingerprints the programs exchange **out of band**: the device's program tells `:pqc_partner` the fingerprint of
the controller it expects (`:pqc_partner_expect_controller`, §12.2), and the controller's program tells
`:pqc_controller` the fingerprint of the device it expects (`:pqc_controller_enroll`, §13.1). The extension
compares them with the keys the frames carry. **Carrying the fingerprints between the two machines is the
application's job** (a label, a QR code, a provisioning record, an operator reading 48 bytes): the extension gives
each program its own (`:pqc_partner_setup`, `:pqc_controller_setup` and `:pqc_partner_status` answer it) and takes
the other's.

The device's side:

- A device that has a pin refuses every offer (3). Only `wipe` and `new_controller` change the pin.
- A device that is **not armed** takes no offer: it refuses (1: not trusted), as it refuses a stranger's call.
- An armed device refuses (1) an offer under any fingerprint but the expected one, and **stays armed**. A refused
  offer changes nothing: no session, handshake or record is touched.
- An offer under the expected fingerprint whose encapsulation key does not hash to it, or that is not well formed
  (§12.6), is dropped, and the device stays armed.
- A well-formed offer under the expected fingerprint is **held, not believed**. The device answers it (type 5: its
  key, the offer's number, its manifest) and keeps the offer's body in memory, in the place of an offer it held
  before. It **stays armed**. Nothing is written to the store, and the listener is told nothing.
- **While an offer is held** the device has no controller: `:pqc_partner_status` names none and the epoch is what
  it was; no command is obeyed; no temporary peer is taken (a hail and a pqIK message 1 are refused, 5: there is
  no pin to verify a token with); the program cannot send to the expected fingerprint
  (`:pqc_partner_not_trusted`), and a message from it in a session is not given to the listener. The one thing
  the expected fingerprint may do is have a pqKK session with the device (the device answers its call with the
  encapsulation key the offer carries, which is the key the fingerprint covers) and confirm the offer in it.
- **The confirmation** is a message of the controller's in that session, on channel 6: SHA-384 of the body of
  the offer it sent (§12.6), so it covers the ML-DSA-87 key, the number and the epoch. Only the holder of the
  secret half of the expected encapsulation key can have the session. The device answers on channel 7, one
  byte:
  - **0**: the hash is that of the offer the device holds. The device makes its pin of that offer (the
    controller's keys, and **the epoch the offer carries**, the controller's own at that moment), writes it to the
    store, and only when that is durable answers 0 and tells its listener `:pqc_partner_enrolled`. It is then no
    longer armed. If the store refuses the pin (below), the answer is 3, and the device is not enrolled and not
    armed: the program arms it again.
  - **1**: it is not. The offer is dropped, the device is **no longer armed** and has no controller, the session
    ends once the answer is sealed, and the listener is told `:pqc_partner_enrollment_rejected` (`key`: the
    expected fingerprint). The program arms again.
  - **2**: the device holds no offer of that peer's (it has a pin, it was started again, or its program armed
    again since). Nothing changes.
- **Nothing of an enrollment is durable before the confirmation**: the held offer and the arming are in memory
  only. A device that is started again while it holds an offer holds none afterwards and is not armed; it refuses
  the controller's call and its offer (1), and its program arms it again.
- The arming **does not expire**: it stays until an offer is confirmed (0) or rejected (1), the program arms again
  or takes the arming back (an empty `key`; either drops an offer that is held, with the session it was to be
  confirmed in), the program sets the device up again while an offer is held (the offer was answered with the
  identity and manifest of before: it is dropped, and the arming with it), or `:pqc_partner` starts again. It lets in nothing but an offer under the one fingerprint the
  program chose, and an offer is only held, so time adds nothing to it; a program that wants a window takes the
  arming back when the window closes.

The controller's side (§13.1): an answer (type 5) that carries the number of an offer that waits is checked against
the fingerprint the program expected for that offer. If the key's fingerprint is another, or the manifest is over
2,048 bytes, the program is told (`:pqc_controller_unexpected_device`, `:pqc_partner_manifest_too_long`), nothing
is registered, and that enrollment is over. Otherwise the controller ends whatever session it had with that
fingerprint, begins a pqKK session with the device, and sends the confirmation in it: the SHA-384 of the offer as
it sent it. The device is **registered, and the program answered `:pqc_done`, only when the device has answered 0**
and the store has the registry. Any other end leaves nothing registered and ends the session:
`:pqc_controller_enrollment_rejected` (`length` 1: the device held another offer, and is no longer armed; 2: it
held none), `:pqc_controller_device_store_failed` (3), or `:pqc_partner`'s answer when the session could not be
had (`:pqc_partner_no_answer` from a device that was started again and refuses the call, `:pqc_partner_no_link`).
A device that takes the confirmation and whose answer is lost has a pin and is not in the registry: as with a
command, there is no timeout (§13.5).

The whole exchange:

```
 device's program          device (:pqc_partner)                 controller (:pqc_controller)      controller's program
        |                          |                                         |                            |
        |  fingerprints carried out of band (label, QR code, cable, a directory you trust)                |
        |                          |                                         |                            |
        |--expect_controller(C)--->|  armed for C                            |<--enroll(key = D)----------|
        |                          |                                         |                            |
        |                          |<--- frame 4: offer (in the clear) ------|  KEM key, ML-DSA key,      |
        |                          |     must hash to C, else refusal 1      |  number, epoch             |
        |                          |                                         |                            |
        |                          |  HELD in memory: no pin, no commands,   |                            |
        |                          |  no tokens, no sends, still armed       |                            |
        |                          |---- frame 5: answer (in the clear) ---->|  key must hash to D,       |
        |                          |     KEM key, number, manifest           |  else unexpected_device    |
        |                          |                                         |                            |
        |                          |<======= pqKK session, call first ======>|                            |
        |                          |<--- channel 6: SHA-384(offer body) -----|                            |
        |                          |                                         |                            |
        |                 match?   |                                         |                            |
        |       yes: pin written,  |---- channel 7: 0 ---------------------->|  registry written          |
        |<--:pqc_partner_enrolled--|     unarmed                             |---:pqc_done (D, manifest)->|
        |                          |                                         |                            |
        |       no: offer dropped, |---- channel 7: 1, session ends -------->|                            |
        |<-enrollment_rejected-----|     unarmed (program arms again)        |--enrollment_rejected------>|
        |                          |                                         |  nothing registered        |
```

The other answers on channel 7: 2, the device holds no offer (a pin, a restart or a new arming since); 3, the
device's store refused the pin. A restart while an offer is held loses both the offer and the arming.

**What the fingerprints cover.** A fingerprint is SHA-384 of an ML-KEM-1024 encapsulation key (§12.1). So each
side knows that the *encapsulation key* it keeps is the expected one, and every session between the two (pqKK,
§12.5) is authenticated by those keys. The rest of an offer, its **ML-DSA-87 key**, its number and its **epoch**,
is not covered by the fingerprint, and whoever has the controller's encapsulation key (it is public) can send an
offer under the expected fingerprint with an ML-DSA-87 key and an epoch of their own. That is why an offer is only
held: those fields are covered by **the confirmation**, which travels in a session that the fingerprints do
authenticate. A substituted offer is never a pin: while it is held no token its ML-DSA-87 key signed is taken and
its epoch is not the device's, and when the controller confirms its own offer the device rejects (1), drops what
it held, and tells its program. What someone on the link can still do is make an enrollment fail, by putting an
offer of theirs in the place of the controller's before the confirmation: the program arms again, and a program
for which that matters arms its device on a link no one else can reach for that moment
(developer-responsibilities.md). The device's answer (type 5) is in the clear as the offer is: the fingerprint the
controller's program expected covers the device's encapsulation key, and the manifest is taken as it comes.

The device does not begin at epoch 0: a token is good at a device until that device's epoch passes it (§12.7), so
at epoch 0 a newly enrolled device would take every token its controller ever signed, also those the controller
had ended at the devices it had then.

**A change the store refuses is not kept here either.** The pin of a confirmed enrollment, a command's trust list
and epoch, a new controller, a new manifest: each is written to the partner store, and the answer waits for the
store. When the store refuses, the controller is answered 3 (a command on channel 2, a confirmation on channel 7), and the device reads its records back from the store, so that
what it goes on with is what the store has: never a pin, a list or an epoch the store does not hold. If the store
cannot give them back (a change it could not finish puts it out of use, §5.2) the device answers
`:pqc_key_store_unavailable` until the program starts again (§4.4).

**Commands** arrive on channel 1 of the session with the pin: command (1) ‖ epoch (8) ‖ body. A command is obeyed only
if its epoch is above the device's, which is kept before the answer. The answer, on channel 2: command (1) ‖ epoch
(8) ‖ result (1): 0 done, 1 old epoch, 2 malformed, 3 the store failed.

**new_controller ends what the old controller authorised.** The trust list and every token were the old
controller's word, so none of it outlasts the old controller. The device writes the new pin, **the new controller's
epoch** (the command carries it, as an offer does, and for the same reason) and an **empty trust list** to the
partner store together; when that is durable it answers the old controller and tells
its listener (`:pqc_partner_obeyed`, `length` 4), and then forgets, in `:pqc_partner` and in `:pqc_session`:

- the old controller's session;
- every session and unfinished handshake with a peer the old controller listed (no peer is listed now: a call from
  one is refused, 1, until the new controller lists it);
- every session and unfinished handshake of a temporary peer the device took (a token of the old controller's is
  refused from now on, 5: its signature is not the new controller's).

A message of the program that waited for one of those peers is answered `:pqc_partner_ended`. The listener gets
the one event: after `:pqc_partner_obeyed` with `length` 4 the device has no session but those it began itself as
another device's temporary peer (that device's controller authorised them, not this one's), and, on a device that
is also a controller, those with the devices it enrolled. The new controller sends its own trust list (with an epoch
above the one the command gave) before the device talks to a listed peer again. A peer whose session ended this way learns it as it would
after a restart of the device: its next message is answered with refusal 4, and its probe is not answered
(§12.5.3).

| Command | Body | Effect |
|---|---|---|
| 1 trust_list | count (4) ‖ for each: encapsulation key (1,568) ‖ permissions (8) | replaces the list; sessions with peers no longer listed end |
| 2 rekey | empty, or a fingerprint | empty: every session and handshake ends but the controller's. A fingerprint: that peer's sessions and handshakes end, and no other's (the controller's never, also when it is the one named). A message that waited for such a peer begins a new handshake |
| 3 revoke | a fingerprint | removed from the list; its session ends |
| 4 new_controller | encapsulation key (1,568) ‖ ML-DSA key length (2) ‖ key ‖ the new controller's epoch (8, below 2^63) | the new pin; the epoch given; the trust list is emptied; after the answer, everything the old controller authorised ends (above) |
| 5 wipe | empty | the pin, epoch and list are erased in the partner store; then every session ends and the identity is forgotten (in `:pqc_session` and the key store); then the answer (below) |

**wipe is answered when it is done, with what was done.** First the partner store empties the device's records. If
it refuses, the answer is 3 and the device is as it was (or, when the store wrote the change and could not destroy
the old records' key, out of use until the program starts again, and wiped then: §5.2). Then the device forgets
everything it holds, and `:pqc_session` forgets the identity and has the key store erase it. The answer waits for
the key store: 0, and the listener is told `:pqc_partner_wiped`, only when it answered `:pqc_done`. Otherwise the
answer is 3 and the listener's event carries the key store's answer in the place of `:pqc_partner_wiped`
(`:pqc_key_store_not_erased`: the identity is gone from use, but the platform did not destroy the key it was wrapped
under, §5.2). The device is wiped in either case; the controller that is answered 3 keeps the device in its
registry, since it cannot tell which of the two happened, and drops it (§13.1) when it has seen to the device.

### 12.9 Kept records

| Kind | Handle | Record |
|---|---|---|
| 3 | 1 | identity handle (8) ‖ epoch (8) ‖ manifest length (4) ‖ manifest ‖ pin encapsulation key (0 or 1,568) |
| 3 | 2 | the pin's ML-DSA-87 key, when there is one |
| 4 | one per peer | encapsulation key (1,568) ‖ permissions (8) |

### 12.10 Other answers

`:pqc_partner_not_set_up`, `:pqc_partner_identity_lost` (the device was set up, and `:pqc_session` no longer has
the identity it was set up with: a request that needs it is answered so, and setup is still taken),
`:pqc_partner_enrolled` (setup with another identity once enrolled; `:pqc_partner_expect_controller` on a device
that has a pin),
`:pqc_partner_not_trusted`, `:pqc_partner_no_answer` (the handshake was not answered in time; `length`: the reason of
a refusal that came for it, not authenticated, or 0: §12.5.3), `:pqc_partner_ended`,
`:pqc_partner_link_down`, `:pqc_partner_no_link`, `:pqc_partner_bad_token` (not 6,260 bytes of version 1),
`:pqc_partner_manifest_too_long`, `:pqc_noise_message_too_long`, `:pqc_bad_key_length`, an answer of `:pqc_session`
for the step that failed, §4.4, §5.4.

**Status (2026-12-12).** Built and tested on macOS in one program against a driver in Python that plays the other
side with independent references (`tests/partner_actor_kat`). No link is built yet (step 3).

**Status (2026-12-19).** The call, the challenge and the tag (§12.5.2), the limits of time and the probe (§12.5.3)
are built and tested on macOS: `tests/partner_actor_kat` plays someone on the link who sends calls, message 1,
message 2, refusals and challenges under a peer's fingerprint, and a peer that keeps silent. The watchword
(§12.5.4) is built and tested there too: a temporary peer's recorded message 1 sent again while it has a session,
while its new handshake waits, after the watchword changed and after a restart; and the program as a temporary
peer of a device the driver plays.

**Status (2026-12-19, later).** The link works by connection (§12.4, §12.4.1): `:pqc_link_frame` and
`:pqc_link_send` carry a connection number, the partner tells the link which connection a handshake was finished on
(`:pqc_link_bound`), and the TCP link binds, times out and makes room accordingly. `new_controller` ends what the
old controller authorised (§12.8). Both are tested on macOS (`tests/tcp_link_kat`, `tests/partner_actor_kat`).
What a device begins (its calls and hails) goes only to a bound connection or to one its program dialed, so a
connection that only speaks for a peer's fingerprint is sent none of it (§12.4.1; `tests/tcp_link_kat`).

**Status (2026-12-19, second review).** A message no longer waits for a handshake that nothing proves; a wipe is
answered and told when it is done; a newly enrolled or moved device begins at its controller's epoch (frames of
type 4 and command 4 are 8 bytes longer); a change the store refuses is read back; challenges have a time;
`:pqc_link_down` leaves a handshake the peer began; a store that is out of use is said to be
(`:pqc_key_store_unavailable`). Tested on macOS (`tests/partner_actor_kat`, three scenarios; `tests/tcp_link_kat`).

**Status (2026-12-22).** Enrollment is armed and compared with the fingerprints the two programs give
(`:pqc_partner_expect_controller`, `:pqc_controller_enroll` with `key`; §12.8, §13.1): a device that is not armed
takes no offer, and a controller registers only the device it expected, with a manifest of at most 2,048 bytes.
The frames are as they were. A rekey that names a peer ends that peer's sessions only (§12.8). The controller
reads its registry back when the store refuses a change of it (§13.6). Tested on macOS
(`tests/partner_actor_kat`, 113 checks; `tests/tcp_link_kat`).

**Status (2026-12-22, later).** An offer is held until the controller confirms it in a session (§12.8): the
fingerprint a device's program expects covers only the controller's encapsulation key, and the confirmation
(channel 6: SHA-384 of the offer; channel 7: the device's answer) covers the offer's ML-DSA-87 key and epoch.
Frames on the link are as they were; channels 6 and 7 of the transport plaintext, `:pqc_partner_enrollment_rejected`
and `:pqc_controller_enrollment_rejected` are new. Tested on macOS (`tests/partner_actor_kat`, 121 checks: a
substituted ML-DSA-87 key and epoch, a substituted epoch alone, a restart while an offer is held;
`tests/tcp_link_kat`).

**Starting.** The partner store and the key store give their records back in no order. When `:pqc_session` is not
ready as `:pqc_partner` asks it for the device's key, `:pqc_partner` asks again every second until it answers, and
is not ready meanwhile (§4.4).

---

## 13. `:pqc_controller`

The controller's side: enrollment, the registry, commands, tokens. Hosts only. Its sessions are those of
`:pqc_partner`, which it sets up with the controller's identity and tells which devices it may talk to.

### 13.1 Requests

| Request | Reads | Answer when `:pqc_done` |
|---|---|---|
| `:pqc_controller_setup` | `key_id`: the identity; `length`: its ML-DSA-87 key's handle in `:pqc_signer` (0: none); `key`: that key's public half | `data`: the controller's fingerprint |
| `:pqc_controller_enroll` | `key`: the fingerprint of the device the program expects (48 bytes; any other length is `:pqc_bad_key_length`) | `key`: the new device's fingerprint; `data`: its manifest. An offer goes out. The device that answers it is registered, and the program answered, only if its fingerprint is the expected one, its manifest is at most 2,048 bytes, and it then takes the controller's confirmation of the offer in a session (§12.8). Otherwise nothing is registered and the enrollment is over: `:pqc_controller_unexpected_device` (`key`: the fingerprint that answered), `:pqc_partner_manifest_too_long`, `:pqc_controller_enrollment_rejected` (`key`: the device; `length`: its answer, 1 or 2), `:pqc_controller_device_store_failed`, or `:pqc_partner`'s answer when the session could not be had |
| `:pqc_controller_devices` | | `data`: the enrolled fingerprints; `length`: the epoch |
| `:pqc_controller_trust` | `key`: a device; `data`: fingerprints of enrolled devices it may talk to; `length`: their permissions | the device's answer |
| `:pqc_controller_rekey` | `key`: a device; `data`: empty or a fingerprint | the device's answer |
| `:pqc_controller_revoke` | `key`: a device; `data`: a fingerprint | the device's answer |
| `:pqc_controller_move` | `key`: a device; `data`: the new controller's encapsulation key; `info`: its ML-DSA-87 key or empty; `length`: the new controller's epoch now (its `:pqc_controller_devices` answers it; below 0 is `:pqc_controller_malformed`) | the device's answer |
| `:pqc_controller_wipe` | `key`: a device | the device's answer; on `:pqc_done` it leaves the registry. On `:pqc_controller_device_store_failed` it stays: the device is as it was, or it is wiped and its key store did not confirm the identity erased (§12.8) |
| `:pqc_controller_drop` | `key`: a device | it leaves the registry without being told |
| `:pqc_controller_token` | `key`: the temporary peer's encapsulation key; `length`: permissions; `key_id`: how many more commands at a device it survives, 0 to 65,535 (§13.2) | `data`: the token (§12.7) |

### 13.2 The epoch

The controller has **one epoch for all its devices**. Each command takes the next value, which is kept before the
command is sent, so no epoch is used twice, even across a restart. A token's last epoch is the current epoch plus
`key_id`. An enrollment offer carries the current epoch, and the device begins there (§12.8); a program that moves a
device to another controller gives that controller's current epoch (`:pqc_controller_move`). A device so begins
where its controller is, and takes no token the controller's earlier commands had ended elsewhere. A token whose
last epoch is not yet passed by the controller's own epoch is good at a device enrolled later, until a command
reaches that device.

`key_id` must be 0 to 65,535; a token request with any other is refused `:pqc_controller_malformed`, and nothing is
signed. A value below 0 would give a token that is already ended at every device that has had the controller's
latest command. The upper bound keeps a token temporary: every command to any device takes the next epoch, so
after at most 65,536 more commands, each later command ends the token at the device it goes to. Without the bound
a program could ask for a last epoch that no command will ever reach, or one that does not fit the token's 8
bytes. A peer that is to stay belongs in a trust list.

### 13.3 Device answers

| Answer | Device's result |
|---|---|
| `:pqc_done` | 0 done |
| `:pqc_controller_old_epoch` | 1 |
| `:pqc_controller_malformed` | 2 |
| `:pqc_controller_device_store_failed` | 3 |

A device's answer to the confirmation of an offer (channel 7, §12.8) is told the same way for 0 and 3; 1 and 2 are
`:pqc_controller_enrollment_rejected`, with the byte in `length`.

### 13.4 Other answers

`:pqc_controller_not_set_up`, `:pqc_controller_identity_lost` (it was set up, and `:pqc_session` no longer has its
identity; setup is still taken), `:pqc_controller_unknown_device`, `:pqc_controller_unexpected_device`,
`:pqc_controller_enrollment_rejected` and `:pqc_partner_manifest_too_long` (an enrollment, §13.1), `:pqc_controller_no_signing_key`, `:pqc_bad_key_length`,
`:pqc_controller_malformed` (a rekey or revoke whose `data` is not 0 or 48 bytes; a token whose `key_id` is not 0 to
65,535), an answer of `:pqc_partner` when a command or the confirmation of an offer could not be sent, §4.4, §5.4.

### 13.5 Timing

A command waits for its device's answer, and so does the confirmation of an offer (§12.8). Silica has no clock, so
there is no timeout: a program that gives up ends the device's session (`:pqc_partner_end`) and drops or retries.
A handshake that is not answered does end by itself (§12.5.3), and the request with it.

At the start, when `:pqc_session` has not been given its identities back yet as the controller asks it for its own
key, the controller asks again a second later, and so on until it is answered; it answers
`:pqc_key_store_not_ready` meanwhile (§4.4).

### 13.6 Kept records

| Kind | Handle | Record |
|---|---|---|
| 5 | 1 | identity handle (8) ‖ signing key handle (8) ‖ epoch (8) |
| 5 | 2 | the controller's ML-DSA-87 public key |
| 5 | 3 and up | a device: encapsulation key (1,568) ‖ manifest |

**A change the store refuses is not kept here either.** A device added by a confirmed enrollment, one taken out (a drop, a
wipe that was answered done), a command's epoch and the head of a setup are each written to the partner store, and
what follows waits for the store: the program is answered `:pqc_done`, a command is sent to its device, and
`:pqc_partner` is told which devices the controller may talk to, only when the store has the change. When the
store refuses, the program is answered with the store's answer (`:pqc_key_store_*`, §5.4), nothing is sent, and
the controller reads its registry back from the store, as when it starts, so that it goes on with what the store
has: never a device or an epoch the store does not hold. While it reads, it is not ready
(`:pqc_key_store_not_ready`, §4.4); answers of devices that arrive then are dropped, and the enrollments,
confirmations and commands that were waiting for a device's answer are answered with the store's answer too. A change that the
store confirms while the registry is being read back is answered `:pqc_key_store_not_ready` (it is in the store,
and in the registry once that is back; a command is not sent). If the store cannot give the registry back (a
change it could not finish puts it out of use, §5.2), the controller answers `:pqc_key_store_unavailable` until
the program starts again.

---

## 14. Buffer functions (boards)

On the boards a program may call the algorithm modules directly (`tools/package.py --functions`, packaging.md):
`pqc_aes256_gcm`, `pqc_sha512`, `pqc_sha256`, `pqc_keccak`, `pqc_hmac`, `pqc_hkdf`, `pqc_mlkem1024`, `pqc_mldsa87`,
`pqc_lms`, `pqc_pqnoise`. Each module's header lists its functions, their buffers and their answers. On hosts the
functions are private: a program that calls one is refused by the compiler (E1011), and reaches the extension by
message only. A program that calls a function itself is responsible for what the actors otherwise ensure, above all
that no AES-GCM nonce is used twice under one key.

A program that names the algorithm modules in its `silica.config` lists `lib/bits/pqc_numbers.silica` before them,
and, for `pqc_strings` and the stores, Silica's `WireFormat.silica` and `wire_etf.silica` before those
(`stdlib.lines` of a package names them).

### 14.1 Without type conversions

Silica has no data type conversions (Silica specification §22.19). The modules keep a value in the type it is used
in, and where one must move between types:

- **Secret bytes and coefficients** move between widths through the bytes of a buffer: a byte of a message is read
  inside the 4- or 8-byte word around it (`read_buf_be32`, `read_buf_le64` and the like) and shifted out; a
  coefficient of ML-KEM-1024 (16 bits) or ML-DSA-87 (32 bits) is kept in its bytes of the working buffer and read
  and written as part of a 64-bit little-endian word. These take the same steps whatever the value is.
- **Bytes between a string and a buffer** (`pqc_strings`, the stores' key-encryption keys) go through the ETF wire
  format: a byte of a string becomes a `uint8` by `wire_etf@dec_uint8` of the frame `[97, byte]`, and a `uint8`
  becomes a string byte as the second byte of `wire_etf@enc_uint8`. An `int64` word becomes a `uint64` as an
  8-byte SMALL_BIG_EXT frame (`bytes_of` keeps the low byte of each value). These too take the same steps whatever
  the value is. The decoder cannot refuse these frames; if it ever did, the actor fails (an integer division by
  zero, since a plain function may not call `fail_self`) and the request is not answered (§3.3). No default
  value stands in for the byte or the word: a 0 there would be a zero in a key. The stores likewise use a KEK only
  when the platform's wrapper answered ok for it and for each of its four words.
- **Public numbers** (lengths, counters, positions, flags) use `pqc_numbers`: `int_of_u8/16/32/64` and
  `u8_of/u16_of/u32_of/u64_of` build the same number in the other type one bit at a time. They branch on each bit,
  so they are never given a secret.

---

## 15. Keeping this document current

- Every change to a request, an answer, a field, a format, a record kept, a limit or a guarantee updates this
  document **in the same commit**, together with the actor's module header.
- A new actor gets a section in the shape of §6 to §13, and its atoms go in §16.
- Status notes are dated, and replaced when the state changes.

---

## 16. Answers and atoms

Every atom an actor answers with, besides `:pqc_done`.

| Atom | Actors | Meaning |
|---|---|---|
| `:pqc_bad_ciphertext_length` | kem | the ciphertext is not 1,568 bytes |
| `:pqc_bad_key_length` | kem, key_deriver, session, signer, partner, controller | a key of the wrong length |
| `:pqc_bad_nonce_length` | cipher | the nonce to open with is not 12 bytes |
| `:pqc_controller_device_store_failed` | controller | the device could not keep the change (a command's, or the pin of an enrollment) |
| `:pqc_controller_enrollment_rejected` | controller | the expected device did not take the controller's confirmation of its offer (`key`: the device; `length` 1: it held another offer, and is no longer armed; 2: it held none); it is not registered (§12.8) |
| `:pqc_controller_malformed` | controller | the device found the command malformed, or the request was |
| `:pqc_controller_no_signing_key` | controller | a token, and no ML-DSA-87 key |
| `:pqc_controller_identity_lost` | controller | set up, but `:pqc_session` no longer has the identity |
| `:pqc_controller_not_set_up` | controller | no setup yet |
| `:pqc_controller_old_epoch` | controller | the device has seen a later epoch |
| `:pqc_controller_unexpected_device` | controller | the device that answered an offer is not the one the program expected (`key`: the fingerprint that answered); it is not registered (§12.8) |
| `:pqc_controller_unknown_device` | controller | a fingerprint not in the registry |
| `:pqc_data_too_short` | cipher, session, signer | shorter than a tag or a signature |
| `:pqc_done_initiator_unauthenticated` | session | done, but the responder does not yet know the initiator (§11.4) |
| `:pqc_gcm_key_used_up` | cipher | the key has used all its nonces |
| `:pqc_gcm_message_too_long` | cipher | over SP 800-38D's limit |
| `:pqc_gcm_tag_mismatch` | cipher, session | the message does not open |
| `:pqc_hkdf_output_too_long` | key_deriver | over 255 blocks |
| `:pqc_hmac_tag_mismatch` | key_deriver | the tag is not the message's |
| `:pqc_key_store_damaged`, `:pqc_key_store_full`, `:pqc_key_store_no_platform_key`, `:pqc_key_store_unavailable` | session, signer, partner, controller | §5.4; `:pqc_key_store_unavailable` also from an owner whose store could not give its records back (§4.4) |
| `:pqc_key_store_not_erased` | session, signer, partner, controller; partner (to the listener, after a wipe) | the change is durable, but the old KEK was not destroyed (§5.2) |
| `:pqc_key_store_not_ready` | session, signer, partner, controller | ask again (§4.4) |
| `:pqc_length_out_of_range` | key_deriver | an expand of fewer than 32 bytes |
| `:pqc_mldsa_context_too_long` | signer | a context over 255 bytes |
| `:pqc_mldsa_valid`, `:pqc_mldsa_invalid` | signer | the verdict of a verify |
| `:pqc_mlkem_bad_decapsulation_key` | kem, session | own key damaged in memory |
| `:pqc_mlkem_bad_encapsulation_key` | kem, session | a peer key fails FIPS 203 §7.2 |
| `:pqc_noise_bad_message_length` | session | a handshake message too short |
| `:pqc_noise_message_too_long` | session, partner | over 65,535 bytes |
| `:pqc_noise_out_of_turn` | session | the wrong step for this handle |
| `:pqc_noise_session_used_up` | session | 2^32 messages under one key |
| `:pqc_partner_bad_token` | partner | not a token of this version |
| `:pqc_partner_enrolled` | partner; partner (to the listener) | setup with another identity once enrolled; a controller expected (`:pqc_partner_expect_controller`) by a device that has one. To the listener: the controller confirmed the offer the device held, and the pin is kept (§12.8) |
| `:pqc_partner_enrollment_rejected` | partner (to the listener) | what the expected controller confirmed is not the offer the device held: nothing is kept, and the device is no longer armed (§12.8) |
| `:pqc_partner_identity_lost` | partner | set up, but `:pqc_session` no longer has the identity |
| `:pqc_partner_ended`, `:pqc_partner_link_down` | partner | the session ended before the message went |
| `:pqc_partner_manifest_too_long` | partner, controller | a manifest over 2,048 bytes: at setup, or in a device's answer to an offer (the device is not registered) |
| `:pqc_partner_no_link` | partner | no link attached |
| `:pqc_partner_no_answer` | partner | the peer did not answer the handshake within its limit (`length`: the reason of a refusal that came, not authenticated, or 0) |
| `:pqc_partner_no_session` | partner (to the listener) | the peer did not answer a probe inside the session, or `:pqc_session` no longer has it (§2.3): the session is ended (§12.5.3) |
| `:pqc_partner_not_set_up` | partner | no setup, or wiped |
| `:pqc_partner_wiped` | partner (to the listener) | a wipe is complete: the records are emptied and the key store has erased the identity (§12.8) |
| `:pqc_partner_not_trusted` | partner | not the controller, not listed, not a temporary peer with a session (a controller whose offer is held and not confirmed is not the controller yet) |
| `:pqc_partner_temporary` | partner (to the listener) | a message from a temporary peer |
| `:pqc_seal_takes_no_nonce` | cipher | a seal gave a nonce |
| `:pqc_tcp_unavailable` | TCP link | the listening address could not be bound |
| `:pqc_tcp_unreachable` | TCP link | the connection could not be made, or ended before it was up |
| `:pqc_unknown_key` | all that keep things | nothing under that handle |
| `:pqc_unknown_operation` | all | no such op |
| `:pqc_wrong_key_purpose` | key_deriver | the secret was not made for this request (§7.2) |
