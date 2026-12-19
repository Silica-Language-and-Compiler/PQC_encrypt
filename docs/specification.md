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
non-durable things (a `:pqc_kem` key pair, a `:pqc_cipher` key, a session, a handshake) answer `:pqc_unknown_key`.
What the stores keep (§5) comes back.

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

A handle is an `int64` that names something an actor keeps. Each actor numbers its own handles from 1, so a handle
means something only to the actor that answered it. Handles 0 and below are never a program's.

### 4.2 Forgetting

`:pqc_forget_key` with a handle in `key_id` removes what that actor keeps under it, and with it every secret it held.
Afterwards the handle answers `:pqc_unknown_key`. Forgetting a handle that names nothing is answered
`:pqc_unknown_key` and changes nothing. Silica clears the memory of what leaves an actor's state. Where a store keeps
the thing (§5), it is forgotten there too, by crypto-erasure, before the answer.

### 4.3 Secrets in, secrets out

No request brings a secret in, and no answer carries one. Secrets pass between the extension's actors only as
**hand-overs**: messages whose `answer` is `:pqc_handoff` and whose `nonce` is the group's 32-byte token, which the
PqcKeys supervisor draws at each start and gives only to its own actors. A program does not have the token. A message
marked as a hand-over without it is refused (`:pqc_unknown_operation`) or dropped, and nothing is kept.

### 4.4 Not ready

An actor whose records are in a store (§5) answers `:pqc_key_store_not_ready` until the store has given them back.
A program that gets this answer must send the request again. `:pqc_session_check_peer_key` and `:pqc_mldsa_verify`
are always served.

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

Every record is wrapped with AES-256-GCM under a **key-encryption key** (KEK) that the platform holds: a Keychain item
usable on this device only (macOS), or an NV index of a TPM 2.0 in the owner range (Linux; a software TPM where the
machine has none; the build fails on a machine without either, docs/key-store.md). A new secret is answered only
once its record is durable. A forget, and every change of kinds 3, 4 or 5, wraps every remaining record again under a
new KEK and destroys the old one, so an older copy of the file can never be opened again (crypto-erasure; no
rollback). A record that fails to open puts the store out of use.

### 5.3 Boards

The store is the actor's memory: records survive a restart of their owner but not of the program, and are not
wrapped (a key held in the same memory would protect nothing).

### 5.4 What a program sees

`:pqc_key_store_not_ready` (§4.4), and for a request that writes or forgets:

| Answer | Meaning |
|---|---|
| `:pqc_key_store_unavailable` | the store cannot be opened or written |
| `:pqc_key_store_damaged` | a record failed its checks; the store is out of use |
| `:pqc_key_store_no_platform_key` | the platform gave no KEK |
| `:pqc_key_store_full` | there is no room |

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
| `:pqc_hkdf_extract_shax` | `key_id`: input keying material; `data`: salt (may be empty) | `key_id`: the PRK |
| `:pqc_hkdf_expand_shax` | `key_id`: a PRK; `info`: context; `length`: bytes wanted | `key_id`: the output |
| `:pqc_derive_cipher_key_shax` | `key_id`: a PRK; `info`: context | `key_id`: a 32-byte AES-256 key, **in `:pqc_cipher`** |
| `:pqc_hmac_shax` | `key_id`: the key; `data`: the message | `data`: the tag |
| `:pqc_hmac_verify_shax` | `key_id`, `data`, `info`: the tag | `:pqc_done` or `:pqc_hmac_tag_mismatch` |
| `:pqc_forget_key` | `key_id` | |

Other answers: `:pqc_unknown_key`, `:pqc_bad_key_length` (a PRK not the hash's length), `:pqc_length_out_of_range`,
`:pqc_hkdf_output_too_long` (over 255 blocks, RFC 5869), `:pqc_unknown_operation`.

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
| `:pqc_handshake_finish` | `key_id`: the handshake; `data`: message 2 | `data`: payload of message 2; `info`: handshake hash; `key_id`: now the session |
| `:pqc_session_seal` | `key_id`: a session; `data`: plaintext (at most 65,519) | `data`: the transport message (ciphertext ‖ tag) |
| `:pqc_session_open` | `key_id`: a session; `data`: a transport message | `data`: the plaintext |
| `:pqc_forget_key` | `key_id`: an identity, handshake or session | for an identity, **from the key store** once erased |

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

A handshake that answers `:pqc_gcm_tag_mismatch` or an ML-KEM answer is over and its handle forgotten. After any
other refusal a handle names what it named before. A transport message that fails to open does not end its session:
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
| `:pqc_partner_listen` | the answer route | from then on messages and events go to that route |
| `:pqc_partner_send` | `key`: a peer's fingerprint; `data`: the message (at most 65,518) | once the frame is with the link, after a handshake if one was needed |
| `:pqc_partner_call` | `key`: a device's encapsulation key; `info`: a token (§12.7); `data`: the message | as send, as a temporary peer (pqIK) |
| `:pqc_partner_end` | `key`: a fingerprint | the session or handshake is forgotten; what waited for it is answered `:pqc_partner_ended` |
| `:pqc_partner_status` | | `data`: own fingerprint; `key`: the controller's; `length`: the epoch; `info`: the listed fingerprints |

A message may be sent to the controller's fingerprint, a listed peer's, or a temporary peer's that has a session.

### 12.3 What the listener is sent

| Op | Fields |
|---|---|
| `:pqc_partner_received` | `key`: the sender; `data`: the message; `length`: the sender's permissions; `answer`: `:pqc_done` (controller or listed) or `:pqc_partner_temporary` |
| `:pqc_partner_event` | `answer`: `:pqc_partner_enrolled` (`key`: the controller), `:pqc_partner_obeyed` (`length`: the command), `:pqc_partner_wiped` |

### 12.4 The link

The link is the program's or the platform pack's actor, and carries whole frames (§12.6).

| Message | Direction | Fields |
|---|---|---|
| `:pqc_link_attach` | link → partner | `reply`: the link |
| `:pqc_link_frame` | link → partner | `data`: a frame received |
| `:pqc_link_down` | link → partner | `key`: a fingerprint it can no longer reach; its session ends |
| `:pqc_link_send` | partner → link | `data`: a frame; `key`: the fingerprint it is for (empty: whoever is on the cable) |

The link learns which connection a fingerprint is on from the sender field of the frames it carries. It cannot
check a fingerprint (only the partner can, in a handshake), so a link whose connections anyone can open decides what
such a connection may do to the others; §12.4.1 gives the TCP link's rules.

### 12.4.1 The TCP link (hosts)

`lib/links/dangerous_pqc_tcp_link.silica` is a link for macOS and Linux. It carries each frame behind a 4-byte
big-endian length over Silica's `(:tcp)` carrier. It is not part of the package's supervision tree: the program starts
it once the extension is ready. It is a dangerous module, so the program spawns its behavior rather than calling it:

```silica
spawn_registered({ attached: false, conns: none, next: 1, waits: nobody }, dangerous_pqc_tcp_link@serve,
                 :pqc_tcp_link, stack_policy(0, :keep_last_message), state_policy(:keep_state_area))
```

where `none` is an empty `List[{ n: int64, fp: string, ref: actor_ref, up: boolean, dialed: boolean }, mem(normal)]` and `nobody` an
empty list of the message record. Requests to `:pqc_tcp_link` (answers go to `reply_to`, or `reply`):

| Request | Fields | Answer |
|---|---|---|
| `:pqc_tcp_listen` | `data`: `"listen:<port>"` (127.0.0.1; port 0: any free one), `"listen:any:<port>"`, `"listen:<ipv4>:<port>"` | `:pqc_done`, `info` `"port:<n>"`; or `:pqc_tcp_unavailable` |
| `:pqc_tcp_connect` | `data`: `"<ipv4>:<port>:<timeout ms>"` | `:pqc_done`, `info` the peer, `key_id` the connection's number; or `:pqc_tcp_unreachable` |
| `:pqc_tcp_close` | `key_id`: a connection's number | `:pqc_done`; :pqc_partner is told the peer on it is down |

On its first request the link attaches itself to `:pqc_partner`.

**What the link learns.** The content of a frame is protected from end to end by the partner protocol, so the link
adds no cryptography; its work is to keep peers reachable. A connection proves nothing to the link. Each connection
holds at most one fingerprint, the sender of the first well-formed frame that arrives on it:

1. A frame that is not well formed is dropped: it is not given to the partner and nothing is learned from it. Well
   formed is §12.6's frame: at least the 62-byte header, version 1, a type from 1 to 7, and a body exactly as long as
   the header says. The connection stays, and keeps the fingerprint it holds. (A 4-byte length beyond the largest
   frame breaks the stream; that connection is closed.)
2. A connection's fingerprint never changes. A later frame on it from another sender is dropped.
3. An accepted connection whose first frame claims a fingerprint that another connection holds is turned out: the
   frame is dropped and the connection closed. The holder keeps its frames and its session. The holder is sent an
   empty frame, which its link drops by rule 1; if the holder's connection had died unnoticed, that write finds it
   out and the fingerprint comes free.
4. A connection the program dialed is never turned out: it holds what its peer says, beside any other holder. Two
   peers that dial each other at once keep both connections, and both work.
5. The link keeps at most 32 accepted connections. One more is closed as soon as it is accepted. Connections the
   program dials are not counted.

**Where a frame goes.** A frame for a fingerprint goes to a connection that holds it: one the program dialed (the
newest) before one it accepted. If none holds it, the frame goes to the newest dialed connection that holds no
fingerprint yet, so a program dials a peer and then speaks to it. A frame for an empty fingerprint (an enrollment
offer) goes to the newest dialed connection. Nothing is sent to an accepted connection but frames for the fingerprint
it holds. A frame with nowhere to go is dropped and the partner told `:pqc_link_down` for its fingerprint. When a
connection ends, the partner is told `:pqc_link_down` for its fingerprint, unless another connection that is up holds
it.

**What an unauthenticated connection can and cannot do.** The carrier is plain TCP: anyone who can reach a listening
port can connect and send frames.

| It cannot | Because |
|---|---|
| make a connection forget or change its fingerprint | rules 1 and 2 |
| receive frames meant for a peer that is connected | rule 3; and nothing but frames for its own fingerprint is sent to an accepted connection |
| give the partner frames under the fingerprint of a peer that is connected (a forged message 1 would end that peer's session) | rule 3 |
| end a connected peer's session by claiming its fingerprint and leaving | a connection that was turned out holds nothing, so no `:pqc_link_down` follows it |
| receive an enrollment offer, or the first frame for a peer the program has just dialed | those go only to dialed connections |
| open connections without limit | rule 5; a connection's actor ends with it |

| It can | What that costs |
|---|---|
| send well-formed frames under a fingerprint nobody holds | the partner refuses them, or answers as the protocol says (a message 1 from a listed fingerprint costs one handshake's ML-KEM work, one at a time) |
| hold the fingerprint of a peer that is **not** connected | that peer is turned out when it connects, and frames for it go to the holder, who can read none of them: the peer is cut off for as long as the holder stays connected |
| fill the 32 accepted connections | no other peer can connect until one ends. The program's own dials still work |
| send an enrollment offer to a device that has no controller yet | the device takes it: enrollment's safety is the cable's (§12.8), so a device is enrolled before its port can be reached by anyone else |
| reset its connection | the connection's carrier ends with `(:explicit, :link_lost)`: see the failure reporter, below |

The link cannot close the second and third of these by itself, because it cannot tell a peer from a stranger. The
partner can: it could tell the link which connection finished a handshake, and the link could then let a verified
connection take a fingerprint from an unverified one. That is not built. Until it is, a listening port belongs behind a
firewall, or on a network whose hosts are trusted not to do this.

**The failure reporter.** The link's carriers and per-connection actors are not supervised, so the program's failure
reporter hears of their ends. It must drop them, and not take them for failures of the program: `:normal` (a
connection closed by either side, and a connection's actor), `(:explicit, :link_lost)` (a connection reset or
broken, which anyone who can reach a port can cause), and `(:explicit, :link_timeout)` and
`(:explicit, :link_unavailable)` (a dial that failed, which the link also answers with `:pqc_tcp_unreachable`).
A program that ends on such a report can be stopped by anyone who can reach its port.

Tested by `tests/tcp_link_kat`: a controller and two devices, three programs over 127.0.0.1, and connections of the
test's own that claim a connected peer's fingerprint, send a short frame, wait for an enrollment offer, fill the
link, and reset.

### 12.5 Sessions

- pqKK with the controller and with listed peers; pqIK for temporary peers. The prologue of every handshake is
  `"PQC_encrypt partner v1" ‖ initiator fingerprint (48) ‖ responder fingerprint (48) ‖ session number (8)`.
- **One session per peer.** When two devices begin at once, the handshake begun by the lower fingerprint (byte by
  byte) goes on.
- **One responder handshake at a time.** Message 1 from a fingerprint that is neither the controller's nor listed
  is refused before any ML-KEM work (refusal 1); message 1 while another is being read is refused (refusal 2).
- **Confirmation.** The initiator sends an empty message on channel 3 as soon as its handshake is finished. The
  responder delivers and obeys nothing from a session, and sends nothing waiting for it, until that opens.
- A transport message that fails to open is dropped; one for no session is refused (refusal 4). A message 1 for a
  peer that has a session replaces it.
- A session ends on `:pqc_partner_end`, `:pqc_link_down`, `rekey`, `revoke`, a trust list without the peer, `wipe`,
  a temporary peer's token passing (§12.7), or a restart.

### 12.6 Frames

| Bytes | Field |
|---|---|
| 1 | version: 1 |
| 1 | type: 1 pqKK message 1, 2 message 2, 3 transport, 4 enrollment offer, 5 enrollment answer, 6 refusal, 7 pqIK message 1 |
| 48 | the sender's fingerprint |
| 8 | the session number (the initiator's random number below 2^62; 0 in types 4 and 5) |
| 4 | the body's length (at most 65,535) |
| n | the body |

A frame is at most 65,597 bytes. A frame that is not whole, or of another version, is dropped.

- **Transport plaintext**: channel (1) ‖ body. Channel 0 a program's message, 1 a command, 2 a command's answer, 3 the
  confirmation (empty).
- **Refusal body**: one byte: 1 not trusted, 2 busy, 3 already enrolled, 4 no such session, 5 the token is not good.
  Refusals are not authenticated; they end only a handshake not yet finished, or a session the peer says it lacks.
- **Offer (type 4)**: controller's encapsulation key (1,568) ‖ ML-DSA-87 key length (2: 0 or 2,592) ‖ the key ‖
  enrollment number (8).
- **Enrollment answer (type 5)**: the device's encapsulation key (1,568) ‖ the offer's number (8) ‖ the manifest.

### 12.7 Tokens and temporary peers

```
token = version 1 (1) ‖ controller fingerprint (48) ‖ peer's encapsulation key (1,568) ‖ permissions (8)
        ‖ last epoch (8) ‖ ML-DSA-87 signature of the first 1,633 bytes (4,627)          = 6,260 bytes
```

The signature is pure ML-DSA-87 with the context `PQC_encrypt token v1` under the controller's key given with the
pin. The token is the payload of pqIK message 1 (frame type 7). The device reads message 1 (one decapsulation),
then checks, before any other ML-KEM work: the carried key hashes to the frame's sender; the token names its
controller and that key; **its epoch is not past the token's last epoch**; the signature. Any failure, or a pin
without an ML-DSA key, is refusal 5. A token ends at a device when that device's epoch passes it: every command
raises the epoch, so a controller ends tokens at a device by sending it any command. Nothing about a temporary peer
is kept across a restart.

### 12.8 Enrollment and commands

**Enrollment.** A device that is set up and has no pin takes an offer: it keeps the controller's keys as its pin,
epoch 0, and only when that is durable answers (type 5) and tells its listener. A device with a pin refuses (3).

**Commands** arrive on channel 1 of the session with the pin: command (1) ‖ epoch (8) ‖ body. A command is obeyed only
if its epoch is above the device's, which is kept before the answer. The answer, on channel 2: command (1) ‖ epoch
(8) ‖ result (1): 0 done, 1 old epoch, 2 malformed, 3 the store failed.

| Command | Body | Effect |
|---|---|---|
| 1 trust_list | count (4) ‖ for each: encapsulation key (1,568) ‖ permissions (8) | replaces the list; sessions with peers no longer listed end |
| 2 rekey | empty, or a fingerprint | those sessions end (not the controller's) |
| 3 revoke | a fingerprint | removed from the list; its session ends |
| 4 new_controller | encapsulation key (1,568) ‖ ML-DSA key length (2) ‖ key | the new pin; epoch 0; the old controller's session ends after the answer |
| 5 wipe | empty | the answer is sealed, then the identity is forgotten (in `:pqc_session` and the key store), the pin, epoch and list are erased, and every session ends |

### 12.9 Kept records

| Kind | Handle | Record |
|---|---|---|
| 3 | 1 | identity handle (8) ‖ epoch (8) ‖ manifest length (4) ‖ manifest ‖ pin encapsulation key (0 or 1,568) |
| 3 | 2 | the pin's ML-DSA-87 key, when there is one |
| 4 | one per peer | encapsulation key (1,568) ‖ permissions (8) |

### 12.10 Other answers

`:pqc_partner_not_set_up`, `:pqc_partner_enrolled` (setup with another identity once enrolled),
`:pqc_partner_not_trusted`, `:pqc_partner_refused` (`length`: the reason), `:pqc_partner_ended`,
`:pqc_partner_link_down`, `:pqc_partner_no_link`, `:pqc_partner_bad_token` (not 6,260 bytes of version 1),
`:pqc_partner_manifest_too_long`, `:pqc_noise_message_too_long`, `:pqc_bad_key_length`, an answer of `:pqc_session`
for the step that failed, §4.4, §5.4.

**Status (2026-12-12).** Built and tested on macOS in one program against a driver in Python that plays the other
side with independent references (`tests/partner_actor_kat`). No link is built yet (step 3).

---

## 13. `:pqc_controller`

The controller's side: enrollment, the registry, commands, tokens. Hosts only. Its sessions are those of
`:pqc_partner`, which it sets up with the controller's identity and tells which devices it may talk to.

### 13.1 Requests

| Request | Reads | Answer when `:pqc_done` |
|---|---|---|
| `:pqc_controller_setup` | `key_id`: the identity; `length`: its ML-DSA-87 key's handle in `:pqc_signer` (0: none); `key`: that key's public half | `data`: the controller's fingerprint |
| `:pqc_controller_enroll` | | `key`: the new device's fingerprint; `data`: its manifest |
| `:pqc_controller_devices` | | `data`: the enrolled fingerprints; `length`: the epoch |
| `:pqc_controller_trust` | `key`: a device; `data`: fingerprints of enrolled devices it may talk to; `length`: their permissions | the device's answer |
| `:pqc_controller_rekey` | `key`: a device; `data`: empty or a fingerprint | the device's answer |
| `:pqc_controller_revoke` | `key`: a device; `data`: a fingerprint | the device's answer |
| `:pqc_controller_move` | `key`: a device; `data`: the new controller's encapsulation key; `info`: its ML-DSA-87 key or empty | the device's answer |
| `:pqc_controller_wipe` | `key`: a device | the device's answer; on `:pqc_done` it leaves the registry |
| `:pqc_controller_drop` | `key`: a device | it leaves the registry without being told |
| `:pqc_controller_token` | `key`: the temporary peer's encapsulation key; `length`: permissions; `key_id`: how many more commands at a device it survives | `data`: the token (§12.7) |

### 13.2 The epoch

The controller has **one epoch for all its devices**. Each command takes the next value, which is kept before the
command is sent, so no epoch is used twice, even across a restart. A token's last epoch is the current epoch plus
`key_id`.

### 13.3 Device answers

| Answer | Device's result |
|---|---|
| `:pqc_done` | 0 done |
| `:pqc_controller_old_epoch` | 1 |
| `:pqc_controller_malformed` | 2 |
| `:pqc_controller_device_store_failed` | 3 |

### 13.4 Other answers

`:pqc_controller_not_set_up`, `:pqc_controller_unknown_device`, `:pqc_controller_no_signing_key`, `:pqc_bad_key_length`,
`:pqc_controller_malformed` (a rekey or revoke whose `data` is not 0 or 48 bytes), an answer of `:pqc_partner` when a
command could not be sent, §4.4, §5.4.

### 13.5 Timing

A command waits for its device's answer. Silica has no clock, so there is no timeout: a program that gives up ends
the device's session (`:pqc_partner_end`) and drops or retries.

### 13.6 Kept records

| Kind | Handle | Record |
|---|---|---|
| 5 | 1 | identity handle (8) ‖ signing key handle (8) ‖ epoch (8) |
| 5 | 2 | the controller's ML-DSA-87 public key |
| 5 | 3 and up | a device: encapsulation key (1,568) ‖ manifest |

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
  the value is.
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
| `:pqc_controller_device_store_failed` | controller | the device could not keep the change |
| `:pqc_controller_malformed` | controller | the device found the command malformed, or the request was |
| `:pqc_controller_no_signing_key` | controller | a token, and no ML-DSA-87 key |
| `:pqc_controller_not_set_up` | controller | no setup yet |
| `:pqc_controller_old_epoch` | controller | the device has seen a later epoch |
| `:pqc_controller_unknown_device` | controller | a fingerprint not in the registry |
| `:pqc_data_too_short` | cipher, session, signer | shorter than a tag or a signature |
| `:pqc_done_initiator_unauthenticated` | session | done, but the responder does not yet know the initiator (§11.4) |
| `:pqc_gcm_key_used_up` | cipher | the key has used all its nonces |
| `:pqc_gcm_message_too_long` | cipher | over SP 800-38D's limit |
| `:pqc_gcm_tag_mismatch` | cipher, session | the message does not open |
| `:pqc_hkdf_output_too_long` | key_deriver | over 255 blocks |
| `:pqc_hmac_tag_mismatch` | key_deriver | the tag is not the message's |
| `:pqc_key_store_damaged`, `:pqc_key_store_full`, `:pqc_key_store_no_platform_key`, `:pqc_key_store_unavailable` | session, signer, partner, controller | §5.4 |
| `:pqc_key_store_not_ready` | session, signer, partner, controller | ask again (§4.4) |
| `:pqc_length_out_of_range` | key_deriver | a negative length |
| `:pqc_mldsa_context_too_long` | signer | a context over 255 bytes |
| `:pqc_mldsa_valid`, `:pqc_mldsa_invalid` | signer | the verdict of a verify |
| `:pqc_mlkem_bad_decapsulation_key` | kem, session | own key damaged in memory |
| `:pqc_mlkem_bad_encapsulation_key` | kem, session | a peer key fails FIPS 203 §7.2 |
| `:pqc_noise_bad_message_length` | session | a handshake message too short |
| `:pqc_noise_message_too_long` | session, partner | over 65,535 bytes |
| `:pqc_noise_out_of_turn` | session | the wrong step for this handle |
| `:pqc_noise_session_used_up` | session | 2^32 messages under one key |
| `:pqc_partner_bad_token` | partner | not a token of this version |
| `:pqc_partner_enrolled` | partner | setup with another identity once enrolled |
| `:pqc_partner_ended`, `:pqc_partner_link_down` | partner | the session ended before the message went |
| `:pqc_partner_manifest_too_long` | partner | a manifest over 2,048 bytes |
| `:pqc_partner_no_link` | partner | no link attached |
| `:pqc_partner_not_set_up` | partner | no setup, or wiped |
| `:pqc_partner_not_trusted` | partner | not the controller, not listed, not a temporary peer with a session |
| `:pqc_partner_refused` | partner | the peer refused the handshake (`length`: why) |
| `:pqc_partner_temporary` | partner (to the listener) | a message from a temporary peer |
| `:pqc_seal_takes_no_nonce` | cipher | a seal gave a nonce |
| `:pqc_tcp_unavailable` | TCP link | the listening address could not be bound |
| `:pqc_tcp_unreachable` | TCP link | the connection could not be made, or ended before it was up |
| `:pqc_unknown_key` | all that keep things | nothing under that handle |
| `:pqc_unknown_operation` | all | no such op |
