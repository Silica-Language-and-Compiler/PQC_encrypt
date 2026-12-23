# Boards as full, subservient partners

Status: design, 2026-12-09. Implemented since, on 2026-12-10: the handshake (pqKK, and pqIK beside it) and the session, as the module `lib/noise/pqc_pqnoise.silica` and the actor `:pqc_session` (see "The handshake as built"). On 2026-12-12 the partner protocol: frames, enrollment, trust lists, temporary peers and the controller (see "The partner protocol as built"). On 2026-12-17 the TCP link for hosts (see "The TCP link").

## Goal

Every device that uses this extension, whether a NUCLEO-L476RG, an ESP32-S3, or a Linux or macOS machine, can communicate with any other device using the CNSA 2.0 algorithms. Each one is:

- **A full partner.** It holds its own long-term keys, runs its own key exchange with a peer, and encrypts end to end. Session keys exist only on the two devices of a session. No device in between can read the traffic.
- **A subservient partner.** All trust comes from one **controller**. A device talks only to the peers its controller has approved, obeys commands only from its controller. It never vouches for another device.

A **gateway** that terminates the encryption on a board's behalf is not part of this design. A board behind such a gateway is only a dependent: the gateway sees its plaintext, and peers can trust only the gateway. A device that forwards frames between two links, such as an ESP32-S3 carrying a Nucleo's UART traffic onto Wi-Fi, is a **bridge**. It forwards ciphertext it cannot read.

## Layers

| Layer | Where | What |
|---|---|---|
| Shared | `lib/` | The algorithms; the partner protocol (handshake, sessions, enrollment, trust lists, controller commands); the controller role; the link interface |
| Board pack | `boards/<target>/` | Smaller versions of modules; link actors for the board's links; key storage; entropy notes; optional hardware; the pack's manifest |
| Variant | `boards/<target>/variants/<name>/` | A board of that kind with different or extra hardware, such as an ESP32-S3 with a secure element or a Nucleo with an add-on radio |

A build lays them over each other in that order: `lib/`, then the board pack, then the variant. A module with the same name in a later layer replaces the earlier one, and it must keep that module's interface. `tools/board_test.sh` already does the first overlay. Every difference between boards belongs in a pack or a variant, never in `lib/`.

Hosted targets are packs too. The TCP link is the same on macOS and Linux, so it is in `lib/links/`; a USB-serial link would be too.

### The pack manifest

Each pack and variant has a `pack.json` that says what it offers. `tools/package.py` reads it to build a package for one board, and the controller reads a device's manifest at enrollment.

```json
{
  "target": "STM32-L476RG_raw",
  "variant": null,
  "links": ["uart"],
  "roles": ["partner", "controller"],
  "sign": false,
  "key_store": "flash",
  "modules": ["cipher/pqc_aes256_gcm"]
}
```

- `links`: the link actors the pack provides (`uart`, `ble`, `wifi`, `tcp`, `usb_serial`).
- `roles`: `partner` always. `controller` if the device can store a registry. `bridge` if it has two or more links and forwards frames between them.
- `sign`: whether ML-DSA-87 signing fits (see "Signing a device's own data").
- `key_store`: where long-term keys are kept (`flash`, `efuse`, `secure_element`, `file`).
- `modules`: the modules the pack replaces.

## The link interface

The protocol never knows what carries its messages. It casts whole frames to a link actor, and the link actor casts each received frame back. A frame is at most 65,597 bytes (see "Frames" under "The partner protocol as built").

The link actor handles everything below a whole frame:

- **UART:** a length prefix and a CRC-32 per frame. The CRC catches line noise only. AES-GCM catches tampering.
- **BLE:** fragments of the connection's MTU (about 244 bytes) and reassembly.
- **Wi-Fi and TCP:** a length prefix on the stream.
- **Bridging:** a bridge passes frames from one link actor to another unchanged.

An ML-KEM-1024 public key and ciphertext are each 1,568 bytes, so a handshake message is about 3.2 KB. On BLE that is about 14 fragments.

## Identities and enrollment

Each device generates its own long-term ML-KEM-1024 key pair with `random_bytes`. The private key never leaves the device. A device that signs also generates an ML-DSA-87 key pair.

Enrollment happens once, before deployment. It is authenticated by two fingerprints that the application carries between the two machines out of band: the device's program is given the controller's fingerprint, and the controller's program the device's (decided 2026-12-22; see "Enrollment" under "The partner protocol as built"). The link the public keys then travel on may be a cable or a network.

1. The controller and the device exchange public keys over the link, and each compares the other's with the fingerprint its program expects. The device holds what the controller offered, and stores it only when the controller has confirmed it inside a session between the two (as built: "Enrollment", below). The controller's ML-KEM public key, so stored, is its **pin**.
2. The controller records the device in its registry: identity, public keys, manifest, and what the device may do.
3. From then on the device accepts commands only from a session with the pinned controller key.

A lost controller cannot be recovered over the air. Its devices must be enrolled again in a trusted setting.

## The handshake

**Decision (2026-12-09): adopt PQNoise's pqKK pattern exactly**, from *Post Quantum Noise* (Angel, Dowling, Hülsing, Schwabe and Weber, ACM CCS 2022). A homemade handshake is the most likely place for a serious flaw, so this design uses a published, analysed one, message for message, with no changes.

PQNoise is the Noise Protocol Framework with each Diffie-Hellman exchange replaced by a KEM. The paper proves its patterns secure in the fACCE model. Its pqKK pattern is for two parties that already know each other's long-term public keys, which is what enrollment and the controller's trust lists give every pair of devices.

### The protocol

The protocol name, which both sides hash in first and must agree on, is

```
Noise_pqKK_MLKEM1024_AESGCM_SHA512
```

- **Pattern:** pqKK, from Figure 2 of the paper:

  ```
  pqKK:
    -> s
    <- s
    ...
    -> skem, e
    <- ekem, skem
  ```

  The two lines before `...` say that each side knows the other's long-term key in advance. In message 1 the initiator encapsulates to the responder's long-term key (`skem`) and sends a fresh ephemeral public key (`e`). In message 2 the responder encapsulates to that ephemeral key (`ekem`) and to the initiator's long-term key (`skem`). Each shared secret is mixed into the chaining key as soon as both sides have it, and everything sent is hashed into the handshake hash. Once there is a key, a long-term public key, a ciphertext for a long-term key and the payload are sent encrypted. An ephemeral public key and a ciphertext for it are never encrypted, in PQNoise as in Noise. (This sentence first said that all keys and ciphertexts after the first shared secret are encrypted. That was wrong: see "The handshake as built".)
- **KEM:** ML-KEM-1024 for all three KEMs: the ephemeral one, the initiator's and the responder's.
- **AEAD:** AESGCM as the Noise specification defines it: AES-256-GCM with a 96-bit nonce of 32 zero bits followed by the 64-bit big-endian counter.
- **Hash:** SHA512 as the Noise specification defines it, with HMAC-SHA-512 for its HKDF.
- **Everything else** (the symmetric state, `MixHash`, `MixKey`, the encryption of handshake payloads, `Split` into one transport key for each direction) is the Noise specification's, as PQNoise prescribes. The paper names no particular hash or AEAD; Noise's AESGCM and SHA512 are standard Noise choices, and all of the above are CNSA 2.0 algorithms already in this extension.
- **The protocol-name convention** (`pqKK`, `MLKEM1024`) is the one the Clatter implementation uses. The paper itself does not define one.

### Cost

| | Initiator | Responder |
|---|---|---|
| KEM operations | 1 key generation, 1 encapsulation, 2 decapsulations | 1 decapsulation, 2 encapsulations |
| Time on a Nucleo | about 9.0 s | about 6.4 s |

There is one round trip. With empty payloads, message 1 is 3,152 bytes (a ciphertext, the ephemeral public key in the clear, and the tag of the empty payload) and message 2 is 3,168 bytes (a ciphertext in the clear, an encrypted ciphertext with its tag, and the tag of the empty payload).

### Security properties

From Table 2 of the paper, for pqKK:

- **The responder is authenticated to the initiator at stage 2**, when the initiator processes message 2.
- **The initiator is authenticated to the responder only at stage 3**, the first transport message from the initiator. Until the responder has received and decrypted that message, it must not treat the initiator as authenticated. In particular, it must not act on a controller command, or release anything meant only for that peer, before then.
- **Forward secrecy** comes from the ephemeral key: once the initiator erases its ephemeral private key, stealing both long-term keys later does not reveal the session.
- **Bad randomness.** Part of pqKK's confidentiality, when an attacker can learn a device's random numbers, relies on SEEC (static-ephemeral entropy combination). SEEC mixes a long-term secret into the random coins of every key generation and encapsulation. The paper leaves the construction to the implementer. Its own example, PRP-SEEC (Appendix E), encrypts the fresh random bytes under a long-term AES-256 key. This design uses PRP-SEEC with AES-256. Every device makes a SEEC key at enrollment and keeps it in its key store. It is used for nothing else. The ML-KEM module already takes its randomness from the caller (`keygen_from_seed`, `encaps_from_seed`), so SEEC needs no change to it. It needs a raw AES-256 block function, which `pqc_aes256_gcm` now exports. How PRP-SEEC was read is under "The handshake as built".

### What the protocol leaves to us

- **Telling the responder who is calling.** In pqKK nothing in message 1 identifies the initiator, but the responder needs the initiator's long-term key to build message 2. The initiator's identity therefore travels in the clear in the link frame, outside the handshake, and the responder looks it up in its trust list. This reveals who is calling to anyone listening.
- **Refusing strangers early is limited.** Anyone who has a device's public key can encapsulate to it, so a forged message 1 costs a Nucleo a decapsulation and two encapsulations, about 6.4 s, before it can tell the attempt is bogus at stage 3. Checking the identity in the frame against the trust list stops only identities that are not listed. A device must limit the rate of handshakes it accepts (see "Security considerations").
- **Reordering.** Noise's transport phase expects messages in order, with an implicit counter. That holds on UART and TCP. Links that reorder or drop messages, such as BLE and some Wi-Fi uses, need explicit counters. The choice will be made when those links are built, and recorded here.

### Testing it

The handshake must be tested against an independent implementation, not only against itself. Two exist: the authors' Go implementation, an extension of `nyquist`, and Clatter, a Rust crate that names ML-KEM-1024 among its KEMs and says it has not been audited. Whether either offers AES-GCM and SHA-512 with ML-KEM-1024 must be checked before choosing one. A test should run a full handshake between this extension and one of them, in both roles, and compare the handshake hash and the first transport messages.

This was done on 2026-12-10 with Clatter: see "How it was tested" under "The handshake as built".

### Why not KEMTLS

KEMTLS with pre-distributed keys (Schwabe, Stebila and Wiggers, ESORICS 2021) is the other analysed candidate. Its standards form, the Internet-Draft `draft-wiggers-tls-authkem-psk`, is an individual draft with no formal standing. Building it means TLS 1.3's record layer, extensions, transcript and key schedule, which is far more code for a Nucleo. The draft also leaves open whether to use plain KEMs or HPKE, and its early data can be replayed. pqKK needs only Noise's small state machine over modules that already exist here.

### The fingerprint option

With fingerprints in trust lists (see "Clusters"), the long-term keys are no longer known in advance, and pqKK cannot be used. The pattern is then pqXX, also from Figure 2:

```
pqXX:
  -> e
  <- ekem, s
  -> skem, s
  <- skem
```

It takes two round trips instead of one, with the same number of KEM operations on each side. Each side checks the long-term key it receives against the fingerprint in its trust list before going on.

## The handshake as built

Built on 2026-12-10, in Silica only: nothing in it calls, links or wraps code in another language.

| Part | Where | What |
|---|---|---|
| The protocol | `lib/noise/pqc_pqnoise.silica`, generated by `tools/gen_pqnoise.py` | pqKK and pqIK with ML-KEM-1024, AES-256-GCM and SHA-512; Noise's symmetric state; PRP-SEEC; the session's two keys and counters. Buffer functions, over `pqc_mlkem1024`, `pqc_aes256_gcm`, `pqc_sha512` and `pqc_hkdf` |
| The actor | `lib/actors/pqc_session.silica`, registered as `:pqc_session`, in the group `PqcKeys` | Keeps identities, handshakes and sessions under handles, and offers every step by message. Its header lists the requests and answers |
| Tests | `tests/pqnoise_kat/`, `tests/session_actor_kat/` | See "How it was tested" |

### pqIK beside pqKK

pqKK needs each side to know the other's long-term key before the first message. Where the responder cannot know every caller in advance, PQNoise's pqIK is the pattern (Figure 2 of the paper):

```
pqIK:
  <- s
  ...
  -> skem, e, s
  <- ekem, skem
```

It is pqKK with one difference: the initiator's long-term key is not known to the responder in advance and travels in message 1, encrypted under the key that the first `skem` gives. Its protocol name is `Noise_pqIK_MLKEM1024_AESGCM_SHA512`. The KEM operations, the single round trip and, by Table 2 of the paper, the stages at which each side is authenticated are those of pqKK. With an empty payload, message 1 is 4,736 bytes; message 2 is as in pqKK.

The key a pqIK responder reads out of message 1 is only a claim until the initiator's first transport message opens. The paper says the I patterns are for an initiator that "does not require anonymity": the key is hidden from an eavesdropper, but someone who later steals the responder's long-term key can read it out of a recorded message 1.

### The tokens, exactly

The paper gives the rules for the tokens in words (section 2.1 and Algorithm 1): keys and secrets are mixed in as in Noise; ephemeral public keys and the ciphertexts for them are never encrypted; a ciphertext for a long-term key is encrypted once there is a key. It leaves the exact calls on Noise's symmetric state to implementations. What is built is:

| Token | What the writer does |
|---|---|
| `e` | makes an ML-KEM-1024 key pair; sends the public key in the clear; `MixHash(public key)` |
| `s` | `EncryptAndHash(its long-term public key)` |
| `ekem` | encapsulates to the peer's ephemeral key; sends the ciphertext in the clear; `MixHash(ciphertext)`; `MixKey(shared secret)` |
| `skem` | encapsulates to the peer's long-term key; `EncryptAndHash(ciphertext)`; `MixKeyAndHash(shared secret)` |
| end of a message | `EncryptAndHash(payload)` |

`EncryptAndHash` encrypts only once a key exists, so the first `skem` ciphertext of a handshake is sent in the clear. Before the first message come `MixHash(prologue)` and `MixHash` of each key known in advance, the initiator's first; after the last, Noise's `Split`. The handshake hash and the chaining key are 64 bytes, and a cipher key is the first 32 bytes of an HKDF output, as Noise says for a 64-byte hash.

These calls are the ones of the PQNoise authors' own implementation (the Go package `nyquist`, branch `experimental/pqnoise` on gitlab.com/yawning/nyquist, file `handshakestate_kem.go`) and of Clatter (`src/handshakestate/pq.rs`, version 2.3.0), which were read side by side and agree in every token.

### Decisions made while building, and what the design had wrong

- **The paper's appendix is not this wire format.** Appendix G of the paper (Algorithms 13 and 19) writes the patterns in a more abstract form: the ephemeral public key is put into the same encrypted payload as the message, the pre-shared long-term keys are not hashed in, there is no prologue, and the last shared secret gives the two session keys directly instead of going through `MixKey` and `Split`. That form cannot be the Noise instantiation, and the paper's own text and its authors' code differ from it in each of these points. This design decided for "PQNoise with Noise's symmetric state", so what is built follows the text of section 2.1 and the authors' code. **For the owner to know:** the security proofs of the paper are written over its abstract description; no analysis of the exact byte format exists, here or in the other two implementations.
- **The earlier description of encryption was wrong.** This document said that public keys and ciphertexts after the first shared secret are encrypted. The ephemeral public key (in message 1) and the ciphertext for it (in message 2) are sent in the clear. It is corrected above. The design's message sizes were right.
- **The prologue is offered.** Noise's prologue is part of its symmetric state, so `begin` takes one (it may be empty). Two programs that use different prologues cannot complete a handshake, which keeps two uses of one key pair apart.
- **PRP-SEEC, as read.** The paper defines `GenRand(sk, r) = PRP.enc(sk, r)` and leaves the permutation and its width open. Built here: `r` is 96 bytes from `random_bytes`, and the coins are AES-256 under the SEEC key applied to each of its six 16-byte blocks. That is a permutation of the whole string, so random bytes that are good stay uniformly random; and with a secret SEEC key the coins cannot be told from random as long as no 16-byte block of `r` repeats. It is not a pseudorandom permutation of the whole string. The authors' code uses the wide-block mode EME over AES for that; EME would be one more algorithm to write and test, and is no NIST mode. The difference shows only when the random source repeats 16-byte blocks. **For the owner to decide** whether that is enough. The first 32 coins go to the first encapsulation of a message; the next 64 to the ephemeral key pair (message 1) or the next 32 to the second encapsulation (message 2). The long-term key pair and the SEEC key themselves are made from plain `random_bytes`, as the paper says.
- **Long-term secrets are generated in the extension, are held only there, and cannot be loaded or read by an application** (the owner's rule, 2026-12-10). A party's own key pair, with its SEEC key, is an *identity*: `:pqc_session_new_identity` makes both from `random_bytes`, keeps them, and answers with the public key and a handle. No request takes a long-term secret in or gives one out, as a seed, a key or in any wrapping. The peer's long-term key is public bytes in a request. The key pairs of `:pqc_kem` are not used: a long-term key should serve one purpose, and the handshake needs the key and the SEEC key together in one actor. **The key store keeps them** (docs/key-store.md, 2026-12-11). An identity is made from a 64-byte seed (FIPS 203 `d ‖ z`) and a SEEC key. Both go to `:pqc_key_store` as a hand-over with the group's token, are wrapped with AES-256-GCM under a key-encryption key the platform holds, and come back to `:pqc_session` the same way when it starts. On macOS the store is a file and the key-encryption keys are Keychain items, so identities survive the program. On Linux too (since 2026-12-12) the KEKs are kept by the platform, in a TPM 2.0. On the boards the store is in memory for now, so identities survive a restart of `:pqc_session` but not of the program, and there the application must still treat a restarted program as a new identity.
- **When the responder may trust the initiator** is visible in every answer: `:pqc_session` answers a responder `:pqc_done_initiator_unauthenticated` in place of `:pqc_done` until the responder has opened a transport message. A replayed message 1 is read and answered like a fresh one, as Noise and PQNoise intend; whoever replayed it cannot produce a transport message.
- **A transport message that fails does not end the session by itself** (decided 2026-12-10: follow Noise). The actor follows the Noise specification: the message is refused, nothing is decrypted, and the counter stays, so the message that is due still opens. Ending the session is the program's choice (`:pqc_forget_key`), because on some links a damaged frame is not an attack.
- **A direction's key is used for at most 2^32 messages** (decided 2026-12-10). That is the bound of NIST SP 800-38D for an AES-GCM key, and `:pqc_session` enforces it: after 4,294,967,296 messages sealed, or opened, under one key it answers `:pqc_noise_session_used_up`, and the program starts a new session. The buffer functions of `pqc_pqnoise` keep only Noise's own limit, the counter 2^64 - 1. No test reaches 2^32 messages, so the actor's refusal is not exercised.
- **The byte format is the Noise-style one, and that is accepted** (decided 2026-12-10). The paper's proofs are over its abstract form; the format here is the one both independent implementations use.
- **SEEC stays the simple form** (decided 2026-12-10): AES-256 on each 16-byte block of the random bytes, not a wide-block mode.
- **One handle, then the session.** A handshake's handle names the session once the handshake is done. A responder's handshake that fails is over and its handle is forgotten; an initiator's stays as it was through a message 2 that does not open, so that a false one cannot end it (2026-12-19); a request that is merely wrong (out of turn, a bad length) changes nothing.
- **Erasing.** The ephemeral decapsulation key, the copy of the long-term key and the SEEC key are cleared from the handshake state as soon as the last step that needs them is done, and the whole state is cleared by `Split` or by a failed step.

### What protects each payload

From Table 2 of the paper, where a message's number is its stage. It is the same for pqKK and pqIK.

| | Secret from | Forward secrecy | The reader knows who wrote it | Can be replayed |
|---|---|---|---|---|
| Payload of message 1 | everyone but the holder of the responder's long-term key | No: whoever later gets the responder's long-term key reads it from a recording | No: anyone who has the responder's public key can write a message 1 | Yes: a recorded message 1 is read again, payload included |
| Payload of message 2 | everyone but the holder of the initiator's long-term key who also holds the ephemeral key | Yes, once the initiator has erased the ephemeral key, which it does on reading message 2 | Yes: the initiator knows the responder wrote it | No: it answers one ephemeral key |
| Transport messages | everyone but the two parties | Yes | Yes, in both directions, once the responder has opened its first | No: each opens once, in order |

- An application that puts something in the payload of message 1 that must be used only once, such as a token, **must refuse repeats itself** (`:pqc_partner` does, with its watchword: "The watchword"). In pqIK the same weak protection is all that covers the initiator's long-term public key on its way.
- The responder writes the payload of message 2 before it knows who the initiator is. Only the holder of the initiator's key can read it, but the responder should put nothing there that is meant for a peer it has authenticated.

### What the handshake and the session do not include

- **No link.** They take bytes and give bytes, and nothing in them knows of UART, TCP or frames. A message is at most 65,535 bytes, Noise's limit, so a transport plaintext is at most 65,519; a longer one is refused with `:pqc_noise_message_too_long`, and there is no smaller limit. Cutting larger data into messages is the application's work.
- **No controller.** They are usable alone. There is no trust list, enrollment or registry in or behind them: the application decides whom to trust, and gives the peer's long-term public key (pqKK) or is given it by the handshake (pqIK).
- **A peer's key can be checked on its own.** `:pqc_session_check_peer_key` is the check of FIPS 203 section 7.2 that encapsulation makes first (`pqc_mlkem1024@check_encapsulation_key`, which `encaps` now calls), so an application can refuse a bad key when it first receives it.
- **Ending a session forgets everything.** `:pqc_forget_key` on a session's handle removes both directions' keys and counters and the handshake hash, which is all a session holds: the chaining key and the ephemeral key were erased when the handshake finished. The same request abandons a handshake that has begun, and a failed handshake is removed when it fails. Afterwards the handle names nothing, and a message sealed for that session cannot be opened.

### How it was tested

- **`tests/pqnoise_kat`** (483 lines, compared byte for byte): the module against a reference in Python written from the Noise specification and the paper (`pqnoise_ref.py`, an interpreter of token lists, so it shares no structure with the module). 67 scenarios with long-term keys from seeds and fixed random bytes: for each pattern a whole handshake with and without a prologue and payloads, every message, the coins after SEEC, the handshake hash on both sides, transport messages both ways, and the longest messages Noise allows; a byte changed at every kind of place in each message; the two sides disagreeing about a key, the prologue or the pattern; keys that fail ML-KEM's check; buffers of impossible lengths; then a session's refusals (out of order, altered, replayed, too long, the counter's last value and its end), every step asked for at the wrong time, and handshakes with random bytes from the system. Run on macOS (Apple Silicon) only.
- **`tests/session_actor_kat`** (80 lines): two parties in one program, through the hosted package, by messages only: pqKK and pqIK, payloads and transport messages both ways, every refusal of the actor, a transport message of the longest length Noise allows and one a byte longer, a session and a handshake forgotten (after which what was sealed for the session cannot be opened), and a peer's key checked on its own. The handshakes there use random bytes, so the test checks answers, lengths, plaintexts and that both sides hold the same handshake hash, not the bytes of messages.
- **Against Clatter.** The reference's four whole handshakes (pqKK and pqIK, each with and without a prologue and payloads) were run through Clatter 2.3.0 (with RustCrypto's `ml-kem` 0.2.3, `aes-gcm` 0.10.3 and `sha2` 0.10.9), given the same long-term keys and the same coins through a random source that hands out bytes from a file. Every message, the payloads as read, both handshake hashes and two transport messages each way are the same bytes: 44 values. The Silica module prints the same bytes as the reference, so a handshake between this extension and Clatter, in either role, exchanges exactly these messages. Clatter was built outside this repository and nothing here needs it: its output is kept as `tests/pqnoise_kat/clatter_transcript.txt`, and `python3 tests/pqnoise_kat/expected.py --self-check` compares the reference with it. Clatter has no SEEC; SEEC changes only where a side's coins come from, which the other side cannot see.
- **Not tested:** two programs over a link (there is no link yet); Linux; any board. On the Nucleo `:pqc_session` makes identities and the first message of a handshake, and runs out of memory when the second party of the same program reads it (2026-12-17, `tests/session_board_kat`; [boards.md](boards.md), "The session actor on the Nucleo"). The Nucleo package with every actor compiles (`make package_check`). The authors' Go code was read, not run: it offers Kyber, not ML-KEM, so its bytes would differ.

## Sessions

After the handshake, Noise's `Split` gives one AES-256-GCM key for each direction, and each message uses the next value of that direction's 64-bit counter as its nonce, as the Noise specification defines it.

- A counter never repeats within a session. On links that deliver in order, the counter is implicit. A message that fails to decrypt is refused and the session goes on, as Noise specifies; ending it is the program's choice.
- A session ends, and a new handshake starts, after 2^32 messages, after a command from the controller, or when either side restarts. Counters are never stored, because a restart always means a new session and so new keys.
- Neither board has a reliable clock, so nothing depends on time. Ordering uses counters and the controller's epoch numbers.

## The controller

The controller role is shared code in `lib/`, so any device whose manifest lists `controller` can hold it. It uses only what every partner already has (ML-KEM, HKDF, SHA-384, AES-GCM) plus storage for its registry. It does not need ML-DSA.

The controller sends its commands over its own authenticated session with each device. Each command carries an epoch number that only increases, and a device ignores any epoch it has already seen.

| Command | Effect on the device |
|---|---|
| `trust_list` | Replaces the list of peers it may talk to: each peer's identity, ML-KEM public key, ML-DSA public key if the peer signs, and permissions |
| `rekey` | Ends a named session, or all of them, and starts new handshakes |
| `revoke` | Removes a peer and ends any session with it at once |
| `new_controller` | Replaces the controller pin with a new controller's key. This is how the role moves to another device. The trust list is emptied, and every session the old controller authorised (its own, listed peers', temporary peers') ends |
| `wipe` | Erases the device's keys and pins. The device must then be enrolled again |

The controller also sends trust lists to both sides of any pair it approves, so each knows the other's public key before their first handshake.

## The partner protocol as built (step 2)

Decided 2026-12-11 and 2026-12-12; this section is what is built, and where it differs from the sections above, it
is the one that holds. Hosts first: the boards take the same code once it fits (docs/needed-silica-changes.md,
items 20 and 21). The protocol is optional. A program that decides trust itself, as BEES does, uses
`:pqc_session` alone and never starts any of this.

### Who does what

| Actor | Holds | Does |
|---|---|---|
| `:pqc_session` (exists) | identities, handshakes, sessions | pqKK and pqIK, sealing and opening |
| `:pqc_partner` | the device's identity handle, the controller pin, the epoch, the trust list, the sessions with peers and what waits for them | turns frames into requests to `:pqc_session` and back; obeys the controller |
| `:pqc_controller` | the registry of enrolled devices and the controller's epoch | enrolls devices, sends commands, issues tokens for temporary peers |
| `:pqc_partner_store` | kinds 3, 4 and 5 of "What is kept" | the key store's code over a second file, `pqc_partner.sildat` |
| the link | nothing secret | carries whole frames; the program's, or `lib/links/dangerous_pqc_tcp_link.silica` on hosts |

All four are in the group PqcKeys. `:pqc_partner` and `:pqc_controller` hold no secret: they name the device's
identity by its handle in `:pqc_session` and the controller's signing key by its handle in `:pqc_signer`, as a
program does. They are in the group because they use its hand-over token to talk to the partner store and to
each other, so that a program cannot imitate those messages. Their state is not a key table: like the key store,
the group's helper adds them as children of their own kind.

**Why a second store.** A store's file has a fixed size, and the store refuses a file of another size
(`:link_down, :mismatch`), so making `pqc_keys.sildat` larger would lose every identity kept in it. The records
of the partner protocol need more room than 64 KB: a trust list holds one ML-KEM key of 1,568 bytes for each
peer, and a change rewrites every record (see "Rollback"). `pqc_partner.sildat` is 1 MiB, which holds about 240
trust-list entries or registry entries. The identity store stays as it is.

### A device's name: its fingerprint

A device is named by **SHA-384 of its ML-KEM-1024 encapsulation key** (48 bytes). The name is public and needs no
secret. Frames, trust lists and the registry use it. In pqKK a peer's whole key is still needed, so a trust list
holds keys, and the fingerprint only names them (unlike "Fingerprints in place of keys").

### Frames

A frame is what a link carries. Every integer is big-endian.

| Bytes | Field |
|---|---|
| 1 | version, 1 |
| 1 | type: 1 pqKK message 1 with its tag, 2 message 2, 3 transport message, 4 enrollment offer, 5 enrollment answer, 6 refusal, 7 pqIK message 1 (a temporary peer) after the device's watchword, 8 call, 9 challenge, 10 hail (a temporary peer), 11 watchword |
| 48 | the sender's fingerprint |
| 8 | the session number, which the initiator draws at random (0 in frames 4, 5, 9 and 11) |
| 4 | the length of the body |
| n | the body: a PQNoise message (message 1 of pqKK followed by a tag of 48 bytes; message 1 of pqIK after the watchword's 8 bytes), an enrollment record, one byte for a refusal, nothing for a call or a hail, an ML-KEM-1024 ciphertext for a challenge, 8 bytes for a watchword |

A body is at most 65,535 bytes, Noise's limit, so a frame is at most **65,597 bytes**. That replaces the 4,096
of "The link interface", which is too small for one handshake message (3,152 to 4,736 bytes, and more with a
token). A link that needs smaller pieces cuts a frame and joins it again itself, as BLE must.

A refusal's byte says why: 1 the sender is not trusted, 2 the device is busy with another handshake, 3 the device
is already enrolled, 4 there is no such session, 5 the token is not good. A refusal is not authenticated: anyone
who has seen a session number can send one. So it ends nothing, neither a session nor a handshake: see "What a
frame can do" and "Time".

**The header is bound to the handshake.** The prologue of every handshake is
`"PQC_encrypt partner v1" ‖ initiator fingerprint ‖ responder fingerprint ‖ session number`, so a handshake whose
frames had their fingerprints or session number changed on the way does not complete. A transport frame's header
is not authenticated by itself: changing it only sends the message to a session that cannot open it.

**The link.** It attaches itself with `:pqc_link_attach` and gives the partner every frame it receives as
`:pqc_link_frame`. The partner casts `:pqc_link_send` to it with the frame and the fingerprint it is for (empty
for "whoever is on the cable", in enrollment). When it loses a peer it says `:pqc_link_down`. A link that keeps
several connections which anyone can open (the TCP link) names the connection of every frame it gives the
partner (`key_id`); the partner sends what it answers back with that number, and when a handshake is finished and
the peer authenticated it tells the link that the connection is that peer's (`:pqc_link_bound`). That is the only
thing a link is told about who is on a connection: a frame's sender field proves nothing. A link with one cable
names no connection (0), and none of this concerns it.

### What a transport message carries

Its plaintext begins with one byte, the channel: 0 a program's data, 1 a controller command, 2 the answer to a
command, 3 the initiator's confirmation, 4 a probe and 5 its answer (both empty; see "Time"), 6 a controller's
confirmation of its enrollment offer and 7 the device's answer to it (see "Enrollment"). So a program's
message is at most 65,518 bytes.

The initiator sends a **confirmation**, an empty message on channel 3, as soon as its handshake is finished. That
is the responder's stage 3 (see "Security properties"), so the responder knows who called at once and does not
wait for the initiator to have something to say. Before the confirmation opens, the responder delivers nothing
and obeys nothing from that session, and messages waiting for that peer stay waiting.

### Sessions between partners

- **pqKK** between devices whose trust lists hold each other, and between a device and its controller. Message
  1 and message 2 carry empty payloads.
- **One session per peer.** A device begins a handshake with a peer only when it holds nothing with that peer.
  If two devices begin at once, the handshake begun by the device whose fingerprint is lower, byte by byte, goes
  on: the lower device drops the other's message 1, and the higher keeps its own handshake until the lower's is
  confirmed, and abandons it then.
- **A pqKK handshake begins with a call**, so that the responder reads message 1 only from the peer itself: see
  "The call" below. A responder refuses a call and a message 1 from a fingerprint that is neither its controller's
  nor in its trust list before any work (refusal 1). Listed peers' handshakes are read side by side, at most one
  for each peer.
- **What a message waits for.** A message for a peer with no session waits while a handshake is under way that
  the device began, or that a listed peer began (which is held only once its tag was checked, so it is the
  peer's). It does not wait for a temporary peer's handshake: a pqIK message 1 proves nothing until its
  confirmation opens, and anyone who has hailed the device has its watchword and can make it hold one for a
  moment under any fingerprint, a listed peer's and the controller's included. Before 2026-12-19 (second review)
  such a frame, arriving just before the program's message, left the message waiting with no handshake of the
  device's own and no answer. Now the device begins its handshake as if the unproved one were not there, and
  whatever ends a handshake a peer began without a session (it failed, or its time is up) lets what waited begin
  one or be answered.
- A transport message that does not open is dropped, and the session goes on (as `:pqc_session` does).
- A session ends when the program ends it, when the link loses the peer, on `rekey` or `revoke`, when a trust list
  no longer holds the peer, on `new_controller` (everything the old controller authorised: see "Commands from the
  controller") and `wipe`, when either side restarts (or `:pqc_session` alone: the partner forgets a session
  that `:pqc_session` no longer has when a seal or an open in it says so, and tells the listener), and
  when a new handshake with the same peer is finished and authenticated, and when the peer does not answer a probe
  inside it ("Time"). Nothing of a session is kept.

#### The call: a challenge before message 1

PQNoise's message 1 can be made by anyone who has the two public keys. The responder learns who made it only from
the confirmation, after it has done the ML-KEM work and holds a handshake. Until 2026-12-19 that left three things
to someone on the link who holds no key: keeping the responder busy; putting a false handshake in the place of a
peer's real one before its confirmation (one unconfirmed handshake is held for a peer); and, where a device held
no session with a peer, making its messages for that peer wait for a confirmation that never came. A clock alone
does not close them (whoever sends again after each limit keeps them open), so the handshake has two frames more,
before PQNoise's and outside it:

```
initiator                                              responder
  call (8): session number, no body             →
                                                ←      challenge (9): ct (1,568 bytes)
  message 1 (1): PQNoise message 1 ‖ tag (48)   →
                                                ←      message 2 (2)
  confirmation (3, channel 3)                   →
```

- The **challenge** is an ML-KEM-1024 ciphertext the responder encapsulated to the caller's long-term key, the
  one its controller listed. It makes one for a fingerprint when that fingerprint first calls, and sends the same
  one to every call until a message 1 has used it or its time is up: a challenge lasts 16 ticks from the
  fingerprint's first call, and is also forgotten when a check under it finds its key gone from
  `:pqc_key_deriver` (which was started again). The next call has a new one made. So a call, which anyone can send, costs the responder nothing
  but sending 1,630 bytes, at most 4 times a second for one fingerprint.
- The **tag** is HMAC-SHA-384 over the session number and PQNoise's message 1, under a key derived with
  HKDF-SHA-384 from the challenge's shared secret (salt `"PQC_encrypt partner v1 call"`, info the initiator's
  fingerprint and then the responder's, 48 bytes). Only the holder of the caller's decapsulation key can make it.
- The responder checks the tag first, with one HMAC, and drops a message 1 that fails: no ML-KEM work, no
  handshake, nothing waits and nothing gives way. When the tag is good it forgets the challenge, so neither that
  message 1 nor a recording of it is taken again, and reads the message as before.
- The initiator sends its call again every second until message 2 is read. A false challenge costs it one
  decapsulation and a message 1 that its peer drops; it answers at most 4 between two calls.
- PQNoise is as published: the same two messages, prologue and keys. The handshake's own authentication does not
  rest on the tag; the tag only decides whether the responder spends anything on a message 1. The algorithms are
  CNSA 2.0's (ML-KEM-1024, HKDF and HMAC with SHA-384). The secrets are where the extension keeps secrets
  (`:pqc_kem`, `:pqc_session`, `:pqc_key_deriver`); `:pqc_partner` handles ciphertexts, tags and handles.
- pqIK has no call. The responder does not know a temporary peer's key before it has read message 1, so there is
  nothing to encapsulate to: it reads one pqIK message 1 at a time (refusal 2 for another meanwhile; the caller
  hails again every second and sends its message 1 again when it is answered). It has the watchword instead (next).

#### The watchword: a recorded message 1 of pqIK

PQNoise reads a recorded message 1 again, and a token is good until an epoch passes it. Without more, every message 1
a temporary peer ever sent could be sent again by anyone and would be read and found good; before 2026-12-19 such a
recording took the place of that peer's handshake that waited for its confirmation (specification §12.5.4).

- The device has a **watchword**: a random number it draws when it starts. A temporary peer **hails** (type 10) and
  is sent it (type 11); message 1 goes after the watchword in the frame (type 7), and the watchword is the last
  part of the handshake's prologue. PQNoise's pqIK is as published.
- The device reads a pqIK message 1 only when the frame's watchword is its own now and it has not taken that message
  before. It remembers, for the watchword of now, the fingerprint and session number of each message 1 whose token
  was good; with 32 remembered it draws a new watchword and forgets them, since the watchword refuses them then. A
  restart draws another. So the memory is 32 entries of 56 bytes, nothing is kept in a store, and a message 1 the
  device took once is never read again.
- No handshake of a temporary peer gives way to another: a message 1 with a good token is held beside that
  fingerprint's session and beside one other handshake that waits (a third is refused, 2), and becomes the session
  when its confirmation opens.
- A memory of what was read cannot do this alone and stay bounded (what it forgets is good again, or what fills it
  locks the peer out, and a restart empties it); giving way only on confirmation stops the displacement but lets
  recordings fill the places of handshakes that wait; a counter needs both sides to keep state. The specification
  gives the reasons in full.

#### Time

Silica gives an actor no clock, but it has `send_after`: `:pqc_partner` sends itself a tick every second while it
holds something that has a time, and counts them (specification §12.5.3).

- A handshake a device began ends by itself when message 2 is not read within 8 ticks: what waited for it is
  answered `:pqc_partner_no_answer`.
- A handshake a peer began is forgotten when its confirmation does not open within 12 ticks; messages that waited
  for it then begin a handshake of the device's own.
- A challenge kept for a caller is forgotten after 16 ticks, with its key, whether or not it was used or even
  finished: a caller still calling is sent a new one.
- At the start, when `:pqc_session` has not been given its identities back yet as the partner asks for the
  device's key, the partner asks again every tick until it is answered.
- **A refusal ends nothing.** One that names a handshake the device began is noted, and its reason is given with
  `:pqc_partner_no_answer` if the handshake then runs out of time. A false refusal costs nothing; a true one costs
  the program 8 seconds.
- **The probe.** Refusal 4 with a session's number may be true (the peer was started again) or anyone's. The
  device asks the peer inside the session: an empty message on channel 4, which a peer that has the session
  answers on channel 5. An answer that opens can only be the peer's, and then the program hears nothing. If none
  opens within 4 ticks the session is ended and the listener is told (`:pqc_partner_no_session`). It is ended
  rather than left because whatever was sent in it afterwards would be read by nobody; ended, the next message to
  a peer the device may call begins a new handshake, and a temporary peer's program calls again. Only silence
  causes this, so someone who can only add frames to the link cannot. One probe is out at a time for a session,
  and at most one goes a second.

#### What a frame can do

Frames come from a link, and whoever can reach the link can send any frame under any fingerprint, having seen
every frame. Nothing such a frame says ends or replaces a session (decided 2026-12-19; before, a message 1 under a
peer's fingerprint replaced its session at once, and refusal 4 with the session's number ended it, so anyone on
the network could cut a device off from its controller whenever they liked), and nothing it says stops a
handshake or makes a message wait (the call and the limits of time, the same day):

- **Message 1 ends nothing, and a false one is not read.** Without the tag of the challenge it is dropped. With
  it, while the device has a session or a handshake of its own with that peer, it is read and answered as a
  handshake *beside* it. The session goes on carrying messages. The new session takes its place only when the
  initiator's **confirmation** opens in it, which is the moment the responder knows who began it. A device holds
  at most one such unconfirmed handshake for a peer: the peer's later message 1 takes the place of its earlier
  one. A message 1 that repeats the session number of something held with that peer is dropped.
- **A message 2 that does not open ends nothing.** `:pqc_session` reads message 2 in a copy of the handshake, and
  the handshake stays as it was when the message is not the responder's; the responder's own is read when it comes.
- **A message that does not open ends nothing**, whether altered, sent again, out of order or forged. It is
  dropped. `:pqc_session` moves no counter for it (Noise's rule: a failed decryption leaves the nonce where it
  was), so the message that is due still opens. A frame that names no session of that peer is dropped too.
- **A refusal ends nothing** ("Time").
- **A device that lost a session says so with a handshake, not a refusal.** A device that is started again holds
  no sessions, while its peers still do. When a transport message arrives from a peer it holds nothing with, and
  it may talk to that peer (its controller, a listed peer), it begins a handshake with it. The peer can check
  that, and replaces its old session when the new one is finished. Only for a peer it cannot call (a temporary
  peer, a stranger) does it still answer refusal 4, which that peer checks with a probe.

What is left to someone who can read the link and put frames on it without a key is work in proportion to the
frames sent, which ends when they do: one HMAC for a false message 1, a decapsulation for a false challenge (at
most 4 a second, and only at a device that is calling), at most two for a false message 2, one for a pqIK message
1. Two things beyond that. Someone who, after every call of a handshake and before the responder's challenge
arrives, puts 4 false challenges on the link keeps that one handshake from being answered for as long as they
keep it up; the program is told after 8 seconds and sends again. The same goes for a temporary peer's call and
a false watchword after each of its hails. A recorded pqIK message 1 that the device took does nothing. One it
never took (the link lost it, or the device was busy until the caller gave up) is read once if it is sent while
the watchword is the same, and holds one of that fingerprint's two places for at most 12 seconds; someone who
holds a temporary peer's token and public key can hold both places with messages 1 of their own, which cannot be
confirmed, for as long as they send them. Neither takes the place of a session or a handshake. A session depends on no frame being lost, because its counters are
implicit: a link that loses one reports the peer down, and someone who can remove frames from a link can stop
anything on it.
- There is no limit on how many sessions are held, as in `:pqc_session`; the link or the program limits
  connections.

### Temporary peers (pqIK and tokens)

A device can also be called by a peer that is not in its trust list, if that peer has a **token** from the
device's controller.

```
token = version 1 (1) ‖ controller fingerprint (48) ‖ the peer's encapsulation key (1,568)
        ‖ permissions (8) ‖ last epoch (8) ‖ ML-DSA-87 signature of the 1,633 bytes before it (4,627)
```

The signature is pure ML-DSA-87 (FIPS 204) with the context `PQC_encrypt token v1`, under the controller's
ML-DSA-87 key, which the device was given with its pin. A token is 6,260 bytes.

- **The handshake is pqIK** (frame type 7), with the token as the payload of message 1. The token is thus
  encrypted, so an eavesdropper does not learn the temporary peer's key, which is what pqIK is for. The peer
  hails the device first and makes message 1 with the device's watchword ("The watchword").
- **The device checks**, after reading message 1 (one decapsulation) and before any other ML-KEM work: that the
  key message 1 carried hashes to the frame's sender fingerprint; that the token names its controller and that
  same key; that its epoch is not past the token's last epoch; and the signature (through `:pqc_signer`). A device
  whose pin came without an ML-DSA key refuses every token (refusal 5). One that fails is refused the same way,
  and the handshake is forgotten.
- **How long it lasts.** Silica has no clock, and neither board has one, so a token ends **by the controller's
  epoch**: it is good while the device's epoch is not past its last epoch. Every command raises the device's
  epoch, so the controller ends a token at a device by sending that device any command. When a device's epoch
  passes a token's, its session with that peer ends at once. Nothing about a temporary peer is kept across a
  restart.
- **What it may do** is what the token's permissions say. The partner does not read them: it hands them to the
  program with every message from that peer, as it does a trusted peer's.
- **The temporary peer's side.** It has an identity and a partner set up, needs no pin, and calls with
  `:pqc_partner_call`, giving the device's encapsulation key and its token. It must have the device's key from
  somewhere it trusts, such as its controller.

### Enrollment

Frames 4 and 5 travel in the clear, on whatever the link is, and anyone who reaches the link can send them. An
enrollment is authenticated by the fingerprints the two programs exchange **out of band**: the extension compares
them with the keys in the frames, and carrying them between the two machines is the application's job (a label, a
QR code, a provisioning record). Each program is given its own fingerprint by its setup, and gives the other's:

0. The device's program **arms** enrollment with the fingerprint of the controller it expects
   (`:pqc_partner_expect_controller`), and the controller's program names the device it expects
   (`:pqc_controller_enroll`, `key`).
1. The controller sends an **offer**: its encapsulation key, the length of its ML-DSA-87 public key (2 bytes,
   0 or 2,592) and the key, a random 8-byte enrollment number, and **its epoch** (8 bytes).
2. A device that is set up, has no pin and is armed for the fingerprint the offer comes under (the offer's
   encapsulation key must hash to it) **holds** the offer, in memory, in the place of one it held before, and
   answers with its encapsulation key, the same number, and its manifest (at most 2,048 bytes, given by the
   program at setup). It stays armed, and it has no controller yet. A device that has a pin refuses an offer
   (refusal 3); a device that is not armed, or is armed for another fingerprint, refuses it as it refuses a
   stranger (refusal 1), and nothing changes: an armed device stays armed. Only `wipe` and `new_controller`
   change the pin.
3. The controller checks the number, and that the answer's key has the fingerprint its program expected and its
   manifest is at most 2,048 bytes. Otherwise it registers nothing and tells its program why
   (`:pqc_controller_unexpected_device` with the fingerprint that answered, `:pqc_partner_manifest_too_long`).
4. The controller begins a pqKK session with the device (the device answers the call of the fingerprint whose
   offer it holds, with the encapsulation key the offer carries), and **confirms** its offer in it: a transport
   message on channel 6 with the SHA-384 of the body of the offer as it sent it.
5. The device compares that with the SHA-384 of the offer it holds, and answers on channel 7 with one byte.
   The same: it makes its **pin** of the offer (the controller's keys, and the offer's epoch as its own), writes
   it to the partner store, and only when that is durable answers 0 and tells its listener
   `:pqc_partner_enrolled`; if the store refuses, it answers 3 and reads its records back. Not the same: it
   answers 1, drops the offer, is **no longer armed**, ends the session, and tells its listener
   `:pqc_partner_enrollment_rejected`. No offer held (a pin, a restart, a new arming since): it answers 2.
6. On 0 the controller records the device in its registry, and when its store has that tells its program the
   device's fingerprint and manifest. On anything else, or when the session cannot be had, it registers nothing,
   ends the session, and tells its program (`:pqc_controller_enrollment_rejected` with the byte in `length`,
   `:pqc_controller_device_store_failed`, or `:pqc_partner`'s answer, such as `:pqc_partner_no_answer`).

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

**While an offer is held** the device believes nothing of it but the encapsulation key, which the fingerprint
covers. It has no pin: `:pqc_partner_status` names no controller and the epoch is what it was, no command is
obeyed, no temporary peer is taken (a hail and a pqIK message 1 are refused, 5), its program cannot send to the
expected fingerprint (`:pqc_partner_not_trusted`), and a message from that fingerprint in a session is not given
to the listener. Nothing is in the store: a device that is started again holds no offer and is not armed, refuses
the controller's call and offer (1), and its program arms again. Arming again, or taking the arming back, drops
an offer that is held, with the session it was to be confirmed in.

**Why enrollment is armed (2026-12-22).** Until then a device that was set up and had no pin took the first
well-formed offer and pinned its sender for good, and the controller registered whatever key came back: the
documents said the safety of that was the cable's, and also described enrolling over TCP, where anyone who reaches
the device's port first could make themselves its controller, and someone between the two could give each side a
key of their own. Three ways were weighed: leave it to the cable (and forbid enrollment on a network), have each
side show the other's fingerprint to its program for approval after the fact, or have each program say beforehand
whom it expects. The last was chosen: it needs no change to a frame, nothing is pinned or registered that the
program did not name, and a device does nothing at all for an offer it was not armed for.

**The arming has no time limit.** It is for one enrollment, under one fingerprint the program chose, and an
offer is only held, so a longer wait lets in nothing else. It ends when an offer is confirmed or rejected, when
the program arms again or takes it back (an empty `key`), and when the actor starts again (it is not kept in the
store). A tick was not added for it.

**The offer is confirmed in the first session (2026-12-22, later).** The fingerprint is of the encapsulation key,
as everywhere in the protocol, so that key is what each side is sure of, and the sessions that follow are
authenticated by it. The offer's ML-DSA-87 key, its number and its epoch are not covered by it. As first built,
the device took them as they came: someone who reached an armed device's link before the controller's offer, with
the controller's public encapsulation key, could send an offer under the expected fingerprint with an ML-DSA-87
key and an epoch of their own, and the device pinned them and was no longer armed. They got no session and could
send no command, but the device verified temporary peers' tokens with their key, and began at their epoch (high
enough, the controller's own commands looked old). Two ways to close it were weighed: put the other fields under
the fingerprint (a fingerprint of both keys, or a second one, which changes what a fingerprint is everywhere and
what the application carries), or have the controller confirm them in the first session. The second was chosen:
no frame changes, and it uses only what is there (SHA-384, and the pqKK session, which only the holder of the
controller's ML-KEM secret key can have). So:

- the device holds an offer and makes nothing of it until the confirmation (steps 2 to 5 above). Nothing is durable
  before: the simplest state that is safe across a restart is none;
- the confirmation is the SHA-384 of the whole body of the offer, not of chosen fields, so nothing in an offer
  is left out;
- a new offer under the expected fingerprint takes the place of the one held. Refusing it instead would let the
  first offer to come, which may be anyone's, keep the controller's own out, with no confirmation ever coming to
  end it;
- a confirmation that does not match ends the arming, and the program is told
  (`:pqc_partner_enrollment_rejected`): someone was on the link, and whether to try again there is the program's
  decision;
- the controller registers the device only after the device's answer 0, so its registry never has a device that
  did not take its keys.

**What is left.** Someone who can put frames on an armed device's link can make its enrollment fail, by sending an
offer of their own after the controller's and before the confirmation; they gain nothing else by it, and both
programs are told. A device whose answer 0 is lost on the way (or whose controller's store then refuses the
registry) has a pin and is in no registry: its controller's program sees an enrollment that was not answered done,
and such a device is given to a controller again only by being reset where it is. The device's answer to an offer
(type 5) is in the clear, as the offer is: the fingerprint the controller's program expected covers the device's
encapsulation key, and the manifest in the answer is taken as it comes.

**Why the offer carries the epoch (2026-12-19, second review).** A token is good at a device until that device's
epoch passes the token's last epoch, and a device's epoch moves only with a command to it. A device that began at
0 therefore took every token its controller had ever signed, including those the controller had long ended at the
devices it had then, until its first command. Now it begins where its controller is. What is left: a token whose
last epoch the controller itself has not reached is good at a newly enrolled device, as at any device the
controller has not commanded since. The epoch in an offer is not covered by the fingerprint a device is armed
with; it is covered by the controller's confirmation of the offer ("The offer is confirmed in the first session",
above).

### Commands from the controller

A command is the plaintext of a transport message on channel 1 in a session with the pinned key: one byte for
the command, 8 for the epoch, then its body. The controller has **one epoch counter for all its devices**, kept in
its registry, and every command takes the next value. A device obeys a command only if its epoch is higher than
the device's own, and keeps the new epoch before it answers.

| Command | Body | Effect |
|---|---|---|
| 1 `trust_list` | a count (4 bytes), then for each peer its encapsulation key (1,568) and its permissions (8) | replaces the trust list; sessions with peers no longer listed end |
| 2 `rekey` | empty for all, or a fingerprint | those sessions end (every peer's, or the named peer's only; never the controller's); new ones begin when there is something to send |
| 3 `revoke` | a fingerprint | removed from the list; its session ends |
| 4 `new_controller` | the new controller's encapsulation key, then the length of its ML-DSA-87 key (2 bytes) and the key, then the new controller's epoch (8 bytes) | the new pin; the epoch becomes the new controller's; the trust list is emptied; after the answer, everything the old controller authorised ends (below) |
| 5 `wipe` | empty | the device's pin, epoch and trust list are emptied in the partner store, then every session ends and its identity is forgotten in `:pqc_session` and erased in the key store; the answer follows (below). It must be set up and enrolled again |

**What `new_controller` ends.** The trust list and the tokens were the old controller's decisions, and before
2026-12-19 they outlasted it: a temporary peer under an old token, and every listed peer, kept its session and
its deliveries until a restart (the epoch began again at 0, so no token's last epoch was passed). Now the device
keeps the new pin, the new controller's epoch (which the command carries, for the reason an offer does: the program
of the old controller gives it with `:pqc_controller_move`) and an empty trust list together, and when that is durable it answers, tells its
listener (`:pqc_partner_obeyed`, command 4), and forgets the old controller's session, every session and
unfinished handshake with a listed peer, and every one of a temporary peer it took. Messages of the program that
waited for those peers are answered `:pqc_partner_ended`. A session the device began itself as another device's
temporary peer stays (that device's controller authorised it), and so do a controller's sessions with the devices
it enrolled. Until the new controller sends a trust list, the device talks to the new controller only. A token of
the old controller's is refused (5) from then on, since its signature is not the new controller's.

The device answers each command on channel 2 of the same session: the command, its epoch, and one byte, 0 done,
1 the epoch is old, 2 the command is malformed, 3 the store failed.

**A change the store refuses (2026-12-19, second review).** The device makes a command's change in its own memory
and writes it to the partner store, and the answer waits for the store. Before, when the store refused, the
memory kept the change: a trust list and an epoch the store did not have, a new controller's key under the old
one's fingerprint with an empty list, or no record at all after a setup that failed on an enrolled device, which
then heard nothing until it was started again. Now a refusal is answered (3) and the device reads its records back
from the store, as when it starts, so that it goes on with what the store has. While it reads, it is not ready
(`:pqc_key_store_not_ready`; frames are dropped, so a command that arrives in that moment is not answered, and the
controller's program sends it again). If the store cannot give the records back, it is out of use (a change it
wrote and could not finish, docs/key-store.md), and the device says so to every request
(`:pqc_key_store_unavailable`) until the program starts again.

**The controller's registry, too (2026-12-22).** `:pqc_controller` made a change of its registry (a device
enrolled or taken out, a command's epoch) in its own memory, wrote it to the partner store, and when the store
refused it only told its program: it went on with a device or an epoch the store did not have. Now it does as the
device does: the program is answered with the store's answer, nothing is sent to a device, and the registry is
read back from the store. Until it is back the controller is not ready; the enrollments, confirmations and commands that waited
for a device's answer are answered with the store's answer; if the store cannot give the registry back, the
controller says so to every request (`:pqc_key_store_unavailable`). `:pqc_partner` is told which devices the
controller may talk to only when the store has the registry, as before.

**`wipe` is answered when it is done.** Before, the answer "done" was sealed first, and the two erasures were sent
without waiting for either: the controller took the device off its registry and the listener was told
`:pqc_partner_wiped` even when the key store answered that the identity was not erased. Now:

1. the partner store empties the device's records. If it refuses, the answer is 3, and the device is as it was, or
   out of use until the program starts again (and wiped then) when the store wrote the change and could not
   destroy the old records' key;
2. the device ends every session and forgets its pin, list and identity, and `:pqc_session` forgets the identity
   and has the key store erase it. The controller's session is kept aside for the answer, and nothing else;
3. when the key store answers `:pqc_done`, the answer is 0 and the listener is told `:pqc_partner_wiped`. When it
   answers anything else (`:pqc_key_store_not_erased`: the identity is out of use, but the platform did not destroy
   the key it was wrapped under), the answer is 3 and the listener's event carries the key store's answer in the
   place of `:pqc_partner_wiped`. The device is wiped in either case.

So the controller is told "done" only for a wipe that is complete, and keeps a device it was answered 3 for in its
registry: it cannot tell a device that is as it was from one that is wiped and whose medium may still give the
identity up, and its operator must see to the device before dropping it.

### What is kept, and where

The pin, the epoch and the trust list must survive a restart, or a device that restarts could not talk to anyone
until its controller called again. They are public, but their integrity matters: whoever could write the trust
list could make the device talk to them. So they are kept as the key store keeps secrets, wrapped with
AES-256-GCM under a key the platform holds, which gives them integrity, in the partner store:

| Kind | Handle | Record |
|---|---|---|
| 3 | 1 | the identity's handle (8), the epoch (8), the manifest's length (4) and the manifest, the pin's encapsulation key (0 or 1,568) |
| 3 | 2 | the pin's ML-DSA-87 public key, when there is one |
| 4 | one per peer | its encapsulation key (1,568) and its permissions (8) |
| 5 | 1 | the controller's identity handle (8), its signing key's handle (8, 0 for none), the epoch (8) |
| 5 | 2 | the controller's ML-DSA-87 public key, when there is one |
| 5 | one per device | its encapsulation key (1,568) and its manifest |

**A rekey that names a peer (2026-12-22).** The command's body was read for its length and then not used: a rekey
with a fingerprint ended every session, as an empty one does. Now the body waits with the command until the store
has the new epoch, and then only the named peer's sessions and handshakes end. The epoch moves either way, so a
temporary peer whose token it passes ends too.

**Rollback.** Every change replaces all the records of a kind at once, and moves the store to a new generation as
a forget does: everything is wrapped again under a new KEK and the old KEK is destroyed. An older copy of the file
can then no longer be opened, so a device cannot be put back to an older trust list or epoch.

### Requests

To `:pqc_partner`, from the device's program:

| Request | Fields | Answer |
|---|---|---|
| `:pqc_partner_setup` | `key_id`: the identity in `:pqc_session`; `info`: the manifest | `data`: the device's fingerprint. Refused `:pqc_partner_enrolled` when the device has a pin and another identity |
| `:pqc_partner_expect_controller` | `key`: the fingerprint of the controller the program expects (48 bytes), or empty to take the arming back | `:pqc_done`: enrollment is armed for that fingerprint: an offer from it is held, and becomes the pin when that controller confirms it in a session. An offer held before is dropped. Refused `:pqc_partner_enrolled` when the device has a pin, `:pqc_bad_key_length` for another length |
| `:pqc_partner_listen` | the answer route (`reply_to`, or `reply`) | `:pqc_done`; from then on messages and events go there |
| `:pqc_partner_send` | `key`: a peer's fingerprint; `data`: the message | `:pqc_done` once the frame is with the link, after a handshake if one was needed |
| `:pqc_partner_call` | `key`: the device's encapsulation key; `info`: a token; `data`: the message | as `:pqc_partner_send`, as a temporary peer |
| `:pqc_partner_end` | `key`: a peer's fingerprint | `:pqc_done`; the session and any handshake with the peer are forgotten |
| `:pqc_partner_status` | | `data`: the device's fingerprint; `key`: the pin's; `length`: the epoch; `info`: the listed fingerprints |

What the listener is sent: `:pqc_partner_received` (`key` the sender, `data` the message, `length` the
permissions; `answer` `:pqc_done` from a listed peer or the controller, `:pqc_partner_temporary` from a temporary
one), and `:pqc_partner_event` (`answer` `:pqc_partner_enrolled` when the controller has confirmed the offer and the
pin is kept, `:pqc_partner_enrollment_rejected` when what it confirmed is not the offer held, `:pqc_partner_obeyed` with the command in
`length`, `:pqc_partner_wiped` (a wipe that is complete; the key store's own answer in its place when the identity
was not confirmed erased), or `:pqc_partner_no_session` with the peer in `key`: the peer did not answer a
probe inside its session, or `:pqc_session` no longer has it, and the session is ended; a refusal alone never
causes it). A message whose handshake
is not answered within 8 seconds is answered `:pqc_partner_no_answer` (`length`: the reason of a refusal that came
for it, or 0); there is no `:pqc_partner_refused` any more.

To `:pqc_controller`, from the controller's program:

| Request | Fields | Answer |
|---|---|---|
| `:pqc_controller_setup` | `key_id`: the controller's identity; `length`: its ML-DSA-87 key's handle in `:pqc_signer` (0: none); `key`: that key's public half | `data`: the controller's fingerprint. Sets up `:pqc_partner` with the same identity |
| `:pqc_controller_enroll` | `key`: the fingerprint of the device the program expects (48 bytes) | `key`: the new device's fingerprint; `data`: its manifest. Answered only when the device has taken the controller's confirmation of the offer and the registry is kept. `:pqc_controller_unexpected_device` (`key`: the fingerprint that answered) or `:pqc_partner_manifest_too_long` when the answer is not the expected device's or its manifest is over 2,048 bytes; `:pqc_controller_enrollment_rejected` (`length`: 1 the device held another offer, 2 none), `:pqc_controller_device_store_failed` or an answer of `:pqc_partner` when the confirmation was not taken: nothing is registered |
| `:pqc_controller_devices` | | `data`: the enrolled fingerprints; `length`: the epoch |
| `:pqc_controller_trust` | `key`: a device; `data`: the fingerprints of the enrolled devices it may talk to; `length`: their permissions | the device's answer |
| `:pqc_controller_rekey` | `key`: a device; `data`: empty or a fingerprint | the device's answer |
| `:pqc_controller_revoke` | `key`: a device; `data`: a fingerprint | the device's answer |
| `:pqc_controller_move` | `key`: a device; `data`: the new controller's encapsulation key; `info`: its ML-DSA-87 key; `length`: the new controller's epoch now (what its `:pqc_controller_devices` answers) | the device's answer |
| `:pqc_controller_wipe` | `key`: a device | the device's answer; on `:pqc_done` the device leaves the registry, on `:pqc_controller_device_store_failed` it stays |
| `:pqc_controller_drop` | `key`: a device | `:pqc_done`; the device leaves the registry without being told (a lost device) |
| `:pqc_controller_token` | `key`: the temporary peer's encapsulation key; `length`: permissions; `key_id`: how many more commands it survives (0: it ends at a device with the next command there), 0 to 65,535, any other being refused `:pqc_controller_malformed` | `data`: the token |

### Tests

`tests/partner_actor_kat` (`make partner_actor_kat`): one program, the extension behind a link on standard input and
output, and `driver.py`, which plays everything outside it with the Python references of the other tests (PQNoise,
checked against Clatter; ML-KEM-1024; ML-DSA-87) and nothing from `lib/`. So frames, prologues, commands and tokens are
checked against a second implementation written from this document. Three scenarios, 113 checks, each scenario
with at least one restart of the program:

- **A device.** Setup; an offer refused while the device is not armed, an offer from another fingerprint than the
  one it is armed for refused, and the expected controller's taken; enrollment at the controller's epoch, a token the controller had ended before it refused,
  a second offer refused, and no arming of a device that has a controller; the controller's session and every command, with an
  old epoch and a malformed one; a session each way with a listed peer, the device's call, the challenge and the tag
  of its message 1, the confirmation first; a stranger; two listed peers at once; crossed handshakes; what someone
  on the link without a key sends, after each of which the session must still carry a message each way (calls,
  message 1 under a peer's fingerprint with no tag and with a false one, a session's own message 1 again, refusals
  with a session's number, which the peer's answer to the probe makes come to nothing, a transport message again,
  altered and out of order); the same against handshakes: a false message 1 between a peer's message 1 and its
  confirmation, one where there is no session and a message is then sent, refusals and a false message 2 with the
  number of a handshake the device began; a pqIK message 1 under a listed peer's fingerprint just before a
  message for that peer, which must not wait for it; the link losing a peer in the middle of that peer's own
  handshake, which must stay; a challenge answered after its 16 ticks, and the new one; the limits of time: a handshake nobody answers, a peer's handshake that
  is never confirmed, a probe that is not answered, after which the session is ended, the listener told, and the
  next message begins a new handshake; a peer's new handshake, which takes the session's place only once confirmed,
  the newest only; temporary peers: each kind of bad token, a busy responder, a good token, and a message 1 under
  the peer's fingerprint that carries no good token and must not put its handshake aside; the watchword: a
  message 1 with another watchword, a recorded message 1 sent again while the peer has a session and while its new
  handshake waits, two handshakes that wait side by side and a third refused, the watchword changed after 32
  handshakes and after a restart, and the program as a temporary peer (its hail, its message 1 with the watchword
  it was given, and message 1 made again for another watchword); a token ended by a
  command; revoke; after a restart, the pin, the epoch and the trust list back, a message in a lost session
  answered with a new handshake, and a peer's session working;
  a link that names connections (answers go back with the frame's connection, and the link is told whose it is
  only once the confirmation opens); a rekey that names a peer, after which that peer's next message begins a new
  handshake and a temporary peer's session still carries one; new_controller, after which a listed peer's session and a temporary peer's
  are ended, the trust list is empty and its peer refused, the epoch is the new controller's and a token it had
  ended is refused, also after a restart; wipe, after which the identity is gone.
- **A controller.** Setup; two enrollments, each of the device the program expected; an answer from another device
  refused and the program told which, a manifest of 2,049 bytes refused and one of 2,048 taken, and nothing of
  the refused ones in the registry; a trust list, rekey and revoke sent in a session with the right epochs,
  and the devices' answers back; an unknown device refused; a token checked field by field and its signature
  verified; after a restart, the registry and the epoch back, and an offer that carries that epoch; move (with
  the new controller's epoch), wipe and drop; then, with a platform that does not destroy a KEK, an enrollment
  the partner store cannot keep: it is not answered done, and the controller says its store is out of use and
  does not answer from the registry it had made.
- **Stores that fail.** A device whose platform does not destroy a KEK (the wrapper's test hook, as
  `key_store_kat` uses): a wipe the partner store cannot finish is answered 3 and the listener is not told of a
  wipe; the device then says its store is out of use and does not go on; a handle that is not kept is 2^32 or
  more and another after a restart; an identity the key store cannot erase
  is not answered done; started with both stores out of use, `:pqc_partner` and `:pqc_session` both answer
  `:pqc_key_store_unavailable`, not "not set up" or "unknown key"; started again with the stores in use, the
  device has what its store kept.

`tests/tcp_link_kat` (`make tcp_link_kat`): three programs over TCP on 127.0.0.1, a controller and two devices, with
nothing between them but the link. 36 checks: the controller enrolls both devices (each armed for the controller's
fingerprint, the controller expecting the device's) and gives each a trust list naming
the other, in sessions over TCP; one device connects to the other and they exchange messages, each delivered from the
right fingerprint with the right permissions; a closed connection is reported, a message with no connection is
refused, and a new connection carries a new handshake. Then the test connects to the links' ports itself, as anyone
on the network can: a connection that speaks for a connected peer's fingerprint gets none of its session; a transport
frame from a connection that finished no handshake is dropped; a short frame changes nothing; a stranger that speaks
for a peer's fingerprint is sent none of the calls and hails the device makes to that peer; a peer that has only
opened a connection cannot be called (link down, at once), and its own call is answered there; two devices that
dial each other and begin at once settle on one session; a stranger that speaks
for a peer's fingerprint while the peer is away does not shut it out when it comes. The test is also a temporary
peer, with a token of the controller's and the references' PQNoise: its handshake is finished on its own connection
although a stranger spoke for its fingerprint first, what the device sends it goes to that connection and to no
other, and a frame on it under another fingerprint is dropped. A stranger's call passes the link and is refused by
the partner; an enrollment offer goes only where the controller dialed; 40 strangers cannot fill the link (the
first of them make room for the last, and the bound connections stay and carry messages); the strangers that stayed
are closed after 30 seconds whatever they send, and the bound connection is not; ticks and connection ends that
the device's own program sends the link are not taken (no connection is closed or lost); and neither a connection
that is reset nor a dial that fails ends the program.

### The TCP link

`lib/links/dangerous_pqc_tcp_link.silica` carries frames over Silica's `(:tcp)` carrier, each behind a 4-byte
big-endian length (Silica's `wireframe`, as Erlang's `{packet, 4}`). The program starts it and tells it where to
listen and whom to dial (`:pqc_tcp_listen`, `:pqc_tcp_connect`, `:pqc_tcp_close`; docs/specification.md §12.4.1).
Nothing it carries is secret to it, and a frame that is changed on the way fails PQNoise or the handshake's
prologue; plain TCP is enough below the protocol, and the link adds no cryptography. What is left to the link is
that peers stay reachable. A listener on `listen:any:<port>` can be reached from every network the host is on, and
whoever connects has proved nothing: the partner refuses frames from anyone it does not trust, but the link has
to decide where that connection's frames go and what is sent to it.

**Decision (2026-12-19): the link works by connection,** as protocols with one session to a connection do. Until
then it routed by the sender field of each frame, first come first kept, and three things were left: a stranger
could hold the fingerprint of a peer that was not connected and shut it out when it came; 32 idle connections
filled the link; and a dialed peer was believed. The link cannot check a fingerprint, but the partner can, by
finishing a handshake, so the partner now tells the link which connection a handshake was finished on
(`:pqc_link_bound`), and the link's rules are (docs/specification.md §12.4.1 has them in full, with what an
unauthenticated connection can and cannot do):

- **A connection is nobody until a handshake is finished on it.** Then it is bound to that peer's fingerprint. A
  peer's session traffic (transport frames) goes to its bound connection and to no other, and only the end of a
  bound connection is reported to the partner (`:pqc_link_down`).
- **Answers go back where the question came from.** Every frame goes to the partner with its connection's number,
  and the partner's answer (a challenge, a watchword, a refusal, message 2) returns on that connection. So a
  peer's handshake is answered on the peer's own connection, whoever else says it is that peer.
- **A connection speaks for one fingerprint,** its binding or, before that, the sender of its first frame; other
  senders' frames on it are dropped. Speaking for a fingerprint reserves nothing: any number of connections may,
  and none is turned out. A frame that is not well formed is dropped before the partner sees it.
- **No transport frame from a connection that cannot have a session:** one is taken only from a bound connection,
  or from one that was sent a message 2 and may be confirming.
- **Time and room.** An accepted connection that is not bound after 30 seconds is closed. The link keeps 32
  accepted connections; one more makes it close the unbound connection that was accepted first, and only when all
  32 are bound is the newcomer closed. Refusing newcomers instead would let 32 idle connections, reopened whenever
  they time out, keep every peer out for good; closing the oldest lets a peer in at once, and it loses its place
  only if 32 more connections arrive before its handshake is finished. A peer has one bound connection (a new
  handshake on another moves the binding), so authenticated peers cannot be pushed out.
- **The program's dials.** With no bound connection, what the device begins with (its calls and hails) goes only
  where the program dialed: to the dialed connection that speaks for the fingerprint, or to one that has not spoken
  (a program dials a peer and then speaks to it), and never to an accepted connection, whatever fingerprint it
  speaks for. With no dialed connection the program is answered `:pqc_partner_link_down`. An enrollment offer (no fingerprint) goes to the newest dialed connection, so a
  controller connects to a device and then enrolls it, and nobody who connects to the controller can receive the
  offer and be enrolled in the device's place.

The retired rules: "first come, first kept" (a second claimant was turned out), the empty frame sent to a holder
to find a dead connection, and "a dialed connection is never turned out". The binding does their work without
their cost.

What remains: someone who connects 32 times faster than a peer's handshake takes keeps new peers out for as long
as they keep it up (a firewall limits connections by address); someone on
the path, who can hold a peer's frames back and replay them on a connection of their own, can have that
connection bound, and gains nothing over dropping the frames (they also see every frame's header, which is not
encrypted: who calls whom, when, and the session number). A stranger's enrollment offer is refused: a device holds
an offer only when its program armed it, and only under the fingerprint the program expects, and makes its pin of
it only when that controller confirms it in a session ("Enrollment"); what is left of that is said there ("What
is left").

**Decision (2026-12-19, later): what a device begins goes only where its program dialed.** Until then a call or a
hail with no bound connection went to every connection that spoke for the fingerprint, so that two peers who began
at once over one connection found each other. So a stranger who connected and sent one frame under a peer's
fingerprint was sent the device's calls and hails to that peer: it learned from the device itself that the device
was calling that peer, when, and the session number, and could time false challenges and watchwords by it. Now such
a frame goes to the peer's bound connection or to a dialed one, and a stranger is sent nothing the device begins.

- **Two peers that begin at once** still settle on one session. Each one's call goes out on the connection its own
  program dialed and is answered on the connection it arrives on. The partner with the lower fingerprint drops the
  other's message 1, as before, so the lower one's handshake is finished, on the connection the lower one dialed,
  and both links bind that one. When only one of the two has dialed, the other's call has nowhere to go: its
  program is answered `:pqc_partner_link_down` and its handshake forgotten, and the dialer's handshake is finished:
  `:pqc_link_down` ends the session with a peer and a handshake the device began with it, and leaves a handshake
  that peer began and has not confirmed, which lives on the peer's own connection. (Before 2026-12-19, second
  review, it ended that too: when the answer came between the dialer's message 1 and its confirmation, the
  dialer's handshake was lost with it, and its first message with it.)
- **What is given up:** a device cannot begin a handshake with a peer over a connection that peer opened, while
  the peer says nothing. If the program has dialed that peer, the call goes there. If not, the program is answered
  `:pqc_partner_link_down` at once, as with no connection (before, it waited for `:pqc_partner_no_answer` when an
  unbound connection spoke for the peer). It dials the peer, or sends again once the peer has begun.
- **Unchanged:** a dialed connection that has not spoken is still sent the first frames for a peer. Only the
  program opens such a connection, so no stranger can place one; whoever answers at the dialed address does learn
  of the call. With several dialed connections that have not spoken, the first call goes to the newest, and goes
  again a second later.

**The link's own messages (2026-12-19, second review).** A connection's actor and a listener's tell the link what
happens (`:pqc_tcp_up`, `:pqc_tcp_frame`, `:pqc_tcp_down`, `:pqc_tcp_listening`, `:pqc_tcp_listen_failed`,
`:pqc_tcp_accepted`), and the link sends itself its tick (`:pqc_tcp_tick`). They are the link's own actors, not
Silica's carrier, so they can carry something of the link's: the link draws a random number when it handles its
first message, the **mark**, gives it to every actor it starts, and takes those messages only with it. Before, any
actor of the program could send them: a frame no connection brought, the end of a peer's connection, and ticks,
each of which also began a tick stream of its own that never ended, so that the 30 seconds shrank for good. A tick
now also carries the count it was asked for at, and only that one is taken. The program starts the link with
`mark: 0`. What passes between the link and `:pqc_partner` (`:pqc_link_send`, `:pqc_link_bound`, `:pqc_link_frame`,
`:pqc_link_down`, `:pqc_link_attach`) has no mark, since the two share no secret: no actor of the program may send
those (docs/developer-responsibilities.md, section 7).

A program that uses the link drops the failure reports of the link's connections (`:normal`, and the carrier's
`(:explicit, :link_lost)`, `(:explicit, :link_timeout)`, `(:explicit, :link_unavailable)`): a program that ends on
them can be stopped by anyone who resets a connection to its port.

## Firmware (not part of this design)

Decision (2026-12-10): signing firmware is outside this project's scope. We do not produce hardware, so we issue no firmware, hold no firmware-signing key and operate no firmware authority. The partner protocol has no firmware command and a device stores no firmware pin.

What the extension offers is verification, for a hardware maker who signs their own firmware and wants their devices to check it. That is `lib/sig/pqc_lms.silica`: HSS/LMS verification (NIST SP 800-208) for every SHA-256/256 and SHA-256/192 parameter set (SHA-256/192 is the one CNSA 2.0 recommends), one to eight HSS levels. The SHAKE256 sets are not supported. It passes its known-answer test on macOS, Linux AArch64 and the Nucleo, and NIST's ACVP vectors for LMS verification on macOS.

A hardware maker who uses it should know:

- **Signing is theirs to arrange.** LMS signing is stateful: a one-time key must never be used twice. SP 800-208 requires key generation and signing inside a hardware cryptographic module that cannot export the private key. Nothing in this repository signs with LMS, except the reference signer of the tests, which must never hold a real key.
- **Verification is slow on a Nucleo.** It takes very roughly a minute (39 minutes for the 88 checks of `lms_kat`, most of which run a full verification). That is acceptable for an update but it must not run on every start.
- **It is large on a Nucleo.** See "Will it fit?".

## Signing a device's own data

A board signs its own data with ML-DSA-87 only where it fits. Its pack declares `"sign": true`. Its ML-DSA public key is recorded at enrollment and placed in the trust lists of peers that need to verify it. A board whose pack does not fit ML-DSA does not sign its own data. Its messages are still authenticated to its session peer by AES-GCM.

## Will it fit?

Cortex-M4 code size of each module, measured on 2026-12-09 with `silica-999960-STM32_L476RG_raw`:

| Module | Needed for | Size |
|---|---|---|
| `pqc_aes256_gcm` (Nucleo pack) | Sessions | 101 KB |
| `pqc_hkdf`, `pqc_hmac` | Session keys | 56 KB, 63 KB |
| `pqc_sha512` (SHA-384, Nucleo pack) | Transcript hash, HKDF | 70 KB (shared module: 120 KB) |
| `pqc_keccak` (Nucleo pack) | ML-KEM | 100 KB (shared module: 105 KB) |
| `pqc_mlkem1024` (Nucleo pack) | Handshake, identity | 288 KB (shared module: 389 KB) |
| `pqc_sha256` + `pqc_lms` | Checking a hardware maker's firmware (optional, not part of this design) | 97 KB + 175 KB |
| `pqc_mldsa87` | Signing own data (optional) | 478 KB |

- **NUCLEO-L476RG** (1 MB flash, 128 KB SRAM, programs run from flash): the partner modules come to about 677 KB, before the protocol, the links and the runtime. A hardware maker who adds LMS verification of firmware adds `pqc_lms` (175 KB) and `pqc_sha256` (97 KB), about 949 KB in all, which does not leave enough room unless those two get smaller pack versions. All of them pass their known-answer tests on the board. HMAC and HKDF have no pack versions: they were made smaller in `lib/` for every target, using the `zeroize`, `copy_buf`, `fill_buf`, `xor_buf` and `con_time_buf_eq` builtins (HMAC 75 KB to 63 KB, HKDF 58 KB to 56 KB). ML-DSA (`"sign": false`) will not fit beside the partner modules. It would fit alone on a second board (see "Clusters").

Why the code is large on this board: for Cortex-M4 the compiler keeps AArch64-style 64-bit virtual registers in memory and saves them around every function, so even a one-line function costs about 870 bytes, and it emits the body of a tail-recursive function twice. Splitting work into more, smaller functions makes a module larger, not smaller. See item 20 of [needed-silica-changes.md](needed-silica-changes.md).
- **ESP32-S3** (several MB of external flash, 512 KB SRAM): everything fits, ML-DSA included, once program code runs from flash (`BOARD_FLASH_FILES`).
- **Hosted** (pix, Mac): no limits that matter.

## Speed on the Nucleo

ML-KEM-1024 on the NUCLEO-L476RG, measured on 2026-12-09 with `tests/mlkem_timing` (the pack module, run from flash, `silica-999960-STM32_L476RG_raw`). The same test on an Apple Silicon Mac is shown for comparison.

| Operation | NUCLEO-L476RG | Mac |
|---|---|---|
| Key generation | 1.50 s | 0.65 ms |
| Encapsulation | 1.73 s | 0.73 ms |
| Decapsulation | 2.81 s | 0.90 ms |

With the pack's Keccak (24 rounds by tail recursion) each operation is about 2% slower: 1.53 s, 1.76 s and 2.84 s.

The three runs of each operation differed by less than 0.1%. That is what constant-time code should show, but it does not prove it.

For the handshake above, the initiator generates a key pair, encapsulates once and decapsulates twice: about 8.9 s on a Nucleo. The responder decapsulates once and encapsulates twice: about 6.3 s. A handshake between two Nucleos therefore takes about 15 s plus the transfer of about 6.4 KB. A Nucleo and a Linux machine take about 9 s or 6 s, depending on which side starts. AES-256-GCM on an established session is not affected.

This means:

- Sessions should last long. A Nucleo cannot afford a fresh handshake for each exchange.
- A handshake request ties a Nucleo up for seconds. That makes it easy to keep one busy (see "Security considerations").

## Clusters (a possible design, not a recommendation)

This section describes a design that is **possible**. It is not recommended, and nothing here is planned yet. Its security issues are listed in full under "Security considerations".

A cluster is a set of boards, such as several Nucleos, that acts as **one device**. Peers and the controller see one identity. Inside, each board does one part of the work. The aim is to let small boards together do what none can do alone: for example, sign their own data, or hold the controller role for many devices.

```
               a peer: Linux, macOS, an ESP32-S3, ...
                        |  USB serial or UART
              +---------+---------+
              |   Front board     |  the cluster's identity ML-KEM key, handshakes, HKDF, AES-GCM sessions
              +--+-------------+--+
         UART    |             |    UART
      +----------+---+   +-----+------------+
      | Signer board |   | Controller board |  the registry and trust lists, when the cluster is a controller
      | ML-DSA-87    |   |                  |
      +--------------+   +------------------+
```

- **Split along keys, never along steps.** Each private key lives on exactly one board and is used only there. The front board holds the identity key and the session keys. The signer board holds the ML-DSA signing key. The controller board holds the registry. A split that sends a secret over an internal link, such as ML-KEM on one board and AES-GCM on another, so that the session key crosses the wire, is not allowed.
- **Internal links.** The STM32L476 has six serial ports (USART1 to 3, UART4 and 5, LPUART1), so a board can be wired to several neighbours. They are link actors in the Nucleo pack.
- **Every internal message is authenticated and encrypted.** Each pair of boards that talk has its own AES-256-GCM key and runs sessions as in "Sessions", with counters and replay protection. The keys come from the cluster's own enrollment, done in a trusted setting before the cluster is enrolled with its controller. Pairs could instead run the ML-KEM handshake between themselves. That gives forward secrecy at about 15 s per pair at each start.
- **Members are variants.** Each member is a variant of its board's pack, such as `boards/STM32-L476RG_raw/variants/signer/`. A cluster description lists the members, their links and roles, and the one external identity.
- **Sizes.** The front board's modules come to about 677 KB. The signer board's (ML-DSA-87 and Keccak) come to about 583 KB, and ML-DSA's 21 KB of working memory fits once code runs from flash.
- **A controller cluster.** The controller board's flash left after its code, about 250 KB, holds about 150 registry entries with full ML-KEM public keys, or about 60 with ML-DSA keys as well. With fingerprints (below) it holds thousands.

### Fingerprints in place of keys (proposed)

Trust lists and the registry could hold the 48-byte SHA-384 hash of each public key instead of the key itself (1,568 bytes for ML-KEM, 2,592 for ML-DSA). Each side would send its long-term public key during the handshake, and the other side would check it against the fingerprint before using it. This shrinks every small device's trust list as well as a controller's registry.

It changes the handshake: the long-term keys travel in it instead of being known in advance, so the pattern is PQNoise's pqXX instead of pqKK (see "The fingerprint option"). That takes a second round trip. In pqXX each long-term key is sent encrypted, but the initiator's identity still travels in the clear in the link frame.

## Security considerations

These apply to every design here. Those marked **(clusters)** apply to the cluster design, and grow with the number of boards.

### Every device

- **The handshake must be exactly pqKK.** It is adopted from a published, proven protocol, PQNoise. Any change to it, however small, gives up that proof. PQNoise is a peer-reviewed paper, not a standard of the IETF or of the Noise specification. The implementation must be tested against an independent one (see "Testing it").
- **The initiator is authenticated late.** A responder knows who is calling only at stage 3, the initiator's first transport message. Until then it must not act on anything the initiator sends.
- **SEEC protects against bad randomness.** The long-term SEEC key mixed into every key generation and encapsulation keeps sessions confidential even if an attacker learns a device's random numbers. A device whose SEEC key is stolen loses that protection, though not its authentication.
- **The debug port reads everything.** Every Nucleo has an ST-LINK on the board, and its SWD port can read all of flash and RAM, keys included. A deployed Nucleo must have its readout protection set. RDP level 2 is permanent and turns debugging off for good. RDP level 1 can be undone, and published attacks have bypassed it on STM32 parts by fault injection. The ESP32-S3 needs flash encryption and its JTAG turned off in eFuse for the same reason.
- **Keys are stored in plain flash on the Nucleo.** The STM32L476 has no secure element and no tamper detection. Anyone who has the board and gets past readout protection has its keys. A variant with a secure element can keep them there.
- **Slow handshakes make denial of service easy.** A handshake costs a Nucleo 6 to 9 seconds, so a stream of requests keeps it from doing anything else. A Nucleo must refuse a handshake whose claimed initiator is not in its trust list before doing any ML-KEM work. That claim is not authenticated until stage 3, though, so anyone who has the Nucleo's public key and a listed device's identity can still make it work about 6.4 s per attempt. It must therefore also limit how often it accepts handshakes, and it should keep sessions for a long time rather than renew them often.
- **Randomness.** Every key comes from `random_bytes`. On the ESP32-S3 the source is truly random only while the radio or the ADC entropy source is on, and its failure cannot be detected. A device must not make long-term keys until its entropy source is running.
- **Nonces.** A nonce must never repeat under one key. The session design ensures this by starting a new session, with new keys, at every restart. Code that calls `pqc_aes256_gcm` directly must ensure it itself.
- **Constant time is checked only where the compiler checks it.** `con_time_fn` bodies are checked for branches. Everything else relies on review: on branches being only on public values.
- **The controller is the highest-value target.** Whoever holds the controller's keys can enroll a rogue device, change trust lists, revoke devices, move the controller role and wipe devices. A lost or stolen controller means every device it controls must be enrolled again.
- **Offline devices miss revocations.** A device that is offline when a peer is revoked keeps trusting that peer until it next hears from its controller.

### Clusters

- **(clusters) Internal wires are exposed.** Anyone who can reach them can listen, inject, replay, or put a device of their own between two boards. Every internal message must be encrypted and authenticated, with replay protection. That protects the traffic, but not the boards themselves.
- **(clusters) More boards means more to attack.** Each member has its own debug port, flash and firmware. The cluster is only as strong as its weakest member, and every member needs readout protection.
- **(clusters) One member's keys open its links.** A member that is broken into gives up its pairwise internal keys, as well as any key it holds itself. That exposes every link it is part of.
- **(clusters) The signer board will sign whatever it is asked to.** It cannot tell a real request from the front board from one sent by an attacker who has taken over the front board. Without stealing the signing key, that attacker can still get signatures on anything. The signer should enforce what it may sign (message formats, a domain-separation prefix), limit its rate, and count what it signs.
- **(clusters) A controller board beside the front board.** In a controller cluster, the domain's most valuable keys sit in the same box as the board that talks to the outside world, one internal link away.
- **(clusters) Mixing up commands.** The front board must tell commands from its own controller board apart from commands arriving from outside, and accept internal ones only on the pinned internal link.
- **(clusters) Resets and replaced members.** A member that restarts, or is replaced, must not accept old internal messages. Internal sessions must restart with new keys, as external ones do. A replaced member must be enrolled into the cluster again.
- **(clusters) Wipe and revocation must reach every member.** A member that misses a wipe keeps its keys. The cluster must confirm the wipe on every member before reporting it done.
- **(clusters) Traffic analysis.** Even encrypted, internal traffic shows when the cluster signs, handshakes or changes its trust list. Power and electromagnetic emissions from several boards add to what an attacker can measure.
- **(clusters) Firmware for every member.** Each member runs its own image. One member left on old, vulnerable firmware weakens the whole cluster. Keeping firmware current is the hardware maker's task and outside this design (see "Firmware").
- **(clusters) Failures.** If the signer fails, the cluster cannot sign. If the controller board fails, enrollment and trust-list changes stop. The cluster must report a failed member to its controller rather than carry on silently.
- **(clusters) One identity hides which board acted.** Peers and logs see the cluster, not the member. A cluster should keep its own record of which member did what.

## Order of work

1. ~~Choose the handshake.~~ Done: PQNoise pqKK (see "The handshake"), tested against Clatter, with the raw AES-256 block function that SEEC needs.
2. ~~The handshake and the session actor.~~ Done: `pqc_pqnoise` and `:pqc_session` (see "The handshake as built"). Then the partner protocol (2026-12-12): frames, enrollment, trust lists, temporary peers and the controller role (see "The partner protocol as built"), tested in one program.
3. ~~The TCP link for hosts.~~ Done (2026-12-17): `lib/links/dangerous_pqc_tcp_link.silica`, tested with three programs over TCP (see "The TCP link"). A USB-serial link is not written.
4. Write the ESP32-S3 pack: run code from flash, the UART, BLE and Wi-Fi links, and bridging. Test ESP32-S3 to pix.
5. On the Nucleo, write the UART link. (The pack's ML-KEM, SHA-512 and Keccak are done and tested on the board; HMAC and HKDF could be made smaller if the protocol needs the room.) Test Nucleo to ESP32-S3 bridge to pix.
6. ~~Write LMS verification.~~ Done: `pqc_lms`, tested on macOS, Linux AArch64 and the Nucleo. It is offered to hardware makers and nothing else in this plan uses it: there is no firmware command (see "Firmware").
7. Add ML-DSA signing to the ESP32-S3 pack.
8. Have `tools/package.py` read `pack.json`, and lay variants over packs. **Deferred (2026-12-19)** with the boards, which are not currently supported.

## Open questions

- How large a registry a small controller must hold. This decides whether a Nucleo can be a controller in practice, and whether fingerprints are needed.
- Whether clusters are worth their security costs for any use (see "Clusters").
- How a revocation reaches a device that is offline when it is issued.
- Where each board's key store lives. On the Nucleo it would be a flash page that the program does not use. On the ESP32-S3 it could be flash encryption or eFuse, and on some variants a secure element.
