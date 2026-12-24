# PQC_encrypt

A Silica Extension that implements all the algorithms for PQC 2.0 as expressed by the NSA of the US government.

The CNSA 2.0 cryptographic algorithms, written in pure [Silica](https://github.com/Silica-Language-and-Compiler/silica):

| Purpose | Algorithm |
|---|---|
| Key establishment | ML-KEM-1024 (FIPS 203) |
| Digital signatures | ML-DSA-87 (FIPS 204); LMS and XMSS (NIST SP 800-208) for software and firmware signing |
| Symmetric encryption | AES-256 |
| Hashing | SHA-384, SHA-512 |

The algorithms are Silica extensions (reusable packages written in Silica), plus applications where one is useful. Nothing here is specific to one application: any Silica application can use them. They build with the newest compilers in the Silica repository's `binaries/` directory for macOS (Apple Silicon) and Linux. Boards and other devices with little RAM are not currently supported (see [Supported platforms](#supported-platforms)).

The algorithm list comes from [PQC-Gap-Analysis](https://github.com/Silica-Language-and-Compiler/PQC-Gap-Analysis).

**The API and its rules are in [docs/specification.md](docs/specification.md):** every actor's requests and answers, the message record, the wire and store formats, and the guarantees, in one document written for people and AI agents alike, and kept up to date with every change.

## Supported platforms

| Platform | RAM | Status |
|---|---|---|
| macOS on Apple Silicon | | Supported |
| Linux on x86-64 and AArch64 | | Supported |
| ST NUCLEO-L476RG | 128 KB | Not currently supported |
| ESP32-S3 boards | 512 KB | Not currently supported |
| Other devices with little RAM | | Not currently supported |

On the NUCLEO-L476RG, the algorithms and most actors pass their tests, but `:pqc_session` cannot complete a handshake: it runs out of its heap (about 89 KB), and so does `pqnoise_kat`. On the ESP32-S3, a program with the session actor is about 530 KB of code, which is more than the board's RAM, and the board runtime cannot yet run code from flash. The board packs, board tests and results below are kept so that the work can be picked up again.

**Suggested minimum: 16 MB of RAM free for the program.** On macOS, `session_actor_kat` reached a peak footprint of 12 MB (19 MB resident), including its 1.9 MB of code. That program holds both parties of every handshake and sends messages up to Noise's limit of 65,535 bytes. `pqnoise_kat`, which calls the functions without actors, peaked at 2 MB. These figures were measured on 2026-12-19. Each handshake in progress holds about 8 KB and each session 152 bytes, and a message is copied when it is sent, so a program that holds many connections at once, or many large messages, needs more. The smallest machine tested is a Raspberry Pi 5 with 4 GB.

Compiling takes far more memory than running: the compiler peaks near 8 GB on a program that uses the actors. A 4 GB machine compiles one by swapping, in about 15 minutes.

## What PQC_encrypt does, and what the program using it does

PQC_encrypt owns every secret and every cryptographic step. The program that uses it owns every decision about trust, every link, and the life of each connection. Neither does the other's part.

| | PQC_encrypt | The program |
|---|---|---|
| **Long-term keys** | Makes them from its own random source, keeps them, never gives a private key out; keeps them across restarts, wrapped under a key the platform holds (docs/key-store.md) | Keeps the handle of each identity and key pair, and the public keys it is given |
| **Handshakes** | PQNoise pqKK and pqIK exactly as published; says in every answer whether the peer is authenticated yet | Chooses the pattern and the prologue for each peer; acts on nothing a peer sent until the peer is authenticated |
| **Sessions** | Session keys and counters, sealing and opening in order, the 2^32-message limit, wiping a session's keys when it is forgotten | Decides when a session ends (close, timeout, error, a message that fails to open) and asks for it to be forgotten, on every path |
| **Whom to trust** | Nothing: it has no list of peers and asks nobody. It checks only that a key is well formed | Which peers it talks to, how it learns and pins their keys, what each may do, and when that ends |
| **Signatures** | ML-DSA-87 signing and verification, with a context string | What is signed, its format, and refusing a signed thing used twice |
| **Carrying bytes** | Nothing: bytes in and out, at most 65,535 bytes a message | The link (TCP, serial, radio), framing, cutting larger data into messages and joining it again, order and resending |
| **Load** | No fixed limit on what it holds; each module header says what a handshake or session costs, and no work is done for a step until the program asks for it | Limits how many handshakes and sessions it begins and accepts, and how often |
| **Names for peers** | The public key itself | Any name it derives from a key, such as a hash of it (the hasher computes SHA-384 and SHA-512) |
| **Platforms** | The packages for macOS, Linux and the boards, and their tests | Which package it builds against; on Linux, a TPM 2.0 its user may open, or a software TPM where the machine has none |

What PQC_encrypt gives a program is CNSA 2.0 algorithms and a published protocol that it cannot misuse into exposing a key. What it cannot give is judgment about whom to trust: a session with the wrong peer is perfectly encrypted. The optional partner protocol in [docs/partner-protocol.md](docs/partner-protocol.md) adds a controller that decides trust for a set of devices; a program that decides trust itself does not need it.

**Two short documents say where the line is:** [docs/developer-responsibilities.md](docs/developer-responsibilities.md) lists what your software is responsible for, including the gaps that are not closed yet, and [docs/minimal-core.md](docs/minimal-core.md) says how little PQC_encrypt does, how freely it can be used, and that everything outside it is yours.

## How an application uses it

The extension is a small supervision tree of its own actors. A program starts it and sends the actors requests by their registered names. A request is cast and the answer is cast back, so the requester is never blocked while the work is done.

```
PqcEncrypt                 the extension's root supervisor
 ├─ PqcDigests             :pqc_hasher
 └─ PqcKeys                :pqc_kem, :pqc_key_deriver, :pqc_cipher, :pqc_signer, :pqc_session,
                           on macOS and Linux :pqc_partner and :pqc_controller (the partner protocol),
                           :pqc_key_store, which keeps :pqc_session's identities and :pqc_signer's
                           key pairs (docs/key-store.md), and :pqc_partner_store, which keeps the
                           partner protocol's pins, trust lists and registry
```

### What a program needs, and what is optional

| Part | Needed? | Notes |
|---|---|---|
| The root `PqcEncrypt` (`dangerous_PqcEncrypt` on hosts), started by the program, and `PqcReady` to wait for it | **Always** | Start it once, as a tree of its own or as a child of your supervisor (below) |
| The message record | **Always** | Every request and answer is this one record type |
| `:pqc_hasher` | Optional | Only for SHA-384 / SHA-512 |
| `:pqc_signer` | Optional | Only for ML-DSA-87 signing and verification |
| `:pqc_kem` → `:pqc_key_deriver` → `:pqc_cipher` | Optional, as a chain | For a protocol of your own from parts; `kem` brings `key_deriver`, which brings `cipher` |
| `:pqc_session` | Optional | PQNoise pqKK / pqIK handshakes and sessions over a link you own |
| The key store (`:pqc_key_store`) | Comes with `:pqc_session` and `:pqc_signer` on hosts | Keeps identities and signing keys across restarts. Needs the Keychain (macOS) or a TPM 2.0 (Linux) |
| `:pqc_partner`, the partner store, and a link | Optional | Only for the partner protocol: a device whose trust a controller decides. Brings `session`, `signer`, `kem` and `key_deriver` |
| `:pqc_controller` | Optional | Only on the machine that enrolls and commands devices. Brings `partner` |
| The TCP link (`lib/links/dangerous_pqc_tcp_link.silica`) | Optional | One link for the partner protocol over TCP; any link that carries bytes will do |

`tools/package.py --actors ...` builds a package with only the actors you name and what they bring
(`python3 tools/package.py --list` shows the table). Everything outside these parts (trust, links, framing,
timers, load limits) is the program's: [docs/developer-responsibilities.md](docs/developer-responsibilities.md).

How a request flows. Every actor answers the same way, so the program is never blocked:

```
your actor                          PQC_encrypt actor
    │  cast { op, id, data, key, ..., reply_to / reply }  │
    │ ───────────────────────────────────────────────────▶│  checks the request, does the work
    │                                                     │  (it may pass a secret to another of
    │                                                     │   its actors, never to you)
    │◀─────────────────────────────────────────────────── │
    │  cast { op, id, answer: :pqc_done or a refusal,     │
    │         data / key / handle in key_id }             │
```

On macOS and Linux the key store keeps identities in a file, under keys held in the Keychain (macOS) or a TPM 2.0 (Linux; a software TPM on a machine without one), which it reaches through foreign functions. So there the group and the root are `dangerous_PqcKeys` and `dangerous_PqcEncrypt`, and the program's module that uses them must be `dangerous_` too (Silica's rule E4021; docs/packaging.md).

A program starts the tree in one of two ways. Either way it waits with the plain module `PqcReady`, because Silica lets no program call into a `dangerous_` module:

- **As a tree of its own:** from `main`, after the failure reporter is registered, `spawn_registered_supervisor(PqcEncrypt, 0, :pqc_encrypt, ...)`, then `PqcReady@root_ready(root)`. That returns when every group is attached, so requests can be sent at once.
- **As a child of one of the program's supervisors:** a child row whose behavior is `PqcEncrypt@PqcEncrypt_child_start`, added with `add_child` or listed in the supervisor's `init`. `PqcReady@child_ready(child)` then returns when every group is attached.

The groups exist because their actors have different types: the actors that keep keys have a key table as their state, and the others do not. A supervisor's `init` returns one list with one row type, so it cannot list both groups; children added with `add_child` may have any type. The root's `init` therefore starts a helper actor, hands it the root's own reference, and the helper adds the groups. `init` runs every time the root is started, so a restarted root attaches its groups again by itself. Each group lists its own actors in its `init`, so a restarted group comes back complete. `tests/actor_kat/` restarts the root and then checks every answer.

A program's own actors keep whatever state type they like. Only the message record below is shared.

| Actor | Does |
|---|---|
| `:pqc_hasher` | SHA-384 and SHA-512, the hashes CNSA 2.0 names |
| `:pqc_kem` | ML-KEM-1024 key generation, encapsulation and decapsulation; keeps decapsulation keys; hands shared secrets to `:pqc_key_deriver` |
| `:pqc_key_deriver` | Keeps secrets under handles; HKDF and HMAC with SHA-384 or SHA-512; hands derived keys to `:pqc_cipher` |
| `:pqc_cipher` | AES-256-GCM encryption and decryption under keys it keeps by handle. It issues the nonce of each message it seals and answers with it: a requester cannot choose one, so none is used twice with a key |
| `:pqc_signer` | ML-DSA-87 key generation, signing and verification; keeps private keys by handle |
| `:pqc_session` | The PQNoise handshakes pqKK and pqIK with ML-KEM-1024, AES-256-GCM and SHA-512, and the sessions they establish: transport messages sealed and opened under a key and a counter for each direction. Keeps long-term keys, handshakes and sessions by handle |
| `:pqc_partner` | The partner protocol, for programs that want a controller to decide whom a device trusts: frames for a link, sessions with listed peers (pqKK) and with temporary peers that hold a controller's token (pqIK), enrollment, and the controller's commands. A session ends only by the program, the link, the controller's command, a new handshake that is authenticated, or a peer's silence when it is asked inside the session: no frame that anyone on the link could have made ends or replaces one, stops a handshake, or makes a message wait. A listed peer's handshake begins with a call and a challenge, so that message 1 is read only from the peer itself; a temporary peer's begins with a hail and the device's watchword, so that a recorded message 1 is never read again; and handshakes that are not answered end by themselves (a tick every second, by `send_after`). A device begins at its controller's epoch when it is enrolled or moved, a change its store refuses is not kept in memory either, and a wipe is answered and told only when it is done. Keeps the pin, the epoch and the trust list in the partner store. macOS and Linux |
| `:pqc_controller` | The controller of the partner protocol: enrolls devices, keeps the registry, sends commands, issues tokens. macOS and Linux |

Requests and answers are one record:

```silica
{ op: atom, id: int64, reply_to: atom, reply: actor_ref, answer: atom, data: string, key: string, info: string, nonce: string, length: int64, key_id: int64 }
```

A request names the operation in `op` (for example `:pqc_sha512`), puts the bytes in `data`, and says where the answer goes: a registered name in `reply_to`, or `:none` there and the asking actor's own reference (`self()`) in `reply`. An actor that answers by name puts its own reference in `reply` too; it is echoed and not used. So a program can ask from as many actors as it likes, none of them registered, such as one per connection. A cast to a reference whose actor has ended is dropped, and the extension's actor goes on. The answer echoes `op` and `id`, and carries `:pqc_done` and the result, or an atom that says why there is no result (for example `:pqc_unknown_key` or `:pqc_gcm_tag_mismatch`). Each actor's module header lists its operations, the fields each one reads, and its answers. An actor that asks the extension for work has this record as its own message type, because the answers are cast back to it.

### Keys stay inside the extension

A program never holds a secret: the extension makes every secret it uses and keeps it. `:pqc_kem`, `:pqc_key_deriver` and `:pqc_cipher` keep secrets in their own state and answer with a **handle**, a number that names the secret in the actor that keeps it:

1. One side asks `:pqc_kem` for a key pair (`:pqc_mlkem_keygen`). It gets the encapsulation key, which is public, and a handle for the decapsulation key, which stays in `:pqc_kem`.
2. The other side asks `:pqc_kem` to encapsulate to that key (`:pqc_mlkem_encaps`). `:pqc_kem` casts the shared secret straight to `:pqc_key_deriver`, which answers with the ciphertext and a handle. The first side decapsulates the ciphertext (`:pqc_mlkem_decaps`) and gets a handle the same way.
3. Each side asks `:pqc_key_deriver` to derive a key from its handle (`:pqc_hkdf_extract_sha384`, then `:pqc_derive_cipher_key_sha384`). The deriver casts the new key straight to `:pqc_cipher` and answers only with its handle. A key for HMAC tags is derived the same way (`:pqc_derive_mac_key_sha384`) and stays in the deriver.
4. Each side asks `:pqc_cipher` to seal or open data under that handle, and gets the ciphertext or the plaintext.
5. A program asks each actor to forget the handles it no longer needs (`:pqc_forget_key`).

```
 program              :pqc_kem               :pqc_key_deriver          :pqc_cipher
    │ keygen ────────────▶│ keeps dk
    │◀── ek, handle ──────│
    │ encaps(ek) ────────▶│── shared secret ──────▶│ keeps it
    │◀────────────────────────── ct, handle ───────│
    │ extract, derive_cipher_key(handle) ─────────▶│── AES key ──────────────▶│ keeps it
    │◀───────────────────────────────────────────────────────── handle ──────│
    │ seal / open(handle, data) ───────────────────────────────────────────▶│
    │◀───────────────────────────────────────────── ciphertext / plaintext ──│
      (only handles, public keys and data cross the program's side)
```

The deriver keeps every secret for one purpose: keying material (a shared secret, or an expanded output) is only extracted from, a PRK is only expanded from, and a MAC key only makes and checks tags. A request that names a secret of another purpose is answered `:pqc_wrong_key_purpose`. HKDF is made of HMAC, so a tag made with a PRK over an `info` and a byte 0x01 would be the cipher key derived with that `info`; with purposes, no tag is ever made with a key that anything is derived from (`docs/specification.md` §7.2).

Only handles, public data and answers cross between a program and the extension. The answer to a request is cast back by the actor that ends up holding the secret, after it holds it, so a request that names a handle cannot arrive before the secret does. Silica clears a message's memory when the message is released, and a secret's when it leaves an actor's state. `tests/kem_actor_kat/` runs this exchange from end to end, and `tests/key_actor_kat/` the derivation and encryption and their refusals.

The rule has no exceptions: no request brings a secret into the extension from a program, and none gives one out. Two actors of the extension do pass a secret to one another, in a message of their own, and a program could imitate that message. So the supervisor of the group draws 32 random bytes when it starts, a token that only its actors hold, and an actor takes a secret only from a message that carries it. Every secret the actors keep was made in the extension, from its random source or by derivation. So a test cannot give an actor a known key and compare what it computes with a reference: the actor tests show instead that two chains of derivation from one shared secret agree, and the known answers are checked where the bytes can be given, in the tests of the buffer functions and in NIST's vectors.

Signing works the same way. `:pqc_signer` makes a key pair (`:pqc_mldsa_keygen`), answers with the public key and a handle, and keeps the private key. A program asks for a signature by that handle (`:pqc_mldsa_sign`), and anyone with the public key asks for a verdict (`:pqc_mldsa_verify`). On macOS and Linux the key store keeps each key pair as its 32-byte seed, as it keeps identities; on the boards the signer keeps its keys itself. `tests/signer_actor_kat/` runs this.

### Two parties and a session

`:pqc_session` puts those pieces together as a published protocol, so that a program does not have to: PQNoise (Angel, Dowling, Hülsing, Schwabe and Weber, ACM CCS 2022), which is the Noise Protocol Framework with each Diffie-Hellman exchange replaced by a KEM. Two patterns are offered, each one round trip: `Noise_pqKK_MLKEM1024_AESGCM_SHA512` for two parties that each know the other's long-term public key in advance, and `Noise_pqIK_MLKEM1024_AESGCM_SHA512` where only the responder's key is known in advance and the initiator's travels in the first message, encrypted.

1. Each party asks for an identity (`:pqc_session_new_identity`): a long-term ML-KEM-1024 key pair and a SEEC key, kept in the actor. The answer is the public key, to give to peers, and a handle.
2. The initiator starts (`:pqc_handshake_start_kk` or `_ik`, with the responder's public key) and gets message 1 to send. The responder reads it (`:pqc_handshake_accept_kk` with the initiator's public key, or `_ik`, which answers with the key the message carried) and writes message 2 (`:pqc_handshake_answer`), which the initiator reads (`:pqc_handshake_finish`). Each message may carry a payload, and both sides may name a prologue, bytes they must agree on.
3. The handle of the handshake then names the session, and `:pqc_forget_key` ends it, removing every key it held. Each side seals (`:pqc_session_seal`) and opens (`:pqc_session_open`) transport messages, which open only in the order they were sealed: one that is replayed, out of order or altered is refused and nothing of it is decrypted.

```
 initiator's program        :pqc_session (each side)        responder's program
   start_kk / start_ik ──▶ message 1 ─── your link ───▶ accept_kk / accept_ik
                                                         answer ──▶ message 2
   finish ◀────────────── message 2 ◀── your link ─────
   seal / open ◀────────── transport messages ──────────▶ seal / open
                           (the responder is told :pqc_done_initiator_unauthenticated
                            until a transport message from the initiator opens)
   forget_key ── on every way a session ends ── forget_key
```

The initiator knows who the responder is when the handshake finishes. The responder knows who the initiator is only once it has opened a transport message from it, and until then the actor answers it `:pqc_done_initiator_unauthenticated` in place of `:pqc_done`. The random bytes of every handshake pass through SEEC, the paper's defence against a random source that an attacker can read: they are encrypted under a long-term key kept for nothing else. Long-term secrets are generated in the extension, are held only there, and cannot be loaded or read by a program. The key store, `:pqc_key_store` ([docs/key-store.md](docs/key-store.md)), keeps each identity as its seed, wrapped with AES-256-GCM under a key-encryption key that the platform holds, and seals every commit under that key, so a store file with a record removed or changed does not load (a store written by v0.2 is sealed once by a migration build: docs/key-store.md): on macOS a Keychain item, and the records in a file, so identities survive the program. On Linux the key-encryption keys are in a TPM 2.0 (a software TPM where the machine has none), and the records in a file, as on macOS. On the boards the store is memory for now (its own state, unwrapped: a key held in the same memory would protect nothing), so identities survive a restart of `:pqc_session` but not of the program. A forget destroys the key-encryption key the forgotten identity was wrapped under, after wrapping the others again under a new one. Until the store has given its identities back, `:pqc_session` answers `:pqc_key_store_not_ready`, and the program sends the request again. A program finds its identity again after a restart by the handle it kept: `:pqc_session_identity` answers with that identity's public key, or `:pqc_unknown_key`, or `:pqc_key_store_not_ready`, so it is also how a program asks whether the actor is ready. The actor knows nothing of links or of whom to trust: it takes and gives bytes, in messages of at most 65,535 bytes, and the program decides which public keys it accepts (`:pqc_session_check_peer_key` checks that one is well formed). The module header of `lib/actors/pqc_session.silica` lists the requests and answers and says what protects each payload, and [docs/partner-protocol.md](docs/partner-protocol.md) records how the protocol was read and tested. The protocol is all Silica. The one foreign code is the macOS platform pack's Keychain wrapper for the key store, which does no cryptography.

A program compiles a **package**, not the sources under `lib/`. `tools/package.py` writes one for the actors a program asks for, so a program carries only what it uses:

```
python3 tools/package.py --list
python3 tools/package.py --target hosted --actors hasher --out ../my_app/pqc
python3 tools/package.py --target nucleo --actors none --functions pqc_aes256_gcm --out ../my_board_app/pqc
```

- **Hosted targets (macOS, Linux)** get the chosen actors and their functions merged into one module that exports only the actors' behaviors, with the supervisors beside it. The buffer functions are private there: the compiler refuses a direct call to one.
- **The Nucleo** (not currently supported) gets separate modules with the buffer functions exported, so a board program may call them directly and save the memory a message costs. It may take actors, functions or both.

[docs/packaging.md](docs/packaging.md) explains why the tool is needed and how to use what it writes.

## Releases and bills of materials

A release is source code, never compiled code: the files git tracks under the paths `silica.bom` lists, with the
bill of materials and the cryptography bill of materials. `silica install Silica-Language-and-Compiler/PQC_encrypt`
unpacks it into a project's `ext/PQC_encrypt/`. A program on macOS compiles the hosted package in `dist/hosted/` and
`use`s `dangerous_PqcEncrypt`; a program on Linux (AArch64 or x86-64) compiles the one in `dist/linux/` and `use`s
`dangerous_PqcEncrypt` too. The root is the module that starts the actors. Each package's `silica.config.lines` lists its files in
the order the program's `silica.config` needs them, and `stdlib.lines` the Silica standard library modules to copy
in before them.

| File | What it is |
|---|---|
| `silica.bom` | The bill of materials, in the format of Silica's extension template: name, version, compilers and targets, the exported module, dependencies (none) and what a release holds |
| `contract/cbom.cdx.json` | The cryptography bill of materials (CBOM), CycloneDX 1.6: every algorithm, protocol, key and token, with the file and the text in it that show where each is used. `silica install` refuses a package without one |
| `contract/cryptography.md` | The same facts, for people |
| `tools/package.sh` | Builds `build/release/PQC_encrypt.zip` and its `.sha256` from `silica.bom`, with the release version stamped into the BOM and the CBOM |
| `tools/check_cbom.py` | Checks that the CBOM is well formed and agrees with `cryptography.md` and the source; the same file as in every Silica extension. `make bom_check` runs it and the packaging |

A change to the cryptography updates `contract/cbom.cdx.json` and `contract/cryptography.md` in the same commit.
A release attaches `PQC_encrypt.zip`, `PQC_encrypt.zip.sha256`, `silica.bom` and `cbom.cdx.json`.

## Status

| Module | What it implements | State |
|---|---|---|
| `lib/PqcEncrypt.silica.in`, `lib/groups/*.silica.in` | The extension's root supervisor and its groups, written per package by `tools/package.py` | Done, tested |
| `lib/bits/pqc_numbers.silica` | Public whole numbers in another integer type, bit by bit: Silica has no type conversions ([docs/specification.md](docs/specification.md) §14.1) | Done, tested |
| `lib/actors/pqc_hasher.silica` | The hashing actor | Done, tested |
| `lib/actors/pqc_kem.silica` | The ML-KEM-1024 actor, with decapsulation keys by handle | Done, tested |
| `lib/actors/pqc_key_deriver.silica` | The actor that keeps secrets and derives keys (HKDF, HMAC) | Done, tested |
| `lib/actors/pqc_cipher.silica` | The AES-256-GCM actor, with keys by handle | Done, tested |
| `lib/actors/pqc_signer.silica` | The ML-DSA-87 actor, with private keys by handle | Done, tested |
| `lib/actors/pqc_session.silica` | The actor for PQNoise handshakes and sessions, with identities, handshakes and sessions by handle | Done, tested on macOS, Linux AArch64 and Linux x86-64 |
| `lib/actors/pqc_partner.silica`, `lib/actors/pqc_controller.silica`, `lib/partner/pqc_frames.silica` | The partner protocol ([docs/partner-protocol.md](docs/partner-protocol.md), "The partner protocol as built"): a device's side, the controller's side, and the byte formats | Done, tested in one program against a driver in Python, and as three programs over TCP |
| `lib/links/dangerous_pqc_tcp_link.silica` | A link for the partner protocol over TCP, on macOS and Linux: frames behind a 4-byte length; each connection is bound to the peer whose handshake was finished on it, and until then gets nothing of a peer's ([docs/specification.md](docs/specification.md) §12.4.1) | Done, tested (`tcp_link_kat`) |
| `lib/actors/dangerous_pqc_partner_store.silica` | The partner store: the key store's code (`tools/gen_key_store.py`) over a second file, `pqc_partner.sildat`, for the partner protocol's records | Done, tested |
| `lib/actors/pqc_strings.silica` | Copies between message strings and buffers, for the actors | Done |
| `lib/hash/pqc_sha512.silica` | SHA-512 and SHA-384 (FIPS 180-4), one call or streaming | Done, tested |
| `lib/hash/pqc_sha256.silica` | SHA-256 (FIPS 180-4), for LMS and XMSS; not offered as an operation | Done, tested |
| `lib/hash/pqc_keccak.silica` | SHA3-256, SHA3-512, SHAKE128, SHAKE256 (FIPS 202), for ML-KEM and ML-DSA; not offered as operations | Done, tested |
| `lib/mac/pqc_hmac.silica` | HMAC-SHA-512 and HMAC-SHA-384 (FIPS 198-1), with tag verification | Done, tested (actor: `:pqc_key_deriver`) |
| `lib/kdf/pqc_hkdf.silica` | HKDF-SHA-384 and HKDF-SHA-512 (RFC 5869) | Done, tested (actor: `:pqc_key_deriver`) |
| `lib/cipher/pqc_aes256_gcm.silica` | AES-256 in Galois/Counter Mode (FIPS 197, SP 800-38D), constant time; AES-256 one block at a time (`block_key`, `block_encrypt`, `block_wipe`) | Done, tested (actor: `:pqc_cipher`) |
| `lib/kem/pqc_mlkem1024.silica` | ML-KEM-1024 (FIPS 203): key generation, encapsulation, decapsulation, constant time; the check of an encapsulation key, which encapsulation makes first, also on its own | Done, tested (actor: `:pqc_kem`) |
| `lib/noise/pqc_pqnoise.silica` | The PQNoise handshakes pqKK and pqIK (Post Quantum Noise, ACM CCS 2022) over ML-KEM-1024, with the symmetric state, AESGCM and SHA512 of the Noise Protocol Framework (revision 34), PRP-SEEC with AES-256 for the handshake's random bytes, and the session: a key and a 64-bit counter for each direction | Done, tested on macOS against a reference written from the two documents, and compared byte for byte with the Rust crate Clatter (actor: `:pqc_session`); the same test passes on Linux AArch64 and x86-64. Not yet run on a board |
| `lib/sig/pqc_mldsa87.silica` | ML-DSA-87 (FIPS 204): key generation, signing (hedged and deterministic) and verification, with a context string; constant time | Done, tested (actor: `:pqc_signer`). Uses about 21 KB of working memory, which is more than the Nucleo has free |
| `lib/sig/pqc_lms.silica` | HSS/LMS signature verification (RFC 8554, NIST SP 800-208): every SHA-256/256 and SHA-256/192 parameter set (RFC 9858), one to eight levels. Verification only, offered for hardware makers who sign their own firmware: this project signs none, and LMS signing must be done in a hardware security module. The SHAKE256 sets are not supported yet | Done, tested (no actor yet) |
| XMSS | | Not planned: CNSA 2.0 asks for LMS or XMSS, and LMS verification is here |

A module is written only once every Silica feature it needs is in a published compiler. Everything above was last built and tested on 2026-12-20 with Silica v0.1.7 on three hosts: macOS on Apple Silicon, with `silica-999879-macos-applesilicon`; Linux on AArch64 (a Raspberry Pi 5 running Debian 13), with `silica-999912-linux-aarch64`; and Linux on x86-64 (Ubuntu 24.04, with a TPM 2.0), with `silica-999912-linux-x86_64`. All three run every known-answer test, the ACVP vectors, `hosted_private_check`, `partner_actor_kat`, `tcp_link_kat` and `key_store_kat`; the two Linux hosts build against `dist/linux/`. It needs Silica v0.1.7 or later: on Linux (x86-64 and AArch64), Silica v0.1.6's runtime could lose an entry when a list was prepended to inside a frame that spans two stack chunks, and v0.1.7 fixes that. Since 2026-12-23 the tree needs Silica v0.1.10 or later: v0.1.10 refuses a buffer that is passed apart from its region (its rule E2319), the buffer functions now take the two as one parameter (see [Calling the buffer functions](#calling-the-buffer-functions-nucleo)), and v0.1.7 refuses that form where the caller's lifetime has another name than the parameter's. With v0.1.10 it has so far been built and tested on macOS only (`silica-999874-macos-applesilicon`: every test above), and the Nucleo and ESP32-S3 packages compile with its cross compilers.

Board results, kept as a record: the boards are not currently supported (see [Supported platforms](#supported-platforms)). 2026-12-10: on the NUCLEO-L476RG, run from flash with the Nucleo pack: `aes_gcm_kat`, `aes_block_kat`, `hash_kat`, `mac_kdf_kat`, `mlkem_kat`, `mldsa_kat`, `lms_kat`, `mlkem_timing`, `actor_board_kat`, `key_actor_kat`, `kem_actor_kat` and `signer_actor_kat` pass. All of these except `mlkem_timing` were run again on 2026-12-19 with Silica v0.1.6 (`silica-999951-STM32_L476RG_raw`) and pass. `:pqc_session` does not run a handshake on the Nucleo yet: its image now fits the flash (537,440 bytes with Silica's native Thumb-2 emitter), and `session_board_kat` makes three identities and the first message of a handshake, then runs out of memory when the second party, in the same program, reads it (docs/boards.md, "The session actor on the Nucleo"). `pqnoise_kat` prints all 483 of its lines correctly on the Nucleo, then its runner runs out of memory before it ends. The extension's actors on a board release their stacks after every request (`actor_release` in `boards/<target>/package.conf`; docs/boards.md), and `actor_kat`'s one-megabyte message is more than the board holds, so boards run `actor_board_kat` in its place. On both ESP32-S3 boards, run from RAM: `aes_gcm_kat`, `aes_block_kat`, `mac_kdf_kat` and `actor_board_kat` pass; the rest do not fit in RAM, and the board runtime cannot yet run code from flash (item 21). ML-KEM-1024 on the Nucleo takes 1.5 s to make a key pair, 1.8 s to encapsulate and 2.8 s to decapsulate (`tests/mlkem_timing`). `make package_check` compiles two Nucleo packages to assembly: `pqc_aes256_gcm` alone, and every actor with function modules beside it. It is not part of `make test`, because the Nucleo is not currently supported.

### The Nucleo pack

`boards/STM32-L476RG_raw/` holds the NUCLEO-L476RG's own versions of modules, in the way a Silica board pack does. A module there has the same name and interface as the shared one in `lib/` and replaces it in a Nucleo build. There are three so far, each made by a generator in `boards/STM32-L476RG_raw/tools/` that reuses the shared generator:

- `lib/kem/pqc_mlkem1024.silica` writes K-PKE's repeated steps once each, as tail recursion, and computes its zeta and gamma tables instead of writing out 256 constants: about 288 KB instead of 389 KB.
- `lib/hash/pqc_sha512.silica` does the 80 rounds of the compression function by tail recursion, with the round constants from a `case`: about 70 KB instead of 120 KB.
- `lib/hash/pqc_keccak.silica` does the 24 rounds of Keccak-f[1600] the same way: about 100 KB instead of 105 KB.

The pack's AES-256-GCM, which packed bytes into 32-bit words to save code, was dropped on 2026-12-17: Silica has no type conversions, and those packings were conversions inside constant-time functions. The Nucleo uses the shared module.

Two changes in the shared generators help every target. A reader in `pqc_strings` for a buffer of fixed length, and Keccak's absorb for ML-KEM's keys and ciphertexts, copy the buffer with `copy_buf` into one whose length is a name, use the one function that takes such a buffer, and zeroize the copy: one function each in place of six or seven. In a Nucleo image with `:pqc_kem`, `:pqc_key_deriver` and `:pqc_cipher` that took `pqc_strings` from 107 KB to 56 KB and `pqc_keccak` from 84 KB to 69 KB. ML-DSA-87's buffers are still handled in place, with no copy, because `:pqc_signer` has no heap to spare on the Nucleo.

That is still more than SRAM1 can hold beside a program, so a Nucleo program runs from flash.

How to use the extension on varied boards, and how boards will work as partners in post-quantum communication, is in [docs/boards.md](docs/boards.md). The design is in [docs/partner-protocol.md](docs/partner-protocol.md).

The changes Silica still needs are listed in [docs/needed-silica-changes.md](docs/needed-silica-changes.md). [docs/cnsa2-flow.html](docs/cnsa2-flow.html) is a diagram of how CNSA 2.0 intends the algorithms to be used together.

## Testing

```
make            # package the extension, then build and run every test
make generate   # regenerate the generated modules
make package    # write the default hosted packages (every actor): dist/hosted/ (macOS) and dist/linux/
```

`hash_kat`, `mac_kdf_kat`, `aes_gcm_kat`, `aes_block_kat`, `mlkem_kat`, `mldsa_kat`, `lms_kat` and `pqnoise_kat` call the buffer functions directly, as a program on the Nucleo may. `actor_kat`, `key_actor_kat`, `kem_actor_kat`, `signer_actor_kat`, `session_actor_kat` and `key_store_kat` are built against the hosted package and reach everything by message. `key_store_kat` runs one program nine times on one key store (on Linux, against one software TPM for all the runs, or the TPM that `PQC_TPM_TCTI` names): identities and ML-DSA-87 key pairs kept in one run are there in the next, a forgotten one is still gone, and handles go on after the ones given back. Between runs the test changes the store's file as someone who can write it could (a record taken out, the count in a commit's seal changed, every seal taken away as in a file v0.2 wrote): the store must refuse each, and only a program built to seal a store with no seal reads the last. One run is against a platform that does not destroy a key-encryption key (a hook that only this test's build of the platform wrapper has): a forget is then answered `:pqc_key_store_not_erased`, not `:pqc_done`, and the store goes out of use; the run after it finds it in use again, the erasure finished at its start. On Linux a program reads `PQC_TPM_TCTI` only when it is built with `PQC_TPM_TCTI_FROM_ENV=1`, as `make` builds the tests: a program built without it, as for production, uses the machine's TPM (`device:/dev/tpmrm0`) whatever its environment says (docs/key-store.md). `actor_board_kat` is `actor_kat` with a long message of 10,000 bytes of 'a' in place of 1,000,000, so that it fits on a board; `tests/actor_board_kat/make.py` writes it from `actor_kat`. The million-'a' message is a FIPS 180-2 test vector, not something SHA-384 or SHA-512 needs. `session_board_kat` is `session_actor_kat` as a board can hold it, written from it by `tests/session_board_kat/make.py`: the two requests with a message near Noise's limit of 65,535 bytes use 1,000 and 2,000 bytes, and two unfinished handshakes that the script does not use again are forgotten at once (two more requests, 82 in all), because both parties of every handshake are in the one program and each unfinished handshake is 8 KB of the actor's table. The last four start the extension as a tree of its own. `actor_kat` makes it a child of the test's supervisor and restarts its root before the test begins. Each is a Silica program that prints digests, tags or keys, and an `expected.py` that prints the same lines from Python's `hashlib` and `hmac`, or, for AES-256-GCM, ML-KEM-1024, ML-DSA-87 and HSS/LMS, from a reference written from the standards. `expected.py --self-check` compares the AES reference with the FIPS 197 example and Python's `cryptography` package, and the ML-KEM and ML-DSA references with OpenSSL. The HSS/LMS reference (`tests/lms_kat/lms_ref.py`) must accept every published test vector of RFC 8554 and RFC 9858, SHAKE256 ones included. `lms_kat` checks those vectors and signatures made by the reference for the widths and depths the vectors do not cover, each as published and after eight kinds of change, none of which may verify or end the actor. `tests/lms_kat/gen_runner.py` writes its runner from `cases.py`. `aes_block_kat` checks AES-256 one block at a time: the FIPS 197 example, NIST AESAVS's VarTxt and VarKey sets, patterned keys, many blocks under one key, the AESAVS Monte Carlo test, switching keys, that `block_wipe` leaves the working buffer all zeros, and GCM on the same buffers afterwards; `expected.py --self-check` compares its 433 blocks with the `cryptography` package. `make` compares the two, and also fails a test whose program exits with a status other than 0.

`pqnoise_kat` checks the PQNoise handshakes and the session byte for byte. Its reference, `tests/pqnoise_kat/pqnoise_ref.py`, is written from the Noise specification and the PQNoise paper as an interpreter of patterns, and uses the ML-KEM and AES references of the other tests. `cases.py` holds 67 scenarios that both sides run (`gen_runner.py` writes them into the Silica runner): whole handshakes of pqKK and pqIK with keys from seeds and fixed random bytes, of which every message, the coins after SEEC, the handshake hash and transport messages both ways are compared; the longest messages Noise allows; a byte changed at every kind of place in each message; the two sides disagreeing about a key, the prologue or the pattern; keys that fail ML-KEM's check; and a session's refusals: a message out of order, altered, replayed or too long, and the counter at its last value. It also asks for every step at the wrong time. The fixed random bytes go in through `write_1_with_coins` and `write_2_with_coins`, which exist for this test as `pqc_mlkem1024`'s `*_from_seed` functions do; the hosted package exports neither, so a program that reaches the extension by message cannot call them. `expected.py --self-check` compares the reference with `clatter_transcript.txt`: every message, hash and transport message that the Rust crate Clatter 2.3.0 produced for the four whole handshakes, given the same keys and random bytes. Clatter was built outside this repository, and nothing here needs it. `session_actor_kat` runs both patterns between two parties in one program through `:pqc_session`, with random bytes from the system, and asks for every refusal of the actor, a message at Noise's limit of 65,535 bytes and one over it, and that nothing sealed for a session opens once the session is forgotten.

A test program has the shape Silica asks of an application. `main.silica` only registers a failure reporter, starts a supervisor, sends the runner its one message and waits. The work is in the `*_runner.silica` module, in a supervised actor, which ends the program with status 0 when it is done. If the actor fails, the reporter prints the failure report and ends the program with status 70. The tests cover the padding edge of every block size and rate, the one-million-`a` message through the streaming interfaces, empty, short, block-sized and over-long HMAC keys, and HKDF output lengths up to 300 bytes, and an HKDF request one byte over the limit of RFC 5869.

`pqc_sha256`, `pqc_sha512` and `pqc_keccak` are generated by `tools/gen_*.py`, which compute every round constant from its definition in the standard, so none is typed by hand. Edit the generator, not the generated file.

`mldsa_kat` also checks that verification is strict about how a signature's hints are encoded. FIPS 204 (algorithm 21) requires hint positions in increasing order, counts that do not decrease or pass 75, and zero in the unused positions; a verifier that skips these accepts a second encoding of a valid signature. Each of the test's three signatures is altered in eight such ways and must be refused each time. `expected.py --self-check` confirms that OpenSSL refuses the same 24.

### NIST's test vectors

`acvp_aes`, `acvp_hash`, `acvp_mlkem`, `acvp_mldsa` and `acvp_lms` run the test vectors NIST publishes, the same kind an accredited lab uses to test an implementation for an algorithm certificate. `make acvp` runs only these.

| Test | What it runs | Lines compared |
|---|---|---|
| `acvp_aes` | AES-256 single blocks (830 cases) and the Monte Carlo test, 100 rounds of 1000 encryptions; AES-256-GCM encryption and decryption (375 cases each), half of the decryptions with a tag that must be refused | 1770 |
| `acvp_hash` | SHA-384 (132 messages) and SHA-512 (1024 messages), the Monte Carlo test of each, 100 rounds of 1000 hashes; HMAC with each (975 cases each) | 3306 |
| `acvp_mlkem` | ML-KEM-1024: key generation (25), encapsulation (25), decapsulation with valid and altered ciphertexts (10), and the checks of an encapsulation key and of a decapsulation key (10 each) | 80 |
| `acvp_mldsa` | ML-DSA-87: key generation (25), deterministic signatures byte for byte (15), and verification of valid and altered signatures and messages (30), all with contexts | 70 |
| `acvp_lms` | LMS verification with SHA-256/192, of valid and altered signatures and messages | 16 |

The vectors are in `tests/acvp/vectors/`. `tools/fetch_acvp.py` fetched them: the sample sets of NIST's ACVP server at one commit of `usnistgov/ACVP-Server`, and for AES-256-GCM the older CAVP file `gcmtestvectors.zip`, because the ACVP sample set for AES-GCM holds 128-bit keys only. It keeps the cases for the CNSA 2.0 parameter sets that the extension's interfaces can run. `tests/acvp/vectors/MANIFEST.json` counts what was kept and what was left out, with the reason for each. The main ones:

- SHA-384 messages whose length is not a whole number of bytes (892 of 1024): the hash modules take bytes.
- The large data tests of SHA-384 and SHA-512, of 1 GiB and more each.
- ML-DSA through its internal interface and with a pre-hash (135 cases): `pqc_mldsa87` offers `ML-DSA.Sign` and `ML-DSA.Verify`, which the cases with contexts exercise. The 15 hedged signatures of the set cannot be made again, because the module draws the random bytes itself; they are verified.
- The Monte Carlo test of AES decryption: the module has no block decryption, which AES-GCM does not need. The decryption cases for single blocks are run as encryptions of their plaintexts.

`tests/acvp/gen_runners.py` writes each test program from the vectors, with a case's inputs as hex string literals, and `tests/acvp/expected.py` prints NIST's expected results in the same form. The programs are written when a test is made and are not kept in the repository.

Passing these is not an algorithm certificate. A certificate comes from NIST's CAVP after an accredited lab runs vectors made for that test, and the extension has none.

### On the boards

```
tools/board_test.sh ESP32-S3_raw aes_gcm_kat /dev/cu.usbserial-120   # load into RAM and run
BOARD_EXEC=flash tools/board_test.sh STM32-L476RG_raw aes_gcm_kat    # program the flash and run
BOARD_EXEC=flash tools/board_test.sh STM32-L476RG_raw mlkem_timing   # time ML-KEM on the board
```

`tools/board_test.sh` copies the test and `lib/` to `build/board/`, with the board's pack laid over `lib/`. It compiles them with the board's cross compiler in `../silica/binaries`, then builds the image with the Silica board tools and runs it on the attached board. Last, it compares the output with `expected.py`. `BOARD_EXEC=flash` writes the Nucleo's flash once per run.

## Calling the buffer functions (Nucleo)

The Nucleo is not currently supported (see [Supported platforms](#supported-platforms)); this section is kept for when it is.

Put the modules a program uses in its `silica.config`, dependencies first, and `use` them. `tools/build_app.sh <directory>` builds such a program.

Three rules of the current compiler shape every call:

- **A buffer travels with its region, as one parameter.** Silica v0.1.10 refuses a function that takes a buffer and the region it was made in as two parameters (its rule E2319), so every buffer parameter of the modules is a pair of the two, named after the buffer with `_p`: `msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n))`. A size that is bound by name stays a parameter of its own, before the pair.
  - A caller that made the buffer writes the pair where it calls: `pqc_sha512@sha512(msg_n, (rm, msg), 0, msg_n, (ro, out))`. That puts two words in the caller's frame; no byte of the buffer is copied. Two buffers made in one region are two pairs that name the same region: `pqc_aes256_gcm@start((rc, cx), (rc, gx), (rk, key), (rn, nonce))`.
  - A function that only hands a buffer on passes the pair it was given (`absorb(cx_p, msg_n, msg_p, i, stop)`), so a tail recursion over a buffer builds nothing as it goes.
  - A function that reads or writes the buffer takes it out of the pair first, at the start of its `sequence`: `(_: region(LM, normal), msg: buf(LM, normal, uint8, msg_n)) <- msg_p;`. The region is named there, in place of `_`, only where the function uses it (to allocate in it, or for `zeroize`), because the compiler refuses a name that is bound and not used. Taking the pair apart is two loads, with no branch.
- **Buffer sizes are matched by name.** A buffer parameter of type `buf(LM, normal, uint8, msg_n)` accepts only a buffer whose size the caller bound to a variable named `msg_n`. The modules use these names: `msg_n` for messages, `key_n` for keys, `info_n` for HKDF info, and `out_n` for variable-length output. Fixed-size buffers, such as a 64-byte digest, use a literal size.
- **Region lifetimes are matched by name across modules.** A caller in another module names the lifetime of each region exactly as the module's parameter does, or calls through a small wrapper function in its own module, where lifetimes are matched by position. The modules use `LM` for message or input regions, `LK` for keys, `LC` for hash contexts and `LO` for output. `tests/mac_kdf_kat/main.silica` shows the wrapper pattern.

The message, the context and the output of a call must each be in a region of their own.

The modules follow these conventions:

- **Atoms are descriptive and start with `pqc_`**, so they do not collide with atoms elsewhere in a program. A function that only acts on buffers answers `:pqc_done`. A choice between algorithms is an atom, such as `:pqc_sha512` or `:pqc_sha384`, never a number.
- **An expected failure is an answer, not a crash.** `pqc_hkdf`'s expand functions answer `:pqc_done` or `:pqc_hkdf_output_too_long`, and the return type lists both, so a `case` on the answer must cover both.
- **Repetition is tail recursion.** Silica has no loops. A function that walks a buffer calls itself last, with its index advanced by the result of a leaf function that does one step. The compiler turns that self call into a jump, so the recursion uses constant stack for any buffer length.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
