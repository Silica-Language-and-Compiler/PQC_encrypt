# Cryptography in PQC_encrypt

This page lists every cryptographic algorithm, protocol, key, token and certificate this extension
implements or uses, as of the commit it is in. It is the readable view of the cryptographic bill of
materials (CBOM), [`cbom.cdx.json`](cbom.cdx.json) (CycloneDX 1.6).

- **Facts only.** Whether each item meets a given standard is kept in
  [PQC-Gap-Analysis](https://github.com/Silica-Language-and-Compiler/PQC-Gap-Analysis).
- **Keep it in step.** A change to any item below updates this page and `cbom.cdx.json` in the
  same commit. `python3 -I tools/check_cbom.py` checks that the two agree with each other and with the source.

Every algorithm here is written in Silica in this repository. Nothing calls or links code in another language.
The Nucleo pack (`boards/STM32-L476RG_raw/lib/`) holds smaller versions of four modules with the same interfaces;
the CBOM gives them as evidence beside the shared ones.

## 1. Libraries

None. The extension uses no cryptographic library; it uses the Silica standard library's `Supervisor` module and
storage carriers, and the compiler's builtins, among them `random_bytes`. On macOS the key store reaches the
platform's Keychain (the Security framework: `SecItemAdd`, `SecItemCopyMatching`, `SecItemDelete` and
`SecRandomCopyBytes`) through a foreign-function wrapper in the platform pack,
`platforms/macos-applesilicon/dangerous_exposure_source/platform_key/silica_pqc_platform_key.c`, to keep its
key-encryption keys; it does no cryptography there. On Linux it reaches a TPM 2.0 through tpm2-tss (`libtss2-esys`
and `libtss2-tctildr`: NV_DefineSpace, NV_Write, NV_Read, NV_UndefineSpace, and `getrandom` for the key) in
`platforms/linux/dangerous_exposure_source/platform_key/silica_pqc_platform_key.c`, for the same purpose; it asks
the TPM for no cryptography either.

## 2. Protocols

| Protocol | Patterns | Where it is used | Source |
|---|---|---|---|
| PQNoise: the Noise Protocol Framework (revision 34) with each Diffie-Hellman exchange replaced by a KEM (Angel, Dowling, Hülsing, Schwabe, Weber; ACM CCS 2022) | `Noise_pqKK_MLKEM1024_AESGCM_SHA512`, `Noise_pqIK_MLKEM1024_AESGCM_SHA512`, each one round trip; PRP-SEEC for the handshake's random bytes | Handshakes and sessions between two parties (`:pqc_session`) | `lib/noise/pqc_pqnoise.silica`, `lib/actors/pqc_session.silica` |
| The partner protocol (docs/partner-protocol.md, "The partner protocol as built"): frames over a link, enrollment, trust lists and commands from a controller, tokens for temporary peers | pqKK between a device and its controller or a listed peer; pqIK for a temporary peer, with an ML-DSA-87 token in message 1; the prologue binds both fingerprints and the session number, and for pqIK the responder's watchword, a random number of 62 bits from the system's random source that the responder tells a caller and changes after 32 handshakes and at every start, so that a recorded message 1 is not read again (specification §12.5.4). Before pqKK's message 1, a call and a challenge: an ML-KEM-1024 ciphertext for the caller's long-term key, and message 1 carries an HMAC-SHA-384 tag under a key derived from its shared secret with HKDF-SHA-384 (specification §12.5.2). Enrollment's two frames are in the clear and carry no authentication of their own: each side takes the other's encapsulation key only when its SHA-384 fingerprint is the one its program expects, which the application carries between the two out of band; the offer's ML-DSA-87 key, number and epoch are not covered by that fingerprint, so the device only holds an offer (no pin, no token taken, its epoch unchanged, nothing stored) until the controller confirms it inside the first pqKK session between the two, with the SHA-384 of the offer's body as the controller sent it: on a match the device stores the pin and the controller then registers the device; on a mismatch the device drops the offer, is no longer armed, and tells its program (specification §12.8) | `:pqc_partner`, `:pqc_controller`; macOS and Linux | `lib/actors/pqc_partner.silica`, `lib/actors/pqc_controller.silica`, `lib/partner/pqc_frames.silica` |

## 3. Algorithms

| Algorithm | Parameters | Where it is used | Source |
|---|---|---|---|
| ML-KEM-1024 | FIPS 203; NIST security category 5; key generation, encapsulation, decapsulation, and the check of an encapsulation key | `:pqc_kem`; PQNoise handshakes; the challenge of the partner protocol's call | `lib/kem/pqc_mlkem1024.silica` |
| ML-DSA-87 | FIPS 204; category 5; hedged and deterministic signing, verification, context string | `:pqc_signer`; tokens of the partner protocol (context `PQC_encrypt token v1`) | `lib/sig/pqc_mldsa87.silica` |
| HSS/LMS | RFC 8554, SP 800-208, RFC 9858; verification only; LMS_SHA256_M32 and M24, H5 to H25, with LMOTS_SHA256_N32 and N24, W1 to W8; one to eight levels | Firmware signature verification, by buffer function (no actor) | `lib/sig/pqc_lms.silica` |
| AES-256-GCM | FIPS 197, SP 800-38D; 256-bit key, 96-bit nonce, 128-bit tag; constant time | `:pqc_cipher`; the Noise cipher AESGCM; the key store's wrapped records and the seal of its commits | `lib/cipher/pqc_aes256_gcm.silica` |
| AES-256 | FIPS 197; one block at a time | The permutation of PRP-SEEC | `lib/cipher/pqc_aes256_gcm.silica` (`block_encrypt`) |
| SHA-512 | FIPS 180-4 | `:pqc_hasher`; HMAC-SHA-512, HKDF-SHA-512; the Noise hash SHA512 | `lib/hash/pqc_sha512.silica` |
| SHA-384 | FIPS 180-4 | `:pqc_hasher`; HMAC-SHA-384, HKDF-SHA-384; a device's fingerprint in the partner protocol (of its encapsulation key; public, a name); the controller's confirmation of an enrollment offer (of the offer's body; public, sent inside the session); the digest of a store's records in the seal of a commit | `lib/hash/pqc_sha512.silica` |
| SHA-256 | FIPS 180-4 | Inside HSS/LMS verification; the release checksum. Not offered as an operation | `lib/hash/pqc_sha256.silica`, `tools/package.sh` |
| SHA3-256 | FIPS 202 | Inside ML-KEM-1024. Not offered as an operation | `lib/hash/pqc_keccak.silica` |
| SHA3-512 | FIPS 202 | Inside ML-KEM-1024. Not offered as an operation | `lib/hash/pqc_keccak.silica` |
| SHAKE128 | FIPS 202 | Inside ML-KEM-1024 and ML-DSA-87. Not offered as an operation | `lib/hash/pqc_keccak.silica` |
| SHAKE256 | FIPS 202 | Inside ML-KEM-1024 and ML-DSA-87. Not offered as an operation | `lib/hash/pqc_keccak.silica` |
| HMAC-SHA-384 | FIPS 198-1; tag and constant-time verification | `:pqc_key_deriver`; inside HKDF-SHA-384; the tag of pqKK message 1 in the partner protocol | `lib/mac/pqc_hmac.silica` |
| HMAC-SHA-512 | FIPS 198-1; tag and constant-time verification | `:pqc_key_deriver`; inside HKDF-SHA-512 and the Noise HKDF | `lib/mac/pqc_hmac.silica` |
| HKDF-SHA-384 | RFC 5869 | `:pqc_key_deriver`, including AES-256 keys for `:pqc_cipher`; the key of that tag | `lib/kdf/pqc_hkdf.silica` |
| HKDF-SHA-512 | RFC 5869 | `:pqc_key_deriver` | `lib/kdf/pqc_hkdf.silica` |
| PRP-SEEC | PQNoise paper, Appendix E, with AES-256 | Every handshake's random bytes are encrypted under the SEEC key before use | `lib/noise/pqc_pqnoise.silica` (`seec_coins`) |
| random_bytes | Silica's builtin, from the platform's random source | Every secret the extension makes: key-generation seeds, encapsulation and signing randomness, handshake coins, the SEEC key, the hand-over token, the random part of each AES-GCM nonce. On the ESP32-S3 a key-grade source is still asked of Silica (`docs/needed-silica-changes.md`, item 23) | `lib/kem/pqc_mlkem1024.silica`, `lib/sig/pqc_mldsa87.silica`, `lib/noise/pqc_pqnoise.silica`, `lib/actors/pqc_cipher.silica`, `lib/actors/pqc_session.silica`, `lib/groups/PqcKeys.silica.in`. Also, for numbers that are not secret: the partner protocol's session and enrollment numbers (`lib/partner/pqc_frames.silica`) |

## 4. Keys, tokens and identities

Every secret is made inside the extension and kept there. No request brings a secret in or gives one out: a
program holds only handles, public keys and answers. Silica clears a message's memory when it is released, and a
secret's when it leaves an actor's state. The key store (`:pqc_key_store`, docs/key-store.md) keeps
`:pqc_session`'s identities and `:pqc_signer`'s ML-DSA-87 key pairs as their seeds: on macOS and Linux wrapped with
AES-256-GCM under a key-encryption key the platform holds (the Keychain on macOS, a TPM 2.0 on Linux), in a file.
On the boards it keeps only the identities, and the signer keeps its keys itself. The other actors' keys are lost
when the actor is restarted.

ML-DSA-87 signing writes each attempt's response `z` into the signature buffer before its bounds are checked, so a
rejected `z` (which FIPS 204 does not allow to be released) is in that buffer until the next attempt overwrites it.
Reviewed 2026-12-19: signing returns only after an accepted attempt, which has overwritten all of it; the buffer is
read only when signing answers `:pqc_done`; there is no path by which a rejected `z` leaves `:pqc_signer`
(`lib/sig/pqc_mldsa87.silica`, "The signature buffer during signing").

| Item | Type and size | Kept by | Source |
|---|---|---|---|
| ML-KEM-1024 decapsulation key | Private key, 3,168 bytes | `:pqc_kem`, under a handle | `lib/actors/pqc_kem.silica` |
| ML-KEM-1024 encapsulation key | Public key, 1,568 bytes | Answered to the program | `lib/actors/pqc_kem.silica` |
| ML-KEM-1024 shared secret | Shared secret, 32 bytes | Cast by `:pqc_kem` to `:pqc_key_deriver` with the hand-over token | `lib/actors/pqc_kem.silica` |
| Key deriver secret | Secret keys: shared secrets, pseudorandom keys and the keys derived from them | `:pqc_key_deriver`, under handles | `lib/actors/pqc_key_deriver.silica` |
| AES-256-GCM key | Secret key, 32 bytes; at most 2^32 - 1 messages | `:pqc_cipher`, under a handle | `lib/actors/pqc_cipher.silica` |
| AES-256-GCM nonce | 12 bytes: 8 random bytes chosen with the key, then a 4-byte count; issued by the actor, never by a requester | Sent with each sealed message | `lib/actors/pqc_cipher.silica` |
| ML-DSA-87 private key | Private key, 4,896 bytes, made from a 32-byte seed (FIPS 204 `ξ`) where the key store keeps it | `:pqc_signer`, under a handle, and on macOS and Linux the key store, as its seed | `lib/actors/pqc_signer.silica` |
| ML-DSA-87 public key | Public key, 2,592 bytes | Answered to the program | `lib/actors/pqc_signer.silica` |
| Session identity | A long-term ML-KEM-1024 key pair, made from a 64-byte seed (FIPS 203 `d ‖ z`) | `:pqc_session`, under a handle, and the key store, as its seed; the public key goes to peers | `lib/actors/pqc_session.silica` |
| SEEC key | Secret key, 32 bytes, made with each identity and used for nothing else | `:pqc_session` | `lib/actors/pqc_session.silica` |
| Call challenge secret | The 32-byte shared secret of a challenge (partner protocol), and the 48-byte MAC key derived from it; a responder keeps the MAC key until a message 1 has used it, an initiator until its tag is made | `:pqc_key_deriver`, under handles that `:pqc_partner` holds; made by `:pqc_kem` (responder) or by `:pqc_session` with the identity (initiator) | `lib/actors/pqc_partner.silica` |
| Session transport keys | Two 32-byte keys from the handshake's Split, each with a 64-bit counter; a session stops at 2^32 messages | `:pqc_session`, under the session's handle | `lib/noise/pqc_pqnoise.silica` |
| Hand-over token | 32 random bytes, drawn when the PqcKeys supervisor starts; given only to the actors that pass secrets to one another | `:pqc_kem`, `:pqc_key_deriver`, `:pqc_cipher`, `:pqc_session`, `:pqc_key_store` | `lib/groups/PqcKeys.silica.in` |
| Key store key-encryption key | Secret key, 32 bytes (AES-256); one per generation, destroyed when a forget moves the store to the next; macOS and Linux | macOS: the login Keychain, a file keychain: never synchronised, but a backup of it holds the key, and a restored backup brings back a key that a forget destroyed (the data-protection keychain, which would keep it on the device, needs a signed program; docs/key-store.md). Linux: an NV index of a TPM 2.0 in the owner's range, readable by any process that may open the TPM (a software TPM's state file where the machine has no TPM). The TPM is the machine's own; a program reads `PQC_TPM_TCTI` for another only when built with `PQC_TPM_TCTI_FROM_ENV=1` | `platforms/macos-applesilicon/dangerous_exposure_source/platform_key/silica_pqc_platform_key.c`, `platforms/linux/dangerous_exposure_source/platform_key/silica_pqc_platform_key.c`, `tools/gen_key_store.py` |
| Partner protocol token | Public, 6,260 bytes: the controller's fingerprint, the temporary peer's encapsulation key, permissions and a last epoch, signed with the controller's ML-DSA-87 key (context `PQC_encrypt token v1`); good at a device while the device's epoch is not past its last epoch | Given by the controller's program to the temporary peer, which sends it encrypted in pqIK message 1 | `lib/actors/pqc_controller.silica`, `lib/actors/pqc_partner.silica` |
| Partner store records | Public: a device's pin (the controller's encapsulation and ML-DSA-87 keys), epoch and trust list; a controller's registry; wrapped with AES-256-GCM under the partner store's key-encryption key for integrity, a new generation on every change (no rollback) | `pqc_partner.sildat` (mode 0600), and its KEKs in the Keychain or the TPM | `lib/actors/dangerous_pqc_partner_store.silica` |
| Key store commit seal | Each commit of a store's log (key store and partner store): the store's identifier, where the generation starts, the number of records the commit covers and their SHA-384 digest, sealed with AES-256-GCM under the key-encryption key. A record taken out of the file, put in or exchanged, and a commit without a seal, put the store out of use. It does not find the file put back as it was earlier in the same generation | `pqc_keys.sildat`, `pqc_partner.sildat` | `lib/actors/dangerous_pqc_key_store.silica`, `lib/store/pqc_key_wrap.silica` |
| Key store wrapped record | An identity's seed and SEEC key, sealed with AES-256-GCM under the key-encryption key; header, nonce, ciphertext, tag; macOS and Linux (the boards keep the seeds in the store's memory, unwrapped) | `pqc_keys.sildat` (mode 0600) | `lib/store/pqc_key_wrap.silica` |

## 5. Certificates

None.

## 6. Distribution

| Item | Cryptography | Source |
|---|---|---|
| Release checksum of `PQC_encrypt.zip` | SHA-256 checksum file; no signature | `tools/package.sh` |

## 7. Owners

| Surface | Owner |
|---|---|
| The algorithms, the actors and the protocol | Lee Scott Barney |
| Release integrity | Lee Scott Barney |
| This page and `cbom.cdx.json` | Lee Scott Barney |

## 8. Exposure and data lifetime

| Surface | Exposure | What it protects | Data lifetime | Harvest-now-decrypt-later |
|---|---|---|---|---|
| ML-KEM-1024 key establishment | Public keys and ciphertexts cross to peers | The shared secrets every derived key comes from | Until the keys are forgotten | Post-quantum: ML-KEM-1024 |
| AES-256-GCM sealed data | Ciphertexts and nonces cross to peers | Confidentiality and integrity of data | As long as the data is kept | As safe as the ML-KEM-1024 exchange its key came from |
| ML-DSA-87 signatures | Public | Authenticity of signed data | As long as signatures are checked | Post-quantum: ML-DSA-87 |
| HSS/LMS verification | Public | Authenticity of firmware signed elsewhere | As long as the firmware is used | Post-quantum: hash-based |
| PQNoise sessions | Handshake and transport messages cross to peers | Mutual authentication, confidentiality and integrity between two parties | The length of a session | Post-quantum: ML-KEM-1024; PRP-SEEC guards against a readable random source |
| Partner protocol | Frames cross a link; tokens are given to temporary peers | Who a device may talk to and obey: pins, trust lists, epochs, tokens | Pins and lists until changed by the controller; a token until a command passes its epoch; a trust list, and every session a list or a token authorised, until the controller is replaced (`new_controller`, specification §12.8) | Post-quantum: ML-KEM-1024 sessions, ML-DSA-87 tokens |
| Key store | At rest on macOS and Linux: the file `pqc_keys.sildat` (mode 0600) and Keychain items or TPM NV indices; in memory on the boards | Long-term identities across restarts | Until forgotten; a forget destroys the key-encryption key (crypto-erasure) and is answered `:pqc_done` only when the platform, read again, no longer holds it; otherwise `:pqc_key_store_not_erased`, and the destroy is tried again at each start before the store is used (docs/key-store.md) | Not applicable; never sent |
| Release checksum | Public | Integrity of a download | Each release, indefinitely | Not applicable; no signature |
