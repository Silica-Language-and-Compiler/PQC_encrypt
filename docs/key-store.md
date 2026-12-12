# The key store

The key store keeps the extension's long-term secrets so that they outlive the actor that holds them. It is request
P1 of the plan, built before BEES moves its identities into the extension (decided 2026-12-10).

It keeps the identities of `:pqc_session` and the ML-DSA-87 key pairs of `:pqc_signer`. An identity is a party's
ML-KEM-1024 key pair and its SEEC key. On the boards it keeps only the identities (see "The boards").

## The rules it follows

These are the owner's rules (2026-12-11):

- **Wrap, don't store.** A private key goes to a medium only when it is wrapped with AES-256 under a key that the
  platform holds. (A store that is only memory keeps nothing on a medium; see "Each target".)
- **The platform holds the key.** The key-encryption key (KEK) is kept by the platform:
  - macOS: the Keychain (or the Secure Enclave).
  - Linux: a TPM 2.0.
  - ESP32-S3: flash encryption under an eFuse key.

  Most of this hardware cannot do ML-KEM itself, so wrapping is the practical pattern.
- **Zeroise on forget.** `:pqc_forget_key`, and replacing an identity, must overwrite the key, not just drop it.
- **Long-term secrets are made in the extension, held only there, and cannot be loaded or read by a program**
  (2026-12-10). The store adds no request that takes a secret in or gives one out.

**FIPS 140-3.** Formal national-security use would also need FIPS 140-3 validation of the module. Neither BEES nor
PQC_encrypt has that. Following these rules makes the design compatible with it. It does not make it approved.

## What is stored

| Kind | Secret (plaintext, before wrapping) | Owner |
|---|---|---|
| 1, an identity | The ML-KEM-1024 seed `d ‖ z` (64 bytes, FIPS 203 `ML-KEM.KeyGen_internal`), then the SEEC key (32 bytes) | `:pqc_session` |
| 2, an ML-DSA-87 key pair | The seed `ξ` (32 bytes, FIPS 204 `ML-DSA.KeyGen_internal`) | `:pqc_signer` |

Each owner numbers its handles from 1, so the store tells two secrets apart by kind and handle together. A record's
header holds both.

**Seeds, not keys.** A key is stored as its seed, never as the expanded key. FIPS 203 (section 3.3) allows the
seed as the stored form of a decapsulation key. It is 64 bytes instead of 3,168, and the key made from it again is
always consistent with its encapsulation key. `:pqc_session` now makes an identity from a seed drawn from the
system's random source, with `keygen_from_seed`. When the identity comes back from the store, it makes the key
again from the seed. `:pqc_signer` does the same with ML-DSA-87's 32-byte seed, which FIPS 204 (section 3.6.3)
allows as the stored form of a private key of 4,896 bytes.

### A wrapped record (`lib/store/pqc_key_wrap.silica`)

```
header (18 bytes) | nonce (12) | ciphertext (as long as the secret) | tag (16)
header = version 1 (1 byte) | kind (1) | generation (8, big-endian) | handle (8, big-endian)
```

- **Algorithm.** AES-256-GCM (FIPS 197, SP 800-38D).
- **Additional data.** The header followed by the label `PQC_encrypt key store v1`. A record cannot be moved to
  another handle, kind or generation, or read by another use of the same key, without its tag failing.
- **Nonce.** 96 bits from the system's random source.
- **Nonce bound.** One KEK wraps only the records of its own generation, at most a few hundred. That is far below
  the 2^32 random nonces that SP 800-38D (section 8.3) allows under one key.

### The log

The store is a Silica storage carrier, a `(:store)` log of records. Records are only ever appended, replayed and
released. There are two kinds of record:

- **A key record**, as above.
- **A commit**: a header of kind 17 with the generation and handle 0, then the store's 16-byte random identifier.

**Generations.** A generation is one KEK and the records wrapped under it. The highest generation whose commit is
in the log is the current one, and its records are the store's contents. Every other record is dead.

### Forgetting: crypto-erasure

A forget can't overwrite a record in place: Silica's storage carriers have no update or delete. When a forget
releases blocks, the medium still holds their bytes until they are written over. So a forget makes the bytes
useless instead:

1. Every other record is wrapped again under a **new KEK** (generation `g + 1`), and the commit of `g + 1` is
   written.
2. When that is durable, the **old KEK is destroyed** on the platform, and the blocks of generation `g` are
   released.
3. Only then is the program answered `:pqc_done`.

From then on, what was wrapped under the old KEK can't be opened by anyone, and that includes the forgotten key.
This also defeats a rollback: an old copy of the file holds only records whose KEK no longer exists.

**In memory, on forget.** `:pqc_session` drops the identity from its table at once. Silica clears all memory when
it is released, so the expanded key is overwritten as well.

**After a crash.** The store is either still at the old generation (the forget was not answered) or at the new
one. When the store starts, it destroys the KEKs of the generations just below and just above the current one,
which a crash may have left behind.

### Checks when the store is read

- **Count.** The replay must give exactly as many records as the carrier's log said it holds.
- **Every record opened.** Every record of the current generation is opened under its KEK.

If either check fails, the store goes out of use (`:pqc_key_store_damaged`); it doesn't skip the bad record. The
carrier's own CRC finds damaged bytes. These checks find records that are whole but are not the store's own.

## Who talks to it

`:pqc_key_store` belongs to the group `PqcKeys`.

**The token.** Its state is not a key table, so it can't be a row of the group's `init`. A helper that `init`
starts adds it with `add_child`. The helper is given the group's hand-over token, the same 32 random bytes the
group's actors hold under handle 0.

On a host the store is a `:dangerous` child, and Silica's runtime damages a supervisor's table when such a child is
added to a supervisor that has children listed in `init` (docs/needed-silica-changes.md, item 30). So a group with
the store lists no children in `init`: the helper adds every actor first, then the store. `PqcReady` waits until
every group has all its children. Every request to the store, and every hand-over from it, carries that token.
A message without it is dropped. A program has no token and gets no secret.

**Saving a new identity.** `:pqc_session_new_identity` goes like this:

1. `:pqc_session` makes the seeds and reserves a handle, then sends `:pqc_store_keep` to the store.
2. The store wraps the record, writes it and waits until it is durable.
3. The store hands the seeds back to `:pqc_session`, which keeps the identity from then on.
4. Only then does the store answer the program, for `:pqc_session`, with the encapsulation key and the handle.

So a program is never told of an identity that would not survive a restart.

**Restoring.** When `:pqc_session` starts, it has no identities. When the group starts, its helper sends the store
`:pqc_store_restore`, through the reference `add_child` answered for the store, and the store hands each identity
back to `:pqc_session`, then sends `:pqc_restore_done`. So the identities are normally back before a program's
first request. When `:pqc_session` alone is started again, it asks the store itself, once. Until they are
back, `:pqc_session` answers every request except `:pqc_session_check_peer_key` with `:pqc_key_store_not_ready`,
and the program sends the request again. A program keeps only the handle of its identity: after a restart,
`:pqc_session_identity` with that handle answers with the identity's public key once it is back (or
`:pqc_unknown_key` if it was forgotten), and so also tells the program that `:pqc_session` is ready.

**Forgetting.** Forgetting an identity goes the same way: `:pqc_session` forgets it at once and sends
`:pqc_store_forget`. The store answers the program when the identity can no longer be read from the medium either.

**Answers a program can now get:**

| Answer | Meaning |
|---|---|
| `:pqc_key_store_not_ready` | The identities are not back yet; send the request again. |
| `:pqc_key_store_unavailable` | The store could not be opened. For example, another program holds the file. |
| `:pqc_key_store_damaged` | A record failed its checks. |
| `:pqc_key_store_no_platform_key` | The platform would not give or make a KEK. |
| `:pqc_key_store_full` | The store has no room for the record. |

## Each target

| Target | Medium | KEK | Survives |
|---|---|---|---|
| macOS (`platforms/macos-applesilicon`) | `(:backing, "pqc_keys.sildat", 65536, :trim)`: the file in the program's working directory, mode 0600, locked while open | Login Keychain: a generic-password item per generation, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, reached through FFI | A program restart |
| Linux, AArch64 and x86-64 (`platforms/linux`) | The store's own state, in memory | None: the seeds are kept unwrapped | A restart of `:pqc_session` |
| NUCLEO-L476RG, ESP32-S3 (`boards/…`) | The store's own state, in memory | None: the seeds are kept unwrapped | A restart of `:pqc_session` |

**Why the memory form wraps nothing.** On Linux and the boards the store is memory: the actor's own state, with no
log, no generations and no wrapping. A key-encryption key held in the same memory as what it wraps would protect
nothing. The rule "wrap, don't store" is about what leaves memory for a medium. A forget drops the secret from the
state, and Silica clears memory when it is released, so it is overwritten.

**Why not Silica's `(:memory)` carrier.** The boards don't provide the `(:store)` carrier kind at all (E2410).
Leaving the log out also keeps the store small on the Nucleo: the log form added about 200 KB there.

### macOS

**The KEK's path.** The C wrapper (`platforms/macos-applesilicon/dangerous_exposure_source/platform_key/`) makes
each KEK from `SecRandomCopyBytes` and adds it to the Keychain. Silica code never supplies a KEK. Silica reads one
as four 64-bit words. It never passes through a heap string. The words go into a buffer that is zeroised after
use. The wrapper wipes its own copy when the fourth word is read, and when a call fails.

**A Keychain item belongs to the program that made it.** Measured 2026-12-11: another binary, or a rebuilt copy
of the same program that isn't signed with the same identity, is refused (`errSecUserCanceled`, -128, and
`errSecInvalidOwnerEdit`, -25244, on delete). Another program on the machine can't read the store's KEKs, which is
the protection wanted. But **a program must be signed with a stable identity** (a Developer ID, or a stable local
signing identity) for a new build of it to open the store an older build wrote. Unsigned and ad-hoc-signed builds
lose access to their store at every rebuild. The store then answers `:pqc_key_store_no_platform_key` and writes
nothing over the old file.

**The Secure Enclave** holds only P-256 keys, and its ECIES wraps with AES-128 for them, so it can't hold or apply
the AES-256 KEK itself. Its keys also need a signed program with a keychain-access-group entitlement. The Keychain
item is the platform key here. A Secure Enclave key that wraps the Keychain item is a possible later step.

**`dangerous_`.** The store module starts a `(:backing)` carrier and calls foreign functions, so it is a
`dangerous_` module. Silica's rule E4021 then makes every module above it `dangerous_` too: `dangerous_PqcKeys`,
`dangerous_PqcEncrypt`, and the program's own modules that use them (a test's `main.silica` is built as
`dangerous_main.silica`). Rule E4042 lets only an FFI worker call into a `dangerous_` module. So a program starts the
root itself with `spawn_registered_supervisor` and waits with the plain module `PqcReady`, the same way on every
target (docs/packaging.md).

**Linking.** A program that uses the macOS package links three things:
- Silica's store wrapper (`libsilica_store.a`, from Silica's standard library);
- the platform pack's wrapper (`libsilica_pqc_platform_key.a`);
- `-framework Security -framework CoreFoundation`.

`tools/build_app.sh` builds both archives and links them.

**The file name.** The file name is a literal in the carrier's declaration, so every program that uses the package
keeps its store as `pqc_keys.sildat` in its working directory. A second program in the same directory is refused
while the first holds the lock.

### Linux

pix has no TPM, and no TPM 2.0 library is installed, so the TPM wrapper could not be built or tested. Linux's pack
therefore takes the memory form. Nothing goes to disk, and identities survive a restart of `:pqc_session` but not
of the program, as before the store. The TPM 2.0 wrapper is the next step for Linux.

### The boards

The boards take the memory form until Silica has a storage carrier in flash (`:flash_region`,
docs/needed-silica-changes.md item 24). Then the boards take the log form, with wrapping. On the ESP32-S3 that
also needs flash encryption under an eFuse key.

On the boards the store keeps only `:pqc_session`'s identities. `:pqc_signer` keeps its key pairs in its own state,
as before the store: its pack's store does not list it as an owner, so the package gives it no token, and without
one it does not use the store. On the Nucleo the signer has no heap to spare: with the token's entry in its table it
ran out of memory at its second verification (docs/needed-silica-changes.md, item 13). A memory store would give
the signer's keys nothing more than its own state does, except surviving a restart of the signer alone.

**On the Nucleo.** `session_actor_kat` didn't fit before the store (217,520 bytes too large). The store's memory
form adds 27 KB; with the test's script made a table, the image is 201,744 bytes too large (2026-12-11).

## Not yet

- **Linux:** a TPM 2.0 wrapper.
- **Boards:** `:flash_region`, and the eFuse key on the ESP32-S3.
- **What Silica would need** is in docs/needed-silica-changes.md:
  - item 27: the compiler links a storage medium's foreign wrappers itself;
  - item 28: a store carrier whose owner has ended releases its lock;
  - item 29: a trim that overwrites the blocks it releases;
  - item 30: a defect, where a `:dangerous` child added to a supervisor that has `init` children damages its table.
