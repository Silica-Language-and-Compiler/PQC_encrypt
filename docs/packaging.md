# Packaging the extension for a program

A program does not compile the sources under `lib/` directly. It compiles a **package**: the part of the extension that program needs, in the form its target needs. `tools/package.py` writes the package.

## Why there is a packaging tool

There are two reasons, and each one alone would require it.

### 1. A program should carry only what it uses

The ST NUCLEO-L476RG has 1 MB of flash and 128 KB of RAM. A board program that only encrypts and decrypts must not also carry the hashing actor or, later, the signature code.

The function modules are already independent of each other: `pqc_aes256_gcm` needs no other module, and `pqc_hkdf` needs only `pqc_hmac` and `pqc_sha512`. The supervisors are different. A Silica supervisor names its children in its own source, and each child's module brings its algorithms with it. Fixed supervisors would give every program every actor.

So the supervisors are written to order. The tool takes the list of actors a program asks for and writes a group supervisor for each group that has one of them, with exactly those children, and a root that attaches exactly those groups.

### 2. The buffer functions are private everywhere except on the Nucleo

On hosted targets (macOS and Linux) a program reaches the extension only through its actors. On the Nucleo a program may also call the buffer functions directly, because every message costs memory there.

Silica has one visibility rule, `export`. A function that another module calls must be exported, and an exported function can be called by every module. Silica has no way to export a function to some modules and not others, and no way to compile a module differently for different targets.

So for hosted targets the tool merges the chosen actors and every function they need into **one module**, `pqc_encrypt_actors`, and exports only the actors' behaviors, which the group supervisors start. The functions are then private to that module, and the compiler refuses a direct call to one (error E1011). `make` checks this with `tests/hosted_private_check/`.

The supervisors cannot be merged in as well: a Silica module holds one supervisor.

For the Nucleo the tool leaves the modules separate, with their functions exported.

## What you can ask for

```
python3 tools/package.py --list
```

prints the actors and the function modules. At the time of writing:

```
Actors (--actors):
  cipher         :pqc_cipher        PqcKeys     AES-256-GCM encryption and decryption under keys it keeps by handle
  controller     :pqc_controller    PqcKeys     the controller of the partner protocol: enrollment, the registry, commands to devices, tokens for temporary peers [brings partner]
  hasher         :pqc_hasher        PqcDigests  SHA-384 and SHA-512, the hashes of CNSA 2.0
  kem            :pqc_kem           PqcKeys     ML-KEM-1024 key generation, encapsulation and decapsulation; keeps decapsulation keys; hands shared secrets to :pqc_key_deriver [brings key_deriver]
  key_deriver    :pqc_key_deriver   PqcKeys     keeps secrets under handles; HKDF and HMAC with SHA-384 or SHA-512; hands derived keys to :pqc_cipher [brings cipher]
  partner        :pqc_partner       PqcKeys     the partner protocol: frames, sessions with listed and temporary peers, enrollment, the controller's commands [brings session, signer, kem, key_deriver]
  session        :pqc_session       PqcKeys     PQNoise handshakes pqKK and pqIK (ML-KEM-1024, AES-256-GCM, SHA-512) and the sessions they establish; keeps identities, handshakes and sessions by handle
  signer         :pqc_signer        PqcKeys     ML-DSA-87 key generation, signing and verification; keeps private keys by handle
Function modules (--functions, nucleo only):
  pqc_aes256_gcm     needs nothing else
  pqc_hkdf           needs pqc_sha512, pqc_hmac
  pqc_hmac           needs pqc_sha512
  pqc_keccak         needs nothing else
  pqc_mldsa87        needs pqc_keccak
  pqc_mlkem1024      needs pqc_keccak
  pqc_pqnoise        needs pqc_sha512, pqc_hmac, pqc_hkdf, pqc_aes256_gcm, pqc_keccak, pqc_mlkem1024
  pqc_sha256         needs nothing else
  pqc_sha512         needs nothing else
  pqc_strings        needs nothing else
```

`partner` and `controller` are offered for macOS and Linux only (their `pqc-actor` line says `targets=hosted`): the
partner protocol does not fit on the boards yet (docs/partner-protocol.md, "Will it fit?"). Their state is their own,
not a key table, so the group's helper adds them with the initial state their module's `initial(token)` makes
(`state=own`), as it adds the stores.

You name what your program uses. The tool adds whatever those modules need, in the right order, and any actor that a chosen actor cannot work without (`kem` brings `key_deriver`, and `key_deriver` brings `cipher`, because each hands secrets to the next).

| Option | Meaning |
|---|---|
| `--target hosted` | The actors and their functions merged into one module, with the functions private. The default. |
| `--target nucleo` | Separate modules with public functions, with the Nucleo pack's modules in place of the shared ones. |
| `--target esp32` | Separate modules with public functions, the shared modules. |
| `--actors a,b` | The actors to include, by short name. `all` is the default; `none` is allowed on the Nucleo. |
| `--functions m,n` | Board targets only: function modules the program calls directly. |
| `--out DIR` | Where to write. The default is `dist/hosted` or `dist/nucleo` in this repository. |

## The shape of a package

```
PqcEncrypt                 the extension's root supervisor
 ├─ PqcDigests             a group: the actors that keep nothing between requests
 └─ PqcKeys                a group: the actors that keep keys
```

A group holds actors of one type, and lists them in its `init`. The groups have different types, so the root cannot list them in its `init`, which returns one list with one row type. Children added with `add_child` may have any type. The root's `init` starts a helper actor and gives it the root's own reference (`self()` inside `init` is the supervisor), and the helper adds each group with `add_child`.

`init` runs every time a supervisor is started. So when the root is restarted, the groups are attached again with nothing else to do, and when a group is restarted, it comes back with all its actors.

A package has only the groups that have a chosen actor.

## A hosted program

```
python3 tools/package.py --target hosted --actors hasher,cipher --out ../my_app/pqc
```

A hosted package is built for one platform, the one the tool runs on unless `--platform` says otherwise
(`macos-applesilicon`, `linux-aarch64` or `linux-x86_64`). A platform's pack, `platforms/<platform>/`, holds what
differs between hosts, as a board's pack does; Linux on AArch64 and on x86-64 share one, `platforms/linux/`, because
nothing in it depends on the processor:
- `lib/`: modules that replace the shared ones;
- `dangerous_exposure_source/`: the C behind a foreign function.

Today the only difference is the key store (docs/key-store.md):
- **macOS:** the store keeps identities in a file, under key-encryption keys held in the Keychain. It reaches the
  Keychain through foreign functions, so it is a `dangerous_` module.
- **Linux:** the same file, with the key-encryption keys in a TPM 2.0 (a software TPM on a machine that has none),
  reached through foreign functions too. So on both hosts the store, the group and the root are `dangerous_`.

### What the package holds

The tool writes:
- `pqc_encrypt_actors.silica`: the actors and their functions, merged.
- One file per group, and the root.
- `PqcReady.silica`.
- `silica.config.lines` and `stdlib.lines`.

A package with `:pqc_session`, or on macOS and Linux with `:pqc_signer`, also has the key store. On macOS that means the store
(`dangerous_pqc_key_store.silica`, merged with the functions it needs) and its foreign bindings
(`dangerous_pqc_platform_key.silica`). A package with `:pqc_partner` or `:pqc_controller` also has the partner store,
`dangerous_pqc_partner_store.silica`: the same code over a second file, `pqc_partner.sildat` (1 MiB), which keeps the
partner protocol's pins, epochs, trust lists and registry (docs/partner-protocol.md, "What is kept, and where"). The
group's helper asks each store to give each of its owners their records back, kind by kind.

**Why the root is `dangerous_` on the hosts.** Silica's rule E4021 makes every module that uses a `dangerous_` module
`dangerous_` too. On macOS and Linux, a package with the store therefore has `dangerous_PqcKeys` and
`dangerous_PqcEncrypt` where the boards have `PqcKeys` and `PqcEncrypt`. The program's own module that uses the root must be
`dangerous_` as well: name its file `dangerous_main.silica`, and write `dangerous_PqcEncrypt` where this page writes
`PqcEncrypt`. `tools/build_app.sh` does that for this repository's tests, from their `main.silica`.

### Using it

1. **List the files in the program's `silica.config`**, in this order:
   - `Supervisor.silica`;
   - the Silica standard library modules that `stdlib.lines` names (the key store's storage carrier), copied from
     Silica's `compiler/stdlib/`;
   - the lines of `silica.config.lines`, with the directory in front of each;
   - the program's own modules.

   On macOS and Linux, for example:

   ```
   Supervisor.silica
   Carrier.silica
   storelog.silica
   dangerous_store.silica
   dangerous_store_backing_carrier.silica
   pqc/pqc_encrypt_actors.silica
   pqc/dangerous_pqc_platform_key.silica
   pqc/dangerous_pqc_key_store.silica
   pqc/PqcDigests.silica
   pqc/dangerous_PqcKeys.silica
   pqc/dangerous_PqcEncrypt.silica
   pqc/PqcReady.silica
   my_actor.silica
   dangerous_main.silica
   ```

   `Supervisor.silica` is the supervisor trait from Silica's standard library (`compiler/stdlib/Supervisor.silica`).
   A program keeps its own copy, as the Silica guide says.

   **Linking on macOS.** A macOS program with the store links two archives:
   - Silica's store wrapper, `libsilica_store.a`, built from Silica's `compiler/stdlib/net/silica_store.c`, with its
     sidecar `silica_store_wrapper.meta` under `dangerous_exposure_source/sockets/`;
   - the platform pack's wrapper, `libsilica_pqc_platform_key.a`, built from
     `platforms/macos-applesilicon/dangerous_exposure_source/platform_key/silica_pqc_platform_key.c`, with its
     sidecar under `dangerous_exposure_source/platform_key/`.

   Link with `-framework Security -framework CoreFoundation`. `tools/build_app.sh` builds and links all of it. The
   program must be signed with a stable identity for a new build of it to open the store an older build wrote
   (docs/key-store.md).

   **Linking on Linux.** The same two archives, the platform pack's from
   `platforms/linux/dangerous_exposure_source/platform_key/silica_pqc_platform_key.c` (it needs the tpm2-tss
   headers: `libtss2-dev`), and `-ltss2-esys -ltss2-tctildr`. `tools/build_app.sh` stops with an error on a machine
   where no TPM 2.0 answers; such a machine runs a software TPM, names it in `PQC_TPM_TCTI`, and builds with
   `PQC_TPM_TCTI_FROM_ENV=1`, without which a program does not read that variable (docs/key-store.md).

   **Moving a v0.2 store to v0.3.** v0.3 seals every commit of the store and refuses a store with no seal. To keep
   the identities a v0.2 program kept, build the program once with `PQC_SEAL_UNSEALED_STORE=1 tools/build_app.sh`,
   run it once (it reads the old store and seals it before anything else), then build it again without the
   variable and deploy that build. A migration build takes any unsealed store as genuine for as long as it runs:
   never deploy one (docs/key-store.md).

   | Build variable | Who sets it | What it does |
   |---|---|---|
   | `PQC_TPM_TCTI_FROM_ENV=1` | tests, and machines with no TPM (Linux) | the program reads which TPM to use from `PQC_TPM_TCTI` |
   | `PQC_KEK_TEST_HOOKS=1` | `make key_store_kat` and `make partner_actor_kat` only | the platform wrapper's test hooks (a destroy that fails) |
   | `PQC_SEAL_UNSEALED_STORE=1` | a one-time migration from v0.2 | the store seals an unsealed store when it loads it |

   A production program is built with none of them.

2. **Start the extension, then wait for it.** Register the failure reporter first, whichever way you start it.

   **Why not `PqcEncrypt@start()`.** Silica lets no program call into a `dangerous_` module except from an FFI
   worker (rule E4042). So a program spawns the root itself, and waits with `PqcReady`, which is a plain module.
   It is the same on every platform and board.

   As a tree of its own, from `main`:

   ```silica
   pqc: supervisor_ref <- spawn_registered_supervisor(PqcEncrypt, 0, :pqc_encrypt, stack_policy(0, :keep_last_message), state_policy(:keep_state_area));
   _: atom <- PqcReady@root_ready(pqc);
   ```

   `root_ready` returns when every group is attached. `tests/key_actor_kat/main.silica` does this.

   Or as a child of one of the program's supervisors, added with `add_child`:

   ```silica
   added: { ... } <- call_supervisor(my_supervisor, { op: :add_child, child: {
       id: :pqc_encrypt,
       agent_type: :supervisor,
       initial_state: 0,
       behavior: PqcEncrypt@PqcEncrypt_child_start,
       restart: :permanent,
       shutdown: 0,
       flavor: :plain,
       state_policy: state_policy(:keep_state_area)
   } } impl SupervisorMessage {});
   _: atom <- PqcReady@child_ready(added.child);
   ```

   `tests/actor_kat/main.silica` does this, and then restarts the extension's root to show that it recovers.

3. **Send requests** to the actors by their registered names. The README describes the message record, and each
   actor's module header lists its operations and answers. An actor that asks the extension for work has that
   record as its message type, because the answers are cast back to it. Its state type is its own.
   - **Retry on not-ready.** `:pqc_session`, and `:pqc_signer` where the store keeps its keys, answer
     `:pqc_key_store_not_ready` until the key store has given back their secrets, usually before the first
     request. Send such a request again.

### Two things to know about starting and restarting

- **Wait before the first request.** For a moment after the root starts, or is restarted, its groups are not
  attached yet. A request cast to one of the extension's actors in that moment fails the actor that cast it, with
  `actor_not_found`; a cast to a name nobody holds does not answer `false`. `PqcReady` exists so a program does not
  send its first request too early. After a restart of the root, a program that holds the root's reference can
  wait again.
- **The helper is not supervised.** If it can't attach a group, it fails with `(:explicit, :pqc_group_not_attached)`,
  and the program's failure reporter is told. One idle helper stays behind for each time the root was started.

## A Nucleo program

A board program chooses actors, functions or both.

**Only what is needed to encrypt and decrypt, called directly:**

```
python3 tools/package.py --target nucleo --actors none --functions pqc_aes256_gcm --out ../my_board_app/pqc
```

This writes `pqc_aes256_gcm.silica` and nothing else. There is no supervisor, because there are no actors.

**Actors, and some functions called directly as well:**

```
python3 tools/package.py --target nucleo --actors hasher --functions pqc_hkdf --out ../my_board_app/pqc
```

This writes the hasher, the function modules those need, the group `PqcDigests.silica`, the root `PqcEncrypt.silica` and `PqcReady.silica`. A board package with `:pqc_session` also has the key store, `pqc_key_store.silica`, in its memory form, which needs no module of Silica's standard library (`stdlib.lines` is empty).

A board package's root supervisor is spawned with the release algorithm in the board pack's `package.conf` (`actor_release`, `:release_on_return` on the Nucleo and the ESP32-S3), so the extension's actors give their stack back after every request. Give the program's own actors the same; [boards.md](boards.md#things-to-keep-in-mind) says why.

Either way the tool also writes `silica.config.lines`: the package's files in dependency order. Paste those lines into the program's `silica.config` ahead of the program's own modules, with the directory in front of each name. A package that has actors also needs `Supervisor.silica` listed before it, and the extension is started as for a hosted program.

The buffer functions are called as `module@function`. Two rules of the current compiler shape those calls: a buffer's size and a region's lifetime are both matched by name. The README's section on calling the buffer functions gives the names the modules use.

## The default package in this repository

`make package` writes a hosted package with every actor for each host: `dist/hosted/` for macOS and `dist/linux/` for Linux on AArch64 and x86-64 (both with the root `dangerous_PqcEncrypt`; they differ in the C of the platform key). Both are kept in the repository, and so are in a release, so that the tests have a package to build against, a program can use one without running Python, and a reader can see what the tool produces. `tools/build_app.sh` builds against the one for the host it runs on. It is not a substitute for a program's own package: build one with the actors that program uses.

## What `make` checks about packaging

| Check | What it shows |
|---|---|
| `key_actor_kat`, `kem_actor_kat`, `signer_actor_kat`, `session_actor_kat` | A program starts the extension's root and waits with `PqcReady`, reaches the key-holding actors by message and gets right answers; keys are established, derived and used by handle and never leave the extension. |
| `actor_kat` | A program makes the extension a child of its own supervisor with `add_child`, restarts the extension's root, and then gets every answer right: the restarted root attached its groups again. |
| `key_store_kat` | macOS and Linux: identities and ML-DSA-87 key pairs kept in the key store survive the program, and a forgotten one stays forgotten (one program run nine times on one store); a store whose file was changed, or that has no seal, is refused; a forget whose key-encryption key the platform does not destroy is answered `:pqc_key_store_not_erased`, and the store is in use again after the next start. |
| `hosted_private_check` | The compiler refuses a direct call to a buffer function in the hosted package. |
| `package_check` | Two Nucleo packages compile with the Nucleo cross compiler: `pqc_aes256_gcm` alone, and every actor with function modules beside it. Nothing is linked or run on a board. Not part of `make test`: the Nucleo is not currently supported (README, "Supported platforms"). |

## Adding an actor to the extension

An actor is a module under `lib/actors/` that exports its behavior. It tells the tool about itself with two comment lines in its header:

```silica
// pqc-actor id=:pqc_key_deriver behavior=serve group=PqcKeys needs=cipher
// pqc-actor-does keeps secrets under handles; HKDF and HMAC with SHA-384 or SHA-512; hands derived keys to :pqc_cipher
```

- `id` is the name the actor is registered under.
- `behavior` is the exported function its group starts.
- `group` is the group it belongs to. Every actor of a group has the same behavior type: the extension's message record and the group's state type in, and `(:no_reply, state)` out.
- `needs` is optional: the short names of actors that must be in any package that has this one. An actor that casts to another actor of the extension names it here, because a cast to an actor that is not there fails the caster. It names the other actor by its registered name and does not `use` its module.
- The second line is what the group's own header says the actor does.

The actor's short name, for `--actors`, is its module name without the `pqc_` prefix. Nothing in the tool or the templates changes when an actor is added to a group that exists.

A new group is a template under `lib/groups/`, named for the group, with a `// pqc-group id=:name` line, the group's state type written out, and one sample child row between `//@ROW_BEGIN@` and `//@ROW_END@`. The tool repeats that row for each chosen actor of the group. `lib/groups/PqcKeys.silica.in` is the one to copy.

## How the hosted merge works

`pqc_encrypt_actors.silica` is the chosen actors' modules and every module they use, joined, with three changes:

- Each module's `use` and `export` lines are removed. One `export` line at the top lists the actors' behaviors.
- Each function `F` of a module `M` is renamed `M_F`, so two modules may both have an `update`.
- Each call `M@F(...)` is rewritten to `M_F(...)`.

Nothing else changes, so a line of the merged module can be traced back to its source by the banner above it. The group supervisors name an actor's behavior as `pqc_encrypt_actors@M_F`; in a Nucleo package they name it as `M@F`.
