# Packaging the extension for a program

A program does not compile the sources under `lib/` directly. It compiles a **package**: the part of the extension that program needs, in the form its target needs. `tools/package.py` writes the package.

## Why there is a packaging tool

There are two reasons, and each one alone would require it.

### 1. A program should carry only what it uses

The ST NUCLEO-L476RG has 1 MB of flash and 128 KB of RAM. A board program that only encrypts and decrypts must not also carry the hashing actor or, later, the signature code.

The function modules are already independent of each other: `pqc_aes256_gcm` needs no other module, and `pqc_hkdf` needs only `pqc_hmac` and `pqc_sha512`. The supervisor is different. A Silica supervisor names its children in its own source, and each child's module brings its algorithms with it. One fixed supervisor would give every program every actor.

So the supervisor is written to order. The tool takes the list of actors a program asks for and writes a supervisor with exactly those children.

### 2. The buffer functions are private everywhere except on the Nucleo

On hosted targets (macOS and Linux) a program reaches the extension only through its actors. On the Nucleo a program may also call the buffer functions directly, because every message costs memory there.

Silica has one visibility rule, `export`. A function that another module calls must be exported, and an exported function can be called by every module. Silica has no way to export a function to some modules and not others, and no way to compile a module differently for different targets.

So for hosted targets the tool merges the supervisor, the chosen actors and every function they need into **one module**, and exports only the supervisor's entry point. The functions are then private to that module, and the compiler refuses a direct call to one (error E1011). `make` checks this with `tests/hosted_private_check/`.

For the Nucleo the tool leaves the modules separate, with their functions exported.

## What you can ask for

```
python3 tools/package.py --list
```

prints the actors and the function modules. At the time of writing:

```
Actors (--actors):
  cipher         :pqc_cipher        AES-256-GCM encryption and decryption under keys it keeps by handle
  hasher         :pqc_hasher        SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-512, SHAKE128, SHAKE256
  key_deriver    :pqc_key_deriver   keeps secrets under handles; HKDF and HMAC with SHA-384 or SHA-512; hands derived keys to :pqc_cipher
Function modules (--functions, nucleo only):
  pqc_aes256_gcm     needs nothing else
  pqc_hkdf           needs pqc_sha512, pqc_hmac
  pqc_hmac           needs pqc_sha512
  pqc_keccak         needs nothing else
  pqc_sha256         needs nothing else
  pqc_sha512         needs nothing else
  pqc_strings        needs nothing else
```

You name what your program uses. The tool adds whatever those modules need, in the right order.

| Option | Meaning |
|---|---|
| `--target hosted` | One merged module with private functions. The default. |
| `--target nucleo` | Separate modules with public functions. |
| `--actors a,b` | The actors to include, by short name. `all` is the default; `none` is allowed on the Nucleo. |
| `--functions m,n` | Nucleo only: function modules the program calls directly. |
| `--out DIR` | Where to write. The default is `dist/hosted` or `dist/nucleo` in this repository. |

## A hosted program

```
python3 tools/package.py --target hosted --actors hasher --out ../my_app/pqc
```

This writes one file, `../my_app/pqc/PqcEncrypt.silica`. To use it:

1. **List it in the program's `silica.config`**, after `Supervisor.silica` and before the program's own modules:

   ```
   Supervisor.silica
   pqc/PqcEncrypt.silica
   my_actor.silica
   main.silica
   ```

   `Supervisor.silica` is the supervisor trait from Silica's standard library (`compiler/stdlib/Supervisor.silica`). A program keeps its own copy, as the Silica guide says.

2. **Make the supervisor part of the program's supervision tree.** Add a child row to one of the program's supervisors:

   ```silica
   {
       id: :pqc_encrypt,
       agent_type: :supervisor,
       initial_state: 0,
       behavior: PqcEncrypt@PqcEncrypt_child_start,
       restart: :permanent,
       shutdown: 0,
       flavor: :plain,
       state_policy: state_policy(:keep_state_area)
   }
   ```

   Silica requires the children of sibling supervisors to share one behavior type, so the supervisors beside this one hold actors whose message type is the extension's message record and whose state type is its state record. `tests/actor_kat/main.silica` is a complete example.

3. **Send requests** to the actors by their registered names. The README describes the message record, and each actor's module header lists its operations and answers.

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

This writes the supervisor `PqcEncrypt.silica`, the hasher, and the function modules those need.

Either way the tool also writes `silica.config.lines`: the package's modules in dependency order. Paste those lines into the program's `silica.config` ahead of the program's own modules, with the directory in front of each name. A package that has a supervisor also needs `Supervisor.silica` listed before it, and the supervisor is added to the program's tree as for a hosted program.

The buffer functions are called as `module@function`. Two rules of the current compiler shape those calls: a buffer's size and a region's lifetime are both matched by name. The README's section on calling the buffer functions gives the names the modules use.

## The default package in this repository

`make package` writes `dist/hosted/PqcEncrypt.silica`, a hosted package with every actor. It is kept in the repository so that the tests have a package to build against and a reader can see what the tool produces. It is not a substitute for a program's own package: build one with the actors that program uses.

## What `make` checks about packaging

| Check | What it shows |
|---|---|
| `actor_kat`, `key_actor_kat` | A program built against the hosted package reaches the actors by message and gets right answers, and keys are used by handle without leaving the extension. |
| `hosted_private_check` | The compiler refuses a direct call to a buffer function in the hosted package. |
| `package_check` | Two Nucleo packages compile with the Nucleo cross compiler: `pqc_aes256_gcm` alone, and every actor with function modules beside it. Nothing is linked or run on a board. |

## Adding an actor to the extension

An actor is a module under `lib/actors/` that exports its behavior. It tells the tool about itself with two comment lines in its header:

```silica
// pqc-actor id=:pqc_hasher behavior=serve
// pqc-actor-does SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-512, SHAKE128, SHAKE256
```

- `id` is the name the actor is registered under.
- `behavior` is the exported function the supervisor starts.
- The second line is what the supervisor's own header says the actor does.

The actor's short name, for `--actors`, is its module name without the `pqc_` prefix. Nothing in the tool or the supervisor template (`lib/PqcEncrypt.silica.in`) changes when an actor is added.

Every actor of the extension has the same behavior type: the extension's message record and its state record in, and `(:no_reply, state)` out. Silica requires that of the children of one supervisor, and of the children of supervisors that sit side by side. An actor that keeps nothing between requests returns the state it was given.

An actor that casts to another actor of the extension, as `:pqc_key_deriver` does to `:pqc_cipher`, names it by its registered name and does not `use` its module. A package can then hold one without the other. `:pqc_key_deriver` is written to answer `:pqc_cipher_not_running` when it cannot hand a key over; no test covers that path yet.

## How the hosted merge works

The merged module is the sources joined, with three changes:

- Each module's `use` and `export` lines are removed. The supervisor keeps `use Supervisor;` and its one export.
- Each function `F` of a module `M` is renamed `M_F`, so two modules may both have an `update`.
- Each call `M@F(...)` is rewritten to `M_F(...)`.

Nothing else changes, so a line of the merged module can be traced back to its source by the banner above it.
