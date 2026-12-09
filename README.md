# PQC_encrypt

A Silica Extension that implements all the algorithms for PQC 2.0 as expressed by the NSA of the US government.

The CNSA 2.0 cryptographic algorithms, written in pure [Silica](https://github.com/Silica-Language-and-Compiler/silica):

| Purpose | Algorithm |
|---|---|
| Key establishment | ML-KEM-1024 (FIPS 203) |
| Digital signatures | ML-DSA-87 (FIPS 204); LMS and XMSS (NIST SP 800-208) for software and firmware signing |
| Symmetric encryption | AES-256 |
| Hashing | SHA-384, SHA-512 |

The algorithms are Silica extensions (reusable packages written in Silica), plus applications where one is useful. [Project BEES](https://github.com/Silica-Language-and-Compiler/project-bees) is the first user, but nothing here is specific to BEES: any Silica application can use them. They are written to be small enough to run efficiently on the ST NUCLEO-L476RG board, and they build with the newest compilers in the Silica repository's `binaries/` directory for macOS (Apple Silicon) and Linux.

The algorithm list comes from [PQC-Gap-Analysis](https://github.com/Silica-Language-and-Compiler/PQC-Gap-Analysis).

## How an application uses it

The extension is a set of actors under one supervisor, `PqcEncrypt`. An application makes that supervisor a child of its own supervision tree and sends the actors requests by their registered names. A request is cast and the answer is cast back, so the requester is never blocked while the work is done.

| Actor | Does |
|---|---|
| `:pqc_hasher` | SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-512, SHAKE128, SHAKE256 |

Requests and answers are one record:

```silica
{ op: atom, id: int64, reply_to: atom, answer: atom, data: string, key: string, info: string, length: int64 }
```

A request names the operation in `op` (for example `:pqc_sha512`), puts the bytes in `data`, and gives the registered name to answer in `reply_to`. The answer echoes `op` and `id`, and carries `:pqc_done` and the result in `data`, or an atom that says why there is no result (`:pqc_unknown_operation`, `:pqc_length_out_of_range`). Each actor's module header lists its operations and answers. An actor that asks the extension for work has this record as its own message type, because the answers are cast back to it. `tests/actor_kat/` is a complete example.

Messages are copied when they are sent, and nothing can clear the copies. Send only public data in a message.

The extension comes in two forms, because Silica's one visibility rule is `export`:

- **Hosted targets (macOS, Linux): `dist/hosted/PqcEncrypt.silica`.** One module, written by `tools/package.py`, that holds the whole extension and exports only the supervisor's entry point. The buffer functions are private: the compiler refuses a direct call to one (`tests/hosted_private_check/` checks this).
- **The Nucleo: the modules under `lib/`.** The same actors, and the buffer functions exported as well, so a program on the board may call them directly and save the memory a message costs.

## Status

| Module | What it implements | State |
|---|---|---|
| `lib/PqcEncrypt.silica` | The extension's supervisor | Done, tested |
| `lib/actors/pqc_hasher.silica` | The hashing actor | Done, tested |
| `lib/hash/pqc_sha512.silica` | SHA-512 and SHA-384 (FIPS 180-4), one call or streaming | Done, tested |
| `lib/hash/pqc_sha256.silica` | SHA-256 (FIPS 180-4), for LMS and XMSS | Done, tested |
| `lib/hash/pqc_keccak.silica` | SHA3-256, SHA3-512, SHAKE128, SHAKE256 (FIPS 202), for ML-KEM and ML-DSA | Done, tested |
| `lib/mac/pqc_hmac.silica` | HMAC-SHA-512 and HMAC-SHA-384 (FIPS 198-1), with tag verification | Functions done and tested; no actor yet |
| `lib/kdf/pqc_hkdf.silica` | HKDF-SHA-384 and HKDF-SHA-512 (RFC 5869) | Functions done and tested; no actor yet |
| AES-256, AES-256-GCM | | Not started |
| ML-KEM-1024 | | Not started |
| ML-DSA-87 | | Not started |
| LMS, XMSS | | Not started |

A module is written only once every Silica feature it needs is in a published compiler. The modules above need only `bxor`, `rotl`/`rotr` and the bitwise operators on every unsigned width, all in `silica-999894`. The others wait for `con_time_fn` (constant-time code), `random_bytes` (key generation) and `zeroize` (clearing secrets), which are in the Silica source but not yet in a published binary. The Linux compilers in `binaries/` predate the new operators, so for now the modules build on macOS only. They also compile with the NUCLEO-L476RG cross compiler; they have not been run on the board yet.

The changes Silica still needs are listed in [docs/needed-silica-changes.md](docs/needed-silica-changes.md). [docs/cnsa2-flow.html](docs/cnsa2-flow.html) is a diagram of how CNSA 2.0 intends the algorithms to be used together.

## Testing

```
make            # package the extension, then build and run every test
make generate   # regenerate the generated modules
make package    # write dist/hosted/PqcEncrypt.silica
```

`hash_kat` and `mac_kdf_kat` call the buffer functions directly, as a program on the Nucleo may. `actor_kat` is built against the hosted package and reaches everything by message. Each is a Silica program that prints digests, tags or keys, and an `expected.py` that prints the same lines from Python's `hashlib` and `hmac`. `make` compares the two, and also fails a test whose program exits with a status other than 0.

A test program has the shape Silica asks of an application. `main.silica` only registers a failure reporter, starts a supervisor, sends the runner its one message and waits. The work is in the `*_runner.silica` module, in a supervised actor, which ends the program with status 0 when it is done. If the actor fails, the reporter prints the failure report and ends the program with status 70. The tests cover the padding edge of every block size and rate, the one-million-`a` message through the streaming interfaces, empty, short, block-sized and over-long HMAC keys, and HKDF output lengths up to 300 bytes, and an HKDF request one byte over the limit of RFC 5869.

`pqc_sha256`, `pqc_sha512` and `pqc_keccak` are generated by `tools/gen_*.py`, which compute every round constant from its definition in the standard, so none is typed by hand. Edit the generator, not the generated file.

## Calling the buffer functions (Nucleo)

Put the modules a program uses in its `silica.config`, dependencies first, and `use` them. `tools/build_app.sh <directory>` builds such a program.

Two rules of the current compiler shape every call:

- **Buffer sizes are matched by name.** A parameter `msg: buf(LM, normal, uint8, msg_n)` accepts only a buffer whose size the caller bound to a variable named `msg_n`. The modules use these names: `msg_n` for messages, `key_n` for keys, `info_n` for HKDF info, and `out_n` for variable-length output. Fixed-size buffers, such as a 64-byte digest, use a literal size.
- **Region lifetimes are matched by name across modules.** A caller in another module names the lifetime of each region exactly as the module's parameter does, or calls through a small wrapper function in its own module, where lifetimes are matched by position. The modules use `LM` for message or input regions, `LK` for keys, `LC` for hash contexts and `LO` for output. `tests/mac_kdf_kat/main.silica` shows the wrapper pattern.

The message, the context and the output of a call must each be in a region of their own.

The modules follow these conventions:

- **Atoms are descriptive and start with `pqc_`**, so they do not collide with atoms elsewhere in a program. A function that only acts on buffers answers `:pqc_done`. A choice between algorithms is an atom, such as `:pqc_sha512` or `:pqc_sha384`, never a number.
- **An expected failure is an answer, not a crash.** `pqc_hkdf`'s expand functions answer `:pqc_done` or `:pqc_hkdf_output_too_long`, and the return type lists both, so a `case` on the answer must cover both.
- **Loops are self tail calls.** A loop over a buffer advances its index by the result of a leaf function that does one step. The compiler turns that self call into a jump, so the loop uses constant stack for any buffer length.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
