# Needed Silica changes for the CNSA 2.0 algorithms

*Written 2026-12-07. First tested against `silica-999895-macos-applesilicon`; the 2026-12-09 runs used the published compilers from Silica main (see Completeness).*

Status updated 2026-12-09 against Silica main e48205992c, and on 2026-12-19 against Silica v0.1.6 (8c21f4ad85): items 20, 33 and 34. On 2026-12-20 Silica v0.1.7 (7bb3ad1220) fixed a Linux runtime fault in list prepend (an entry of an actor's state could be lost when the prepending frame spanned two stack chunks); PQC_encrypt v0.2.0 worked around it, and v0.2.1 drops the workaround and needs v0.1.7. On 2026-12-23 PQC_encrypt v0.3.0 (armed and confirmed enrollment, the sealed key store) was built and tested with v0.1.7 and asks nothing new of Silica. On 2026-12-24 Silica v0.1.10 (bbbd3106c4) refused a buffer passed apart from its region (its rule E2319, which its specification does not yet name); PQC_encrypt v0.4.0 passes each buffer with its region as one parameter, needs v0.1.10, and asks nothing new of Silica.

**Marked 2026-12-23.** PQC_encrypt no longer asks Silica for changes, and the NUCLEO-L476RG and ESP32-S3 are not supported (a program needs at least 16 MB of RAM; README, "Supported platforms"). Every open item that only the boards needed, or that PQC_encrypt has worked around, is marked **No longer needed**, with the reason; its text is kept, because the code and the documents cite items by number. The one open item still wanted is 28 (a store carrier whose owner has ended gives its medium back): on a host, a key store that fails stays unavailable until the program restarts.

PQC_encrypt implements the CNSA 2.0 algorithms in pure Silica: ML-KEM-1024, ML-DSA-87, LMS/XMSS, AES-256 and SHA-384/512. SHA-256, SHAKE, HMAC and HKDF are built along the way because the main algorithms depend on them. The libraries are meant for any Silica application, and they must run efficiently on the ST NUCLEO-L476RG (Cortex-M4 at 80 MHz, 128 KB RAM, 1 MB flash).

This document lists the changes to Silica that would make that work fast and safe. Cryptography itself stays out of the language, as `tls_quantum_safe_future.md` records. Every item below is a general-purpose language or runtime feature that crypto code happens to need heavily.

"Tested" means the behaviour was checked on the compiler named above. Every other item comes from the specification or from what the algorithms need.

Items 1, 5, 6 and 7 are merged in Silica main (PR #107), and the published compilers for macOS, both boards and Linux x86-64 contain them. Items 2 and 3 are merged in Silica main (PR #109) and item 4 is merged (PR #110). Items 9 and 19 are merged in Silica main (PR #113, with the Linux x86-64 compiler in PR #115). Items 11 and 18 are merged in Silica main (PR #116, merge 57135acaf6), with spec §22.3.7; the published Mac, ESP32-S3, STM32 and Linux x86-64 compilers contain them. Published compilers for all five targets were rebuilt from main's source and committed in `binaries/` (PR #117, merge e48205992c), so every published compiler, Linux AArch64 included, contains every item. Hash and packing code can replace `read_buf`-plus-shift word loads with the item 9 calls. The bulk built-ins take whole buffers only, so item 10 (buffer views) is next, and until views exist, code that works on part of a buffer keeps its own recursion. `pqc_bits` can now use `bxor`, `rotl` / `rotr` and `sar` directly. Now that items 2 to 4 are merged, its helpers can become `inline_fn` / `con_time_fn` and use `random_bytes` and `con_time_select`. Adopting a native operator changes one file.

## Summary

| # | Change | Priority | Status |
|---|---|---|---|
| 1 | `bxor` operator | Must have | Done — merged (PR #107) |
| 2 | Inline small pure functions | Must have | Done — merged (PR #109), as `inline_fn` |
| 3 | CSPRNG built-in | Must have | Done — merged (PR #109), as `random_bytes` and the `entropy` effect |
| 4 | Constant-time guarantees | Must have | Done — merged (PR #110), as `con_time_fn`, `con_time_eq/lt/select` and `zeroize` |
| 5 | Arithmetic shift right for signed integers | Must have | Done — merged (PR #107), as the `sar` operator |
| 6 | `rotl` / `rotr` operators | Should have | Done — merged (PR #107) |
| 7 | Bitwise operators on every unsigned width | Should have | Done — merged (PR #107); spec §7.3.1 updated, trials for every width |
| 8 | Read-only constant tables in flash | Should have | **No longer needed** (2026-12-23): the tables were to save RAM on a 128 KB board; boards are not supported (16 MB minimum). Was: Planned (not started) |
| 9 | Byte-order loads and stores | Should have | Done — merged (PR #113), as `read_buf_le16/32/64`, `read_buf_be16/32/64` and the matching `write_buf_*` |
| 10 | Buffer views | Should have | Done — merged (PR #118), as `buf_view`, `view_buf` and the `*_view` built-ins (spec §22.3.8); not yet used here |
| 11 | Bulk copy and fill | Should have | Done — merged (PR #116), as `copy_buf` and `fill_buf` |
| 12 | Bounds-check hoisting | Should have | **No longer needed** (2026-12-23): it was for code size on the Cortex-M4 (item 20); boards are not supported (16 MB minimum). Was: Groundwork merged (PR #122, `alloc_buf_checked`); the Nucleo's native emitter checks one word per index (PR #127) |
| 13 | Actor memory budget for ML-DSA-87 on the Nucleo | Board | **No longer needed** (2026-12-23): boards are not supported (16 MB minimum). Was: Tested 2026-12-10: `:pqc_kem` and `:pqc_signer` run on the Nucleo after changes in PQC; the compile-time report is still asked for |
| 14 | Optional hardware crypto intrinsics on hosts | Board | **No longer needed** (2026-12-23): the software path is fast enough on the supported hosts. Was: Planned (not started) |
| 20 | Code size of AES-256-GCM on the Cortex-M4 | Board | **No longer needed** (2026-12-23): boards are not supported (16 MB minimum). Was: Done for size: native Thumb-2 emitter (PR #127) halves the images; the session actor still runs out of heap on the Nucleo (measured 2026-12-19) |
| 21 | Run program code from flash on the ESP32-S3 | Board | **No longer needed** (2026-12-23): boards are not supported (16 MB minimum). Was: Planned (not started) |
| 22 | Defect: a Nucleo flash run sometimes restarts part-way | Defect | **No longer needed** (2026-12-23): boards are not supported (16 MB minimum). Was: Not investigated |
| 23 | Key-grade `random_bytes` on the ESP32-S3 | Board | **No longer needed** (2026-12-23): boards are not supported (16 MB minimum). Was: Not started (asked 2026-12-10) |
| 24 | A storage carrier on the boards (`:flash_region`) | Board | **No longer needed** (2026-12-23): boards are not supported (16 MB minimum). Was: Not started (asked 2026-12-10) |
| 25 | Buffer to string and string to buffer | Should have | **No longer needed** (2026-12-23): asked, no answer; worked around when found (tools/gen_strings.py; the memory growth it avoided mattered only on the boards), and requests to Silica stopped 2026-12-17. Was: Planned (not started) |
| 26 | A buffer parameter that takes a buffer of any length | Should have | Done — merged (PR #121), spec §4.4.4; not yet used here |
| 27 | The compiler links a storage medium's foreign wrappers itself | Should have | **No longer needed** (2026-12-23): asked, no answer; worked around when found (tools/build_app.sh builds and links Silica's own store archive), and requests to Silica stopped 2026-12-17. Was: Not started (asked 2026-12-11) |
| 28 | A store carrier whose owner has ended gives its medium back | Should have | Not started (asked 2026-12-11) |
| 29 | A trim that overwrites what it releases | Should have | **No longer needed** (2026-12-23): it was for a board's flash with no platform key; on hosts the key store erases by re-wrapping under a new key-encryption key. Was: Not started (asked 2026-12-11) |
| 30 | Defect: adding a `:dangerous` child to a supervisor with `init` children damages its table | Defect | **No longer needed** (2026-12-23): asked, no answer; worked around when found (tools/package.py adds every child with add_child), and requests to Silica stopped 2026-12-17. Was: Found 2026-12-11; worked around in PQC |
| 31 | Reserved names that the keyword list does not name | Should have | **No longer needed** (2026-12-23): asked, no answer; worked around when found (the names were changed), and requests to Silica stopped 2026-12-17. Was: Found 2026-12-12 |
| 32 | A list literal as a call argument | Should have | **No longer needed** (2026-12-23): asked, no answer; worked around when found (cat2 to cat8 in lib/partner/pqc_frames.silica), and requests to Silica stopped 2026-12-17. Was: Found 2026-12-12 |
| 33 | Compile time grows with the square of a file's size | Defect | Done — fixed (PR #130 and the constant-time copy-out), in v0.1.6 |
| 34 | A dangerous actor's thread refused on Linux when static TLS exceeds its stack | Defect | Done — fixed (PR #136), in v0.1.6 |
| 15 | Defect: a function named `m` aborts at startup | Defect | Fixed — merged (PR #107) |
| 16 | Defect: library build output lands beside the sources | Defect | **No longer needed** (2026-12-23): asked, no answer; worked around when found (tools/board_test.sh and tools/build_app.sh keep each build's output apart), and requests to Silica stopped 2026-12-17. Was: Planned (not started) |
| 17 | Defect: project Makefiles do not link on macOS | Defect | Fixed — merged (PR #107) |
| 18 | Buffer XOR builtin | Should have | Done — merged (PR #116), as `xor_buf` |
| 19 | Constant-time buffer equality builtin | Must have | Done — merged (PR #113), as `con_time_buf_eq` |

## Completeness

As of 2026-12-09.

| # | Implemented | Spec | Trials | macOS verified | Linux x86-64 verified | Linux AArch64 verified | Boards compiled | Boards run | Merged to main | In a release |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — |
| 2 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — |
| 3 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — |
| 4 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — |
| 5 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — |
| 6 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — |
| 7 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — |
| 8 | — | — | — | — | — | — | — | — | — | — |
| 9 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — |
| 10 | — | — | — | — | — | — | — | — | — | — |
| 11 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — |
| 12 | — | — | — | — | — | — | — | — | — | — |
| 13 | — | — | — | — | — | — | — | — | — | — |
| 14 | — | — | — | — | — | — | — | — | — | — |
| 15 | ✅ | ✅ | ✅ | ✅ | ✅ | ◐ | ✅ | ✅ | ✅ | — |
| 16 | — | — | — | — | — | — | — | — | — | — |
| 17 | ✅ | n/a | — | ◐ | n/a | n/a | n/a | n/a | ✅ | — |
| 18 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — |
| 19 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | — |
| 20 | — | — | — | — | — | — | — | — | — | — |
| 21 | — | — | — | — | — | — | — | — | — | — |
| 22 | — | — | — | — | — | — | — | — | — | — |
| 23 | — | — | — | — | — | — | — | — | — | — |
| 24 | — | — | — | — | — | — | — | — | — | — |
| 25 | — | — | — | — | — | — | — | — | — | — |
| 26 | — | — | — | — | — | — | — | — | — | — |
| 27 | — | — | — | — | — | — | — | — | — | — |
| 28 | — | — | — | — | — | — | — | — | — | — |
| 29 | — | — | — | — | — | — | — | — | — | — |
| 30 | — | — | — | — | — | — | — | — | — | — |
| 31 | — | — | — | — | — | — | — | — | — | — |
| 32 | — | — | — | — | — | — | — | — | — | — |
| 33 | — | — | — | — | — | — | — | — | — | — |
| 34 | — | — | — | — | — | — | — | — | — | — |

Legend: ✅ done, ◐ partial, — not done, n/a not applicable.

Notes:

- Item 17: macOS is partial because the trials do not exercise the project Makefile.
- Items 2, 3, 4 and 19: Linux x86-64 verified on 2026-12-08 with the compiler built from branch pqc-ct-buf-eq (con_time, entropy and inline_fn suites pass). The ESP32-S3 and STM32 outputs, runtime included, assemble with each board's assembler.
- Items 2 and 3 are merged in PR #109. Item 4 is merged in PR #110.
- Items 9 and 19 are merged in PR #113, with the Mac, ESP32-S3 and STM32 compilers that contain them. The Linux x86-64 compiler containing them is merged in PR #115.
- Items 11 and 18 are merged in PR #116 (merge 57135acaf6). Their source is in all five emitter trees. The published Mac, ESP32-S3 and STM32 compilers (commit 1bf7a4071b) and the Linux x86-64 compiler (commit ab8bc764e9) contain `copy_buf`, `fill_buf` and `xor_buf`; the commit messages record that the Linux x86-64 compiler passes the bulk_buffer, byte_order, con_time, memory_region, buffer element width and bitwise suites, and that the board compilers compile the bulk_buffer_addition suite and their output assembles. Spec §22.3.7 is complete.
- Published compilers (PR #117, merge e48205992c, 2026-12-09): `silica-compiler` links to `silica-999889-macos-applesilicon`, `silica-compiler-linux_aarch64` to `silica-999920-linux-aarch64`, `silica-compiler-linux_x86_64` to `silica-999924-linux-x86_64`, `silica-compiler-ESP32-S3_raw` to `silica-999928-ESP32_S3_raw-macos-applesilicon` and `silica-compiler-STM32-L476RG_raw` to `silica-999959-STM32_L476RG_raw-macos-applesilicon`. The Linux AArch64 compiler is now published with every item; it was the one that was missing.
- Linux AArch64 verified, on pix with that compiler, 2026-12-09: bitwise_addition 314/0 (items 1, 5, 6, 7), inline_fn_addition 16/0 (item 2), entropy_addition 9/0 (item 3), con_time_addition 8/0 (items 4, 19), byte_order_addition 6/0 (item 9), bulk_buffer_addition 12/0 (items 11, 18), and the feature rejection trials. Item 15's trial (`functions_addition/fn_named_m_one_letter_names`) was not run singly on pix, so its cell is ◐: the evidence is that the linux_aarch64 job of PR #117's CI passed, and that job runs the suites with the published compiler.
- "Boards run" means executed on a board or in an emulator. Both ESP32-S3 boards and the NUCLEO-L476RG are attached, and PQC's `tools/board_test.sh` ran `aes_gcm_kat` on all three on 2026-12-09 (see the README). The column records Silica's own trials. Older runs: `/Volumes/2T/silica_trial_runs/20261208-092108` (ESP32-S3_raw and STM32-L476RG_raw) and `/Volumes/2T/silica_trial_runs/20261208-183608` (ESP32-S3_raw). Items 1, 5, 6 and 7 are covered by `bitwise_addition`: 314 trials passed on the Nucleo (run 20261208-092108) and the suite ran on both ESP32-S3 boards in both ESP32 runs with no failure. Item 15 is covered by `functions_addition/fn_named_m_one_letter_names`, in a suite that passed on the Nucleo (671 passed, one unrelated trial skipped) and on the ESP32-S3. The one failure in each of the 20261208-092108 board runs is unrelated (transport_etf_list_sum on the ESP32-S3, a foreign call with more than six argument words on the Nucleo).
- Boards run, 2026-12-09: the suites for items 2, 3, 4, 9, 11, 18 and 19 ran on hardware, with normal compilers built from the same source, on both ESP32-S3 boards and the NUCLEO-L476RG. inline_fn_addition 16/0 on each (item 2); entropy_addition 8/0 on the ESP32-S3 and 7/0 on the Nucleo (item 3), the difference being trials skipped for a memory space the board does not provide; con_time_addition 8/0 on each, including the con_time_buf_eq trials (items 4 and 19); byte_order_addition 6/0 on each (item 9); bulk_buffer_addition 11/0 on each, one trial skipped for a memory space (items 11 and 18); bitwise_addition 314/0 on each (items 1, 5, 6, 7). `random_bytes` ran on the Nucleo's hardware generator. No suite for these items is in a board skip file.

---

## Must have

Without these the code is very slow or cannot be made safe.

### 1. A `bxor` operator

**Status:** Done — merged in Silica main (PR #107).

**Why:** XOR is the most frequent operation in Keccak (and so in SHAKE, which ML-KEM and ML-DSA spend most of their time in), in the SHA-2 round functions, in AES and in GHASH. It is one instruction on every target: `EOR` on AArch64 and the Cortex-M4, `XOR` on x86-64.

**Before:** `(a bor b) band (bnot (a band b))` takes four operations and a stack spill.

**Asked for:** `a bxor b` on every unsigned width, with the same typing rules as `bor` and `band`. Spec §7.3.1 needs the matching text.

**Silica (2026-12-08):** `a bxor b` works on `uint8` to `uint64`. Its precedence sits between `band` and `bor`, as in C: `band` binds tighter, then `bxor`, then `bor`. Signed operands are rejected with E2003.

### 2. Inline small pure functions

**Status:** Done — merged in Silica main (PR #109).

**Why:** A pure helper of four operations compiled to a full call: ADRP/ADD/BLR at the call site, then a frame push, four pairs of callee-saved registers stored and reloaded, and a return. That is about 12 instructions of overhead around 4 instructions of work. Every bit helper (rotate, mask, constant-time select) pays it on every use, and crypto inner loops are made of such helpers.

**Asked for:** Automatic inlining of small leaf functions, or an explicit `inline` marker on a `fn`.

**Silica (2026-12-08):** The keyword `inline_fn` is used in place of `fn`. An `inline_fn` is inlined at every call site, across modules, because the bodies travel in the `.iface`. It is also emitted out of line, so it can still be passed as a value. The marker is a checked promise, like effects. E4027: not pure. E4028: recursive. E4029: larger than 200 SIR nodes. E4035: calls a function that is not an `inline_fn`. E4050: uses a form that cannot be copied. Strings are accepted as parameters, results, in `==` and `!=`, and as body literals, but `concat` and the other string built-ins, string-literal case patterns and string literals whose source text contains a raw line break are E4050 (the `\n` escape is accepted); tuples, records, list patterns, sum-typed parameters, and generic or overloaded functions are not supported yet. E4051: missing interface body. E1082: no name. An `inline_fn` may call only operators, integer conversions and other `inline_fn`s. Lambdas cannot be inline. Silica now has trials for integer widths, cross-module use, use inside `con_time_fn`, actors and recursion, and E4051 has a trial.

### 3. A CSPRNG built-in

**Status:** Done — merged in Silica main (PR #109).

**Why:** Every key generation, ML-KEM encapsulation and hedged ML-DSA signature needs fresh random seeds from an approved source.

- On a host, the source is the kernel (`getentropy`, `getrandom` or `/dev/urandom`). Reaching it today needs a Fifi wrapper, and that forces `dangerous_*` names onto every module up to the application root. That includes every application that only wants to make a key.
- On the STM32L476 the source is the hardware RNG peripheral.

**Asked for:** A built-in such as `random_bytes(region, buf, n) -> atom`, under an effect of its own or an existing one. It would be backed by the kernel on hosted targets and by the board's TRNG on raw targets. It must fail loudly, never return weak bytes.

**Silica (2026-12-08):** `random_bytes(region, buf, n)` runs under a new built-in effect, `entropy`. It is declared on the sequence beside the buffer's mem effect. A missing declaration is E3014 and an unused one is E3010. The effect is local to its sequence, so callers carry nothing and no `dangerous_*` names are needed. Sources: `getentropy` on macOS, the `getrandom` syscall on Linux, the RNG data register on the ESP32-S3, and the RNG peripheral on the STM32L476 (the 48 MHz PLLSAI1 clock is started on first use, with error flags and a repeated-word test). A source failure ends the actor whose code made the call with `:entropy_unavailable`. Weak bytes are never returned. Known limitation, accepted: the ESP32-S3 register has no status bit, so failure cannot be detected there, and it is truly random only with the radio or the SAR ADC entropy source enabled.

### 4. Constant-time guarantees

**Status:** Done — merged in Silica main (PR #110).

**Why:** Secret-dependent branches and memory addresses leak keys through timing. Crypto code avoids them by using masks. That only works if the compiler keeps the masks as written.

**Asked for:**

- A rule that the compiler never turns mask arithmetic into branches, at least for values marked secret.
- `ct_select(mask, a, b)`, which emits `CSEL` on AArch64 or a branch-free sequence elsewhere, and `ct_eq(a, b)`, which returns an all-ones or all-zeros mask.
- A write that clears a secret buffer must never be treated as dead or redundant. It must not be removed by optimisation, and it must not be rejected by the "redundant work is an error" rules (`silica-specification-additional.md`). A `zeroize(buf)` built-in would state the intent.

**Silica (2026-12-08):** There are no Secret or Public types, so cryptography stays out of the language. The keyword `con_time_fn` marks an ordinary function whose body is checked to compile branch-free. It allows integers and booleans only. The checks: E4052 no `case`, E4053 no recursion, E4054 no `/` or `%`, E4055 calls only to other `con_time_fn`s and `inline_fn`s, E4056 pure, E4057 no short-circuit `and` / `or`, E4058 no other forms, E1083 no name. The builtins `con_time_eq(a, b)` and `con_time_lt(a, b)` return all-ones or all-zeros masks on `uint8` to `uint64`. `con_time_select(m, a, b)` is exactly `(a band m) bor (b band bnot m)`. All three are branch-free on every target. `zeroize(region, buf)` clears the whole buffer and is never removed. Two things are documented as public timing: the stack-growth guard in a `con_time_fn` that calls another, and the shift amount of a 64-bit shift or rotate on the 32-bit boards.

### 5. Arithmetic shift right for signed integers

**Status:** Done — merged in Silica main (PR #107).

**Why:** ML-KEM and ML-DSA use signed arithmetic shifts in Barrett and Montgomery reduction, in rounding, and in ML-DSA's `Power2Round` and `Decompose`.

**Before:** Each one has to be emulated with conversions and sign masks.

**Asked for:** A `sar` operator, or a definition of `shr` on signed operands as an arithmetic shift. `ASR` on both AArch64 and the M4, `SAR` on x86-64.

**Silica (2026-12-08):** A new operator `sar` works on `int8` to `int64`. `shr` stays unsigned-only.

---

## Should have

These give large speed and memory gains, mostly on the board.

### 6. Rotate operators `rotl` / `rotr`

**Status:** Done — merged in Silica main (PR #107).

**Why:** Keccak rotates 24 of its 25 lanes every round. SHA-256 and SHA-512 rotate several times per round. A rotate is one `ROR` on AArch64 and the Cortex-M4.

**Before:** `(x shl n) bor (x shr (w - n))` is three operations, and about six on the M4 when the values are 64-bit.

**Asked for:** `rotl` and `rotr` on every unsigned width, taking an `int64` amount.

**Silica (2026-12-08):** `rotl` and `rotr` work on `uint8` to `uint64` and rotate within the operand width. The amount is taken modulo the width.

### 7. Bitwise operators on every unsigned width

**Status:** Done — merged in Silica main (PR #107).

**Why:** The Nucleo is a 32-bit machine. Each 64-bit operation there is two or more instructions. SHA-256, ML-KEM, ML-DSA and AES all work naturally in 32 bits or less.

**Asked for:** Update §7.3.1 so `uint8`, `uint16` and `uint32` support is part of the language and stays. Add trials for each width.

**Silica (2026-12-08):** The specification now makes `uint8`, `uint16` and `uint32` bitwise support part of the language. Trials cover every operator at every width.

### 8. Read-only constant tables in flash

**Status:** **No longer needed** (2026-12-23): the tables were to save RAM on a 128 KB board; boards are not supported (16 MB minimum). Was: From the spec. No literal form for a constant buffer was found.

**Why:** The algorithms need fixed tables:

| Table | Entries |
|---|---|
| SHA-512 round constants | 80 × 64 bits |
| SHA-256 round constants | 64 × 32 bits |
| Keccak round constants | 24 × 64 bits |
| ML-KEM zetas | 128 × 16 bits |
| ML-DSA zetas | 256 × 32 bits |

**Today:** Either copy each table into a RAM buffer at startup, which spends scarce RAM on a 128 KB board, or write a large `case` lookup function.

**Asked for:** A constant buffer literal that is immutable and that the linker places in read-only memory (flash on raw targets). Reads with `read_buf` work as usual; writes are a compile error.

The board AES computes its S-box as a Boolean circuit with no table (`con_time_fn sbox` in `boards/STM32-L476RG_raw/lib/cipher/pqc_aes256_gcm.silica`), because a table lookup indexed by a secret byte would leak timing. Constant tables therefore help the board AES path only for small tables such as the round constants; the larger gains are for the ML-KEM, ML-DSA and SHA tables.

### 9. Byte-order loads and stores

**Status:** Done — merged in Silica main (PR #113); the Linux x86-64 compiler is merged in PR #115.

**Why:** Hashes read and write their message words as big-endian (SHA-2) or little-endian (Keccak) 32- and 64-bit words. ML-KEM and ML-DSA pack and unpack coefficients to and from bytes all the time.

**Before:** Each word is 4 or 8 bounds-checked `read_buf` calls plus shifts and ORs.

**Asked for:** Built-ins on `buf(L, Space, uint8, N)` such as `load_le32`, `load_le64`, `load_be32`, `load_be64` and the matching stores, with one bounds check per word.

**Silica (2026-12-09):** Twelve built-ins: `read_buf_le16`, `read_buf_le32`, `read_buf_le64`, `read_buf_be16`, `read_buf_be32`, `read_buf_be64`, and `write_buf_le16`, `write_buf_le32`, `write_buf_le64`, `write_buf_be16`, `write_buf_be32`, `write_buf_be64`. The call shape is `(buffer, offset)` for reads and `(buffer, offset, value)` for writes. There is no region argument, as with `read_buf` / `write_buf`. The offset is a byte offset at any alignment. The buffer must be `buf(L, Space, uint8, N)`. A read returns exactly `uint16`, `uint32` or `uint64`; a write's value must be exactly that type, so nothing is silently truncated. There is one bounds check per word, `offset + W <= N`. A literal offset out of range is E2314; a run-time one ends the actor with `(:explicit, :buf_bounds)` (abort 71 in main). The calls need `mem(Space)` (E3002) and may not be used inside a `con_time_fn` (E4056). Other errors: E2003 (non-uint8 buffer, or wrong value or result type), E2010 (not a buffer) and E2005 (argument count). The byte order is the same on every target. It is specified in `silica-specification.md` §22.3.6. The names differ from the `load_le32` names originally asked for. It is merged in Silica main (PR #113; commits 6ad590e15e code, a64379aef0 trials and spec, bfec7528c2 published compilers), together with item 19.

### 10. Buffer views

**Status:** Planned, next now that items 11 and 18 are merged: the bulk built-ins take whole buffers only, so views are how a sub-range is named.

**Why:** ML-DSA works one polynomial at a time inside larger key and signature buffers. Hash functions absorb parts of larger messages.

**Today:** Every function takes an extra offset parameter, and with the region and buffer also counted, the 8-parameter limit gets tight.

**Asked for:** `buf_view(b, offset, len)`, a bounds-checked window over an existing buffer in the same region, with no copy.

**Measured (2026-12-10, Nucleo images).** Without views, a copy between two buffers of different declared lengths needs a function pair for each pair of lengths, and on the Cortex-M4 each pair is about 2.4 KB (item 20). `pqc_mlkem1024` has 11 such pairs (`b_to_1568`, `from_1568_to_3168`, ...), about 26 KB, and `pqc_pqnoise` about 30 (`hs_to_b32`, `b1568_to_wire`, ...), about 70 KB. They copy a range at an offset, so `copy_buf` cannot replace them; with `buf_view` each would be one call. Where a whole buffer was copied, PQC now uses `copy_buf` into a buffer whose length is a name (item 26): that removed 52 KB from `pqc_strings` and 14 KB from `pqc_keccak`.

### 11. Bulk copy and fill

**Status:** Done — merged in Silica main (PR #116, merge 57135acaf6). Spec §22.3.7. Verified on macOS, Linux x86-64 and Linux AArch64, and run on both ESP32-S3 boards and the Nucleo (2026-12-09).

**Why:** Copying keys and seeds, absorbing blocks into a hash state, and wiping secrets.

**Before:** A recursive function that copies one element per call.

**Asked for:** `buf_copy(dst, dst_off, src, src_off, n)` and `buf_fill(b, off, n, value)`, emitted as tight loops with one bounds check per call.

**Silica (2026-12-09):** `copy_buf(dst, src)` and `fill_buf(b, value)`. The offset-and-count forms asked for (`buf_copy(dst, dst_off, src, src_off, n)`, `buf_fill(b, off, n, value)`) were NOT adopted: Lee chose whole buffers only, for safety. An offset or count that is in range but wrong gives a silently partial copy or fill, so sub-ranges are to come from buffer views (item 10). There is no region argument, as with `read_buf` / `write_buf`. `dst` and `src` may be in different regions and spaces; the sequence declares `mem(Space)` for each buffer's space, and a missing one is E3002. The lengths must be equal: two different literal lengths are E2313, and lengths that differ only at run time end the actor with `(:explicit, :buf_bounds)` (abort 71 in main). The length is checked once per call. Both buffers have exactly the same element type, one of `uint8` to `uint64` or `int8` to `int64`; otherwise E2003. The value of `fill_buf` has exactly the buffer's element type, so nothing is truncated silently. A non-buffer argument is E2010 and a wrong argument count is E2005. The same buffer as `dst` and `src` is allowed (`copy_buf` then changes nothing), and a zero-length buffer is valid and does nothing. The running time depends only on the length. `fill_buf(b, 0)` is an ordinary write that an optimiser may remove if the buffer is not read again; `zeroize` is the call for wiping secrets. The calls may not be used inside a `con_time_fn` (E4056). It is specified in `silica-specification.md` §22.3.7 and merged in Silica main (PR #116).

### 12. Bounds-check hoisting

**Status:** **No longer needed** (2026-12-23): it was for code size on the Cortex-M4 (item 20); boards are not supported (16 MB minimum). Was: Not tested.

**Why:** NTT butterflies, Keccak's 25 lanes and the hash message schedules index fixed-size buffers with counters whose range is known.

**Asked for:** When the compiler can prove an index range is inside the buffer, check once rather than on every access. The run-time check stays wherever it cannot prove that.

### 25. Buffer to string and string to buffer

**Status:** **No longer needed** (2026-12-23): asked, no answer; worked around when found (tools/gen_strings.py; the memory growth it avoided mattered only on the boards), and requests to Silica stopped 2026-12-17. Was: Not started (asked for 2026-12-10).

**Why:** An actor's message carries bytes as a string, and the algorithms work on buffers, so every request to the extension's actors copies a string into a buffer and every answer copies a buffer into a string: keys of 1,568 to 4,896 bytes, ciphertexts, signatures of 4,627 bytes. String to buffer is one `byte_at` and one `write_buf` per byte, which allocates nothing. Buffer to string has only `bytes_of(List[int64, S])` and `join_bytes(List[string, S])`. A list of every byte, built by tail recursion, keeps each step's allocations until the recursion returns (§15.1.2.2, "Tail loops"), so its memory grows with the square of the length. That ran the Nucleo out of memory on a 1,568-byte key (item 13). PQC now builds each string as a balanced tree of 16-byte pieces joined in pairs (`tools/gen_strings.py`): correct, but about 60 generated functions for what is one copy.

**Asked for:** Two builtins, whole buffers only, as with `copy_buf` (item 11):

- `string_of_buf(b: buf(L, S, uint8, n)) -> string`: a new string holding the n bytes of b; one allocation, one bounds check.
- `buf_of_string(b: buf(L, S, uint8, n), s: string) -> atom`: copies s into b; a length that differs ends the actor with `(:explicit, :buf_bounds)`, as `copy_buf` does.

Both should declare `transport` beside `mem(S)`, like `bytes_of`. A string made from a buffer of secret bytes is cleared on release like any other value (§12.4.4), so neither needs a constant-time form.


### 26. A buffer parameter that takes a buffer of any length

**Status:** Not started (asked 2026-12-10).

**Why:** A function whose buffer parameter has a named length, `msg: buf(LM, normal, uint8, msg_n)`, cannot be given a buffer whose length is a literal, `buf(LE, normal, uint8, 1568)`, because lengths are matched by name. So a module that handles keys, ciphertexts and signatures of several fixed lengths carries a copy of each function for each length: readers and loaders in `pqc_strings`, absorbs in `pqc_keccak`, copies in `pqc_mlkem1024` and `pqc_pqnoise`. On the Cortex-M4 every copy costs 1.5 to 2.5 KB (item 20). `copy_buf` already accepts such a pair and checks once, at run time, that the lengths are equal (§22.3.7). PQC now uses that to copy a fixed-length buffer into one whose length is a name and pass the copy on, which saved 66 KB in a Nucleo image (item 10), at the price of a copy and its zeroization on every call.

**Asked for:** Let a call bind a parameter's named length to the argument's length, literal or named, as `copy_buf` does for its two buffers: `update(rc, cx, re, 1568, ek, 0, 1568)` with `ek: buf(LE, normal, uint8, 1568)` given for `msg: buf(LM, normal, uint8, msg_n)`. The length is checked at compile time where both are literals and once at run time otherwise. Then one function serves every length, and neither the copies nor the per-length functions are needed.

### 27. The compiler links a storage medium's foreign wrappers itself

**Status:** **No longer needed** (2026-12-23): asked, no answer; worked around when found (tools/build_app.sh builds and links Silica's own store archive), and requests to Silica stopped 2026-12-17. Was: Not started (asked 2026-12-11).

**Why:** The key store (docs/key-store.md) keeps its records on a host in a `(:backing)` store. A program that declares one compiles only if it lists `dangerous_store_backing_carrier`, `dangerous_store`, `storelog` and `Carrier` in its `silica.config`. It must also place `silica_store_wrapper.meta` under `dangerous_exposure_source/sockets/` and build `libsilica_store.a` from Silica's own `compiler/stdlib/net/silica_store.c`, which it then links itself. The owner's rule for PQC_encrypt is that it brings no C library of its own for a storage medium. `tools/build_app.sh` now builds Silica's archive from Silica's source and links it, which is Silica's work done in this repository.

**Asked for:** For a `carried_on` declaration with a link that Silica provides (`(:backing)` and later `(:flash_region)`), the compiler brings in the carrier's modules, sidecar and archive itself, as it does for the runtime. A program then declares the store and nothing else.

### 28. A store carrier whose owner has ended gives its medium back

**Status:** Not started (asked 2026-12-11).

**Why:** A storage carrier ends only on its owner's `:close` (§16.4.11). If the owner fails, the carrier lives on: it keeps the backing's exclusive lock, and its messages go to an ended actor. When the supervisor starts the owner again, the new owner's carrier on the same backing is refused with `(:link_down, :in_use)` until the process ends. `:pqc_key_store` is that owner: after a failure of its own it cannot open the store again, and it answers `:pqc_key_store_unavailable` until the program restarts. It is written so as not to fail.

**Asked for:** A storage carrier watches its owner (a monitor, §15.4.8.6) and, when the owner ends, drains, closes its medium and ends, as on `:close`. Or `spawn_dangerous_carrier` links the carrier to the actor that spawns it.

### 29. A trim that overwrites what it releases

**Status:** **No longer needed** (2026-12-23): it was for a board's flash with no platform key; on hosts the key store erases by re-wrapping under a new key-encryption key. Was: Not started (asked 2026-12-11).

**Why:** The owner's rule for the key store is that forgetting a key overwrites it. A storage carrier has no update or delete, and `(:trim, upto)` only marks the released blocks' headers, so their bytes stay on the medium until written over. The key store meets the rule by crypto-erasure instead: on a forget, every other record is wrapped again under a new key-encryption key, and the old one is destroyed on the platform. That needs a platform key. A medium with no platform key behind it (a board's flash under `:flash_region`, before flash encryption) would keep the old records readable.

**Asked for:** A trim mode, or a carrier setting, that writes zeros over every block it releases before it answers `:log`, and a `:sync` after it. On flash that costs an erase per block.
---

## Board support

### 13. Actor memory budget for ML-DSA-87 on the Nucleo

**Status:** **No longer needed** (2026-12-23): boards are not supported (16 MB minimum). Was: Tested on the board (2026-12-10, below). The ask for a compile-time report stands.

**Measured (2026-12-10, `silica-999960-STM32_L476RG_raw`, programs run from flash).** ML-DSA-87 key generation, signing and verification run on the Nucleo: `mldsa_kat` passes, in the test's own actor (449 s). ML-KEM-1024, AES-256-GCM, HMAC and HKDF also run in the extension's actors there: `key_actor_kat` passes (`:pqc_key_deriver`, `:pqc_cipher`). But `:pqc_kem` and `:pqc_signer`, started by the extension's supervisors, end with `(:explicit, :out_of_memory)` at their first request, while the exit diagnostic shows about 77 to 80 KB of the SRAM1 heap free and 11.5 KB of the SRAM2 chunk arena free. The same ML-KEM and ML-DSA work runs in a test's actor (`mlkem_kat`, `mldsa_kat`). Those actors take their requests as message strings and turn keys and signatures into buffers and back (`pqc_strings`), so they hold more than the test's actor does, but not more than the free heap. What limits them was not found: whether an actor's chunk chain can grow to the size an ML-KEM or ML-DSA request needs, and whether the free heap is in pieces too small for the chunks it asks for.

**Solved in PQC (2026-12-10, same compiler, from flash).** The out-of-memory had two causes, both in how PQC used memory, neither a runtime defect:

1. **Strings made from buffers.** `pqc_strings` turned a key, ciphertext or signature into a message string through a list of every byte, built by a tail-recursive function. The specification says such a loop "keeps each iteration's allocations until the function returns" (§15.1.2.2, "Tail loops"), so the memory grew with the square of the length. Debug prints on the board showed `:pqc_kem` dying inside `text_of_ek1568`, right after ML-KEM key generation had finished. Building the string in 32-byte pieces was not enough. Now each string is made as a balanced tree: a part longer than 16 bytes is made as two halves and joined with `join_bytes`. No list is longer than 16, and the recursion is at most 9 deep. The tests' runners made their messages the same way and got the same change. After this, `kem_actor_kat` passes on the Nucleo.
2. **Stacks kept between requests.** `get_actor_memory_usage` in a debug copy of `:pqc_signer` showed a high-water mark of 47,200 bytes after key generation and 49,232 after signing. Under `:keep_last_message` the actor then kept 35,760 bytes, and its first verification found no block for its 19.5 KB working buffer. Under `:release_on_return` it keeps 2,560 bytes between requests. The test's runner also had to release its stack: with only the signer releasing, the second verification still failed, because what the runner kept between messages split the heap. A package's root supervisor now takes its release algorithm from the board pack (`actor_release` in `boards/<target>/package.conf`, `:release_on_return` on both boards; hosts keep `:keep_last_message`), and `docs/boards.md` tells a program on a board to give its own actors `:release_on_return`. After this, `signer_actor_kat` passes on the Nucleo, all 15 requests.

What would make this simpler on Silica's side is item 25 (a buffer to string builtin), and the compile-time report asked for below.

**Why:** The first estimate was that ML-DSA-87 signing needs a working set of about 40 to 60 KB, even when the matrix A is generated one row at a time. `lib/sig/pqc_mldsa87.silica` now holds a figure from its code, not from a run: an operation allocates one working buffer of 4,880 32-bit words (19.5 KB) and 1,536 bytes of scratch, about 21 KB, plus what SHA-3 needs, because the matrix A is never held and the private key's polynomials are unpacked each time they are used. That is more than the Nucleo has free, and the file says signing there needs a version that also streams w. The earlier 40 to 60 KB is an estimate made before the code existed; the 21 KB is the sum of the buffer sizes in the code. Peak stack and region use on the board have not been measured. The secret key alone is 4,896 bytes, and the signature 4,627 bytes.

**Two fixes made the same day (2026-12-10).** A note from the Silica side also traced the out-of-memory to `pqc_strings`, and on another computer `text_of_X` was changed to make the string 64 bytes at a time, binding each piece to a name before it joined a list of pieces. That change was not run on the Nucleo. When the two were merged, the balanced tree above was kept, because it is the one that passed `kem_actor_kat` and `signer_actor_kat` on the board; the readers for a 32-byte key and a 12-byte nonce added with the 64-byte change were kept.

**The margin is thin (2026-12-10, after the merge).** On the Nucleo, ML-DSA-87 verification inside `:pqc_signer` only just finds a block for its 19.5 KB working buffer. When the group's hand-over token was added, every actor of `PqcKeys` started with a key table of one entry (handle 0, the token) in place of an empty one. With that, `signer_actor_kat` ran out of memory at its second verification, three runs out of three, although the exit report showed 82 KB of the heap free: a few small blocks in the wrong place were enough. With the token replaced by an empty string the run still failed; with an empty table it passed. The signer and the session actor take no hand-overs, so they now start with an empty table (`tools/package.py` gives the token only to actors whose module uses `token_of`), and the test passes again. A program on the board that keeps other small values alive beside `:pqc_signer` may meet the same failure. What would help from Silica is the compile-time report asked for below, and a way to see the largest free block at run time.

The same margin decided where PQC may save code by copying (item 26). Keccak's `update_2592` once copied ML-DSA's 2,592-byte public key into a buffer of named length before absorbing it; with that copy `:pqc_signer` ran out of memory at a verification, because ML-DSA hashes the key while its 19.5 KB working buffer is held. ML-DSA's buffers are therefore absorbed and turned into strings in place, with no copy, and only ML-KEM's go through a copy. `signer_actor_kat` then passes again.

The PQC README says the boards need only AES-256-GCM, so ML-DSA on the Nucleo is not needed now, and this item can wait.

**Asked for:**

- Confirm that an actor on `STM32-L476RG_raw` can be given a region and stack of that size.
- A compiler or runtime report of each actor's peak stack and region use, so a library can state and check its budget. The Nucleo runtime already reports each actor's high-water stack use through `get_actor_memory_usage` (`compiler/src/emitter/STM32-L476RG_raw/board/README.md`), which covers part of this ask. What remains is a report at compile time, and a region figure alongside the stack figure.

### 14. Optional hardware crypto intrinsics on hosts

**Status:** **No longer needed** (2026-12-23): the software path is fast enough on the supported hosts. Was: From the spec. Missing.

**Why:** Hosts have instructions that make these algorithms several times faster:

- AES rounds: `AESE` and `AESMC`
- carry-less multiply for GHASH: `PMULL`
- SHA-256 and SHA-512 instructions
- the Armv8.2 SHA-3 extension: `EOR3`, `RAX1`, `XAR` and `BCAX`, which Apple Silicon has

**Asked for:** Optional intrinsics behind feature detection (§21.0), with the software path as the fallback. This is the lowest priority: the STM32L476 has none of these instructions, so the pure-software code remains the main path.

### 18. Buffer XOR

**Status:** Done — merged in Silica main (PR #116, merge 57135acaf6). Spec §22.3.7. Verified on macOS, Linux x86-64 and Linux AArch64, and run on both ESP32-S3 boards and the Nucleo (2026-12-09).

**Why:** Block XOR is on hot paths. Keccak absorb XORs each 136- or 168-byte block into the 200-byte state, so it is in SHAKE and through it ML-KEM and ML-DSA. AES-256 CTR and GCM use it for the keystream and AddRoundKey. GHASH accumulates with it. XMSS bitmasks need thousands per signature. HMAC and HKDF use it for pads.

**Before:** A recursive function with one bounds-checked `read_buf` / `write_buf` per element.

**Asked for:** An element-wise XOR builtin over buffers of any unsigned element type, so Keccak and AES can work on `uint64` or `uint32` words, not bytes. One bounds check per call, emitted as a tight loop. Name and signature to be decided, for example `buf_xor(region, dst, src, n)`.

**Silica (2026-12-09):** `xor_buf(dst, src)` sets `dst[i]` to `dst[i] bxor src[i]`. The form asked for, `buf_xor(region, dst, src, n)` with a count, was NOT adopted: Lee chose whole buffers only, for safety, because a count that is in range but wrong gives a silently partial XOR; sub-ranges are to come from buffer views (item 10). There is no region argument, as with `read_buf` / `write_buf`. `dst` and `src` may be in different regions and spaces; the sequence declares `mem(Space)` for each buffer's space, and a missing one is E3002. The lengths must be equal: two different literal lengths are E2313, and lengths that differ only at run time end the actor with `(:explicit, :buf_bounds)` (abort 71 in main). The length is checked once per call. Both buffers have exactly the same element type, `uint8`, `uint16`, `uint32` or `uint64` only (the rule of `bxor`), so Keccak and AES can work on words; otherwise E2003. A non-buffer argument is E2010 and a wrong argument count is E2005. The same buffer as `dst` and `src` is allowed (`xor_buf` then clears it), and a zero-length buffer is valid and does nothing. The running time depends only on the length. The calls may not be used inside a `con_time_fn` (E4056). It is specified in `silica-specification.md` §22.3.7 and merged in Silica main (PR #116).

### 19. Constant-time buffer equality

**Status:** Done — merged in Silica main (PR #113); the Linux x86-64 compiler is merged in PR #115.

**Why:** ML-KEM decapsulation compares the re-encrypted ciphertext with the received one, and must do so in constant time. MAC and tag checks need the same.

**Today:** A hand-written recursive XOR-then-OR fold that must be kept branch-free by hand.

**Asked for:** A builtin that compares two buffers in constant time and returns an all-ones or all-zeros mask. It is a buffer form of `con_time_eq`. Name and signature to be decided.

**Silica (2026-12-08):** `con_time_buf_eq(region, a, b)` compares two whole buffers of the same unsigned element type (`uint8`, `uint16`, `uint32` or `uint64`) in time that depends only on length. It returns a `uint64` mask: all ones if the buffers are equal, 0 otherwise. Buffers of different lengths compare unequal; differing literal lengths are a compile error (E2313). It needs the region's mem effect and may not be called inside a `con_time_fn` (E4056). It is specified in `silica-specification.md` §22.3.5. It is in Silica PR branch pqc-ct-buf-eq (commits 115dd9c338 and 1f48b52ef7); the second publishes the Mac, linux_x86_64, ESP32-S3 and STM32 compilers that contain it.


### 20. Code size of AES-256-GCM on the Cortex-M4

**Status:** **No longer needed** (2026-12-23): boards are not supported (16 MB minimum). Was: Measured 2026-12-09 (below); not fixed.

**Why:** The Nucleo pack's word-wise AES (`boards/STM32-L476RG_raw/lib/cipher/pqc_aes256_gcm.silica`) is about 101 KB of Cortex-M4 code, and the shared byte-wise module is 143 KB. That is more than SRAM1 can hold beside a program, so a Nucleo program runs from flash (PQC README). AES-256-GCM is usually a few KB of code. The cause has not been measured. A likely place to look is how `con_time_fn` and `inline_fn` bodies are expanded at call sites, since the S-box circuit is called for every byte of every round.

**Measured (2026-12-09, `silica-999960-STM32_L476RG_raw`).** The cause is general, not AES's. It affects every module:

- The Cortex-M4 output keeps AArch64-style 64-bit virtual registers (`SVR_X19`, `SVR_X20`, ...) in memory. Every value is stored and reloaded as two 32-bit halves (`XS32` / `XL32`) around each operation, and saved around every call. A function whose body is one call costs about 870 bytes.
- Every buffer access computes its index in 64-bit arithmetic, checks bounds, and checks the aux stack (`silica_rt_aux_grow`). One `read_buf` / `write_buf` pair is about 300 to 600 bytes.
- A tail-recursive function's body is emitted twice: once as the function and once as its `L_tcob_` copy.

The Nucleo trials show the same size. Silica's own trials link to run from 96 KiB of RAM and need 16 KiB left for the heap. Three existing trials did not link until each was split in two (.text 101,872 B, 78,352 B and 76,896 B, runtime included), and three new trials of 430 to 510 lines of simple integer comparisons came to 85,600 to 93,168 B each and had to be split in three (34 to 53 KB per part). So the size is general to generated Cortex-M4 code, not specific to AES.

So splitting work into more, smaller functions makes a module larger. For ML-KEM, a bit-stream ByteEncode in place of written-out groups made the module larger. Writing K-PKE's repeated steps once each, as tail recursion, cut it from 389 KB to 288 KB.

**Measured again (2026-12-10, `silica-999960-STM32_L476RG_raw`, from the link map of `kem_actor_kat`).** The extension's modules in that image came to 1,036,589 bytes of the 1,048,576-byte flash: `pqc_mlkem1024` 285 KB (144 functions), `pqc_strings` 107 KB (104), `pqc_aes256_gcm` 103 KB (61), `pqc_keccak` 84 KB (52), `pqc_key_deriver` 80 KB, `pqc_sha512` 68 KB, `pqc_cipher` 61 KB, `pqc_hkdf` 55 KB, `pqc_hmac` 52 KB. A function averages 1.6 to 2.3 KB, and a ten-line one such as `fill_tag16` is 1.5 KB, most of it 64-bit spills: 156 `ldr.w`, 101 `str.w` and 11 calls to `silica_rt_aux_grow`. The linker already drops unused functions (each is in its own section, and the link uses `--gc-sections`): the image is 125 KB smaller than its objects. After the changes of items 10 and 26 the same image is 970,507 bytes. `session_actor_kat` (`:pqc_session`, with `pqc_pqnoise` at 274 KB) is still 217,520 bytes too large, and a partner program on a Nucleo would need the session actor and its links together.

**Measured again (2026-12-11, link map of `session_actor_kat` with the key store).** The image is 1,250,849 bytes, 201,744 too large, after the test's 76-request script was made a table (the runner went from 150 KB to 66 KB; one function of 106 KB had been the script). Without the test's own modules the extension and runtime still come to 1,170,366 bytes, about 122 KB more than the flash: `pqc_mlkem1024` 282 KB, `pqc_pqnoise` 274 KB, `pqc_session` 138 KB, `pqc_aes256_gcm` 107 KB, `pqc_keccak` 69 KB, `pqc_sha512` 68 KB, `pqc_strings` 54 KB, `pqc_hmac` 52 KB, `pqc_hkdf` 48 KB, `pqc_key_store` 27 KB, `PqcKeys` 15 KB. So no change to a test makes a session program fit. What PQC could still remove in its own code is about 60 to 75 KB, none of it enough alone:

- `pqc_pqnoise` has about 30 two-function byte copies between its fixed-length buffers (`hs_to_wire`, `b32_to_hs`, ...), each about 2.3 to 2.8 KB, about 75 KB in all; `pqc_mlkem1024` has about 10 more (`b_to_1568`, `from_1568_to_3168`, ...). One generic copy cannot replace them: a named length is matched by the name of the caller's variable as well as by kind (a buffer of length `n` given for a parameter of length `b_n` is E2003, as is a literal length given for a named one), so a two-buffer copy needs one function per pair of names. Item 26 would remove them. The copy-and-call trick of item 10 would mean copying the 8,112-byte handshake state for each move of 32 bytes.
- `pqc_hkdf`, `pqc_hmac` and `pqc_sha512` choose SHA-384 or SHA-512 at run time, so a program that uses only SHA-512, as PQNoise does, links both: about 28 KB.

The fix that makes a session program fit is this item's: real 32-bit register allocation, 32-bit index arithmetic and hoisted bounds checks.

**Asked for:** Real register allocation for the 32-bit target, 32-bit index arithmetic on it, and hoisted bounds checks (item 12). Without them every module is several times larger than it needs to be, and a Nucleo program cannot run from RAM.

**Measured with the native emitter (2026-12-17, `silica-999954-STM32_L476RG_raw`; rerun 2026-12-19 with v0.1.6, `silica-999951`).** The images are less than half their earlier size, and every one now fits the flash: `session_actor_kat` 528,304 bytes of text (was 1,250,849), `kem_actor_kat` 444,672 (was 970,507), `key_actor_kat` 451,616, `signer_actor_kat` 292,560, `mldsa_kat` 228,816, `mlkem_kat` 175,008, `actor_board_kat` 115,072, `aes_gcm_kat` 114,288. Run from flash with v0.1.6, `hash_kat`, `mac_kdf_kat`, `aes_gcm_kat`, `aes_block_kat`, `mlkem_kat`, `mldsa_kat`, `lms_kat`, `actor_board_kat`, `key_actor_kat`, `kem_actor_kat` and `signer_actor_kat` pass. `session_actor_kat` and `session_board_kat` end with `(:explicit, :out_of_memory)` in `pqc_session_serve` at the first handshake: the size is solved, and the limit is now the heap (about 89 KB), because each request's end copies the whole session table beside the old one (W2300, spec §15.1.1.2). `pqnoise_kat` prints all 483 lines correctly and then runs out of heap in its runner. That part is PQC's to solve (docs/boards.md, "The session actor on the Nucleo").

---

### 21. Run program code from flash on the ESP32-S3

**Status:** **No longer needed** (2026-12-23): boards are not supported (16 MB minimum). Was: Not supported by the board runtime (found 2026-12-10).

**Why:** An ESP32-S3 program runs from RAM: `build_image.sh` loads the whole image into the chip's 512 KB of SRAM. Most of this extension's tests do not fit beside the runtime and the heap (`hash_kat` is 333 KB of code and fails with `:memory_fault` because only about 58 KB of heap is left), so on the ESP32-S3 only the AES tests run. The Nucleo runs its programs from flash, which this extension's tests use (`BOARD_EXEC=flash`).

`build_image.sh` already accepts `BOARD_FLASH_FILES`, and `tools/flash_layout.py` links the named files' code and constants at the addresses the flash is mapped to, and builds a flash image that `run_on_board.py --flash` writes. But nothing maps the flash before the program runs: an image built that way ends in `:memory_fault` at the first call into flash code (tried 2026-12-10 with `aes_gcm_kat` and `aes_block_kat`, first with the extension's modules and the runner in flash, then the modules alone). Only the experimental R1 spike maps the flash, with `spike_flash.c`, which calls ESP-IDF's bootloader libraries and needs an ESP-IDF build.

**Asked for:** Flash mapping in the board runtime itself, so that an image built with `BOARD_FLASH_FILES` runs: the cache and flash set up and the two flash parts mapped at start, before any flash code is called, without ESP-IDF. With it, every test of this extension could run on the ESP32-S3.

---

### 23. Key-grade `random_bytes` on the ESP32-S3

**Status:** **No longer needed** (2026-12-23): boards are not supported (16 MB minimum). Was: Not started (asked 2026-12-10, after an audit of this extension's inputs).

**Why:** Every key this extension makes comes from `random_bytes`: ML-KEM and ML-DSA key pairs, the random value of each ML-KEM encapsulation, and the random bytes of each hedged ML-DSA signature. Silica's specification (§9.1.1) says that on the ESP32-S3 `random_bytes` reads the RNG data register, that the register is a true random generator only while the RF subsystem (Wi-Fi or Bluetooth) or the SAR ADC entropy source is enabled, that the runtime enables neither, and that a failure of the source cannot be detected there. So a key made on an ESP32-S3 today may come from pseudo-random values, and nothing tells the program. The specification records this as an accepted limitation. It is listed here because it is the one target on which this extension cannot make a key that may be trusted. macOS (`getentropy`), Linux (`getrandom`) and the STM32L476 (the RNG peripheral, with its error flags and continuous test) do not have the problem.

**Asked for:** On the ESP32-S3, `random_bytes` gives bytes from the hardware entropy source without the program doing anything: the runtime enables the SAR ADC entropy source (or the RF subsystem) before the first read and reads at a rate the source supports. If neither can be enabled, `random_bytes` ends the actor with `:entropy_unavailable`, as on the other targets, and never returns pseudo-random bytes. Nothing in the language changes.

**Until then:** this extension must not be used to make keys on an ESP32-S3. `docs/boards.md` says so.

### 24. A storage carrier on the boards (`:flash_region`)

**Status:** **No longer needed** (2026-12-23): boards are not supported (16 MB minimum). Was: Not started (asked 2026-12-10).

**Why:** No secret may exist outside this extension, so a program cannot keep a device's long-term keys and load them again. The extension must keep them itself, across a restart: the ML-KEM identity key and the SEEC key of `:pqc_session`, and later a signing key. Silica's way to keep a value past a restart is a storage carrier (specification §16.4.11). On macOS and Linux the `(:backing, path, capacity, retention)` link exists, and a key store can be built on it. For the boards the specification names `(:flash_region, n, retention)` and `(:sd_blocks, n, retention)` and says that no target provides them yet (E2412). Until one does, a Nucleo or an ESP32-S3 loses its identity at every restart and comes back as a new device, which every peer must then be told about.

**Asked for:** The `(:flash_region, n, retention)` store link on `STM32-L476RG_raw` and `ESP32-S3_raw`, as the specification already describes it, with a region from the board pack's table. One small region is enough: an identity is under 5 KB.

## Defects found while testing

### 15. A function named `m` aborts the program at startup

**Status:** Fixed — merged (PR #107).

```silica
fn m(a: uint64, b: uint64) -> uint64 {
    a * b
}

fn main() -> int64 {
    sequence proc[device_io]
        print_uint64(m(3, 4));
        println("")
    produces
        pure 0
    end
}
```

The program compiles, then aborts with `[silica] abort: stack reservation failed at … in silica_rt_actor_spawn+0x194`, exit status 71. The same program with the function renamed `mul64` prints `12`. Other one-letter names were not tried. The name probably clashes with a runtime or assembler symbol.

**Silica (2026-12-08):** The cause was a legacy alias that mapped a function named `m` to `main`. It is removed on all targets.

### 16. Library modules write build output beside their sources

**Status:** **No longer needed** (2026-12-23): asked, no answer; worked around when found (tools/board_test.sh and tools/build_app.sh keep each build's output apart), and requests to Silica stopped 2026-12-17. Was: Tested.

A module listed in `silica.config` by a path outside the application, such as `../lib/pqc_sha512.silica`, gets its `.sams` and `.iface` files written into that library directory. A library shared by several applications then collects build output from all of them, and two applications built at the same time can overwrite each other's files.

**Asked for:** An output-directory option, so each application's build output stays in its own tree.

Until it exists, PQC's `tools/board_test.sh` copies `lib/` and the test into `build/board/<target>/<port>/` before it compiles. The reason, from the script, is that a library module writes its build output beside its source, and a board's output must not replace the host's. That is a workaround for this defect.

### 17. The project Makefiles do not link on macOS

**Status:** Fixed — merged (PR #107).

With `project_makefiles/Makefile` as shipped, linking on macOS fails with `Undefined symbols … "_main"`, because the emitted entry symbol is `main` without the underscore. It links once `LDFLAGS_STACK` includes `-Wl,-e,main`, as this repository's `tools/build_app.sh` does.

**Asked for:** Put `-Wl,-e,main` in the default macOS link flags of `project_makefiles/Makefile`.

**Silica (2026-12-08):** `-Wl,-e,main` is now in the macOS link flags of `project_makefiles/Makefile`.

---

### 22. A Nucleo flash run sometimes restarts part-way

**Status:** **No longer needed** (2026-12-23): boards are not supported (16 MB minimum). Was: Seen twice (2026-12-09); not investigated.

**Why:** With `run_on_board.py --exec flash --yes-wear-flash`, the board twice restarted part-way through a test, right after a seven-minute run of another test: the captured output showed `\x02SILICA:START\x03` a second time, and one run ended with status 5, which no program here returns. Both tests (`mac_kdf_kat`, `mlkem_timing`) passed when run again. The cause looks like the load-and-reset sequence of the flash run, not the program.

**Asked for:** Find why the board starts the program twice, and make the runner report a restart as such rather than as a status.

---

### 30. Adding a `:dangerous` child to a supervisor that has `init` children damages its table

**Status:** **No longer needed** (2026-12-23): asked, no answer; worked around when found (tools/package.py adds every child with add_child), and requests to Silica stopped 2026-12-17. Was: Found 2026-12-11 (macOS, compiler 999920); worked around in PQC.

**Why:** The key store is a `:dangerous` child (an FFI worker) of the group `PqcKeys`, added with `add_child` from a helper that the group's `init` starts. When that supervisor also has children listed in `init`, the `add_child` answers `:child_started`. But about two times in three the supervisor's table is damaged from then on:
- `:get_child` for an `init` child answers a `child_info` whose `id` is an atom no child has (`efficiency`), and the reference is another child's.
- A `cast_registered` to an `init` child's name is not delivered.

Waiting 200 ms before the next call to the supervisor changes nothing. With the child's flavor `:plain`, or with every child added with `add_child` (the `:dangerous` one last), 8 runs of 8 are right. The reproduction is a supervisor with two `init` rows and a helper that adds a `:dangerous` child of a `dangerous_` module and then asks `:get_child` for the second row: it failed 6 runs of 8.

**Worked around:** A group with the key store lists no children in `init`. Its helper adds the actors and then the store with `add_child`, and `PqcReady` waits until every group has all its children (tools/package.py).

**Asked for:** Find why the start of a `:dangerous` child, on its own thread, damages the table of a supervisor that has `init` children, and fix it, so that `init` can list the plain children again.

---

### 31. Reserved names that the keyword list does not name

**Status:** **No longer needed** (2026-12-23): asked, no answer; worked around when found (the names were changed), and requests to Silica stopped 2026-12-17. Was: Found 2026-12-12 (compiler 999889); still so in the specification of Silica main 2c25dbdbc2.

**Why:** `link` as a record field name and `bytes` as a parameter name are rejected with parse errors, but neither is in the keyword list (§2.2.1), and §3.10.5 says only that a reserved word is E1058 or E1059. The partner actor had to rename them (`route`, `body`) by trial and error.

**Asked for:** List every name the parser reserves in §2.2.1, or accept `link` and `bytes` as names; either way, reject a reserved name with E1058 or E1059 rather than a parse error at the next token.

---

### 32. A list literal as a call argument

**Status:** **No longer needed** (2026-12-23): asked, no answer; worked around when found (cat2 to cat8 in lib/partner/pqc_frames.silica), and requests to Silica stopped 2026-12-17. Was: Found 2026-12-12 (compiler 999889).

**Why:** `f([a, b, c])` is E2005, "cannot infer concrete type", although the parameter's type is `List[string, mem(normal)]`. `lib/partner/pqc_frames.silica` has fixed-arity helpers `cat2` to `cat8` only to bind the list to a typed name first.

**Asked for:** Infer a list literal's element type from the parameter it is passed to.

### 33. Compile time grows with the square of a file's size

**Status:** Done — fixed in Silica main (PR #130, the token list reversed once; and the constant-time copy-out of a call's result), published in v0.1.6. Found 2026-12-18 with `silica-999884` / `999917`.

**Why:** PQC's merged package (`dist/*/pqc_encrypt_actors.silica`, 251,000 tokens) took 248 to 278 s to parse on the Mac and about 42 minutes on Linux, so each actor test took 25 to 60 minutes on nix and pix. 86% of the time was the runtime's copy-out of a call's result (`L_ev_frame`), which searched its scratch block linearly for every record, so copying out a list of N records cost N² steps; the parser copied out a file's whole token list several times. With v0.1.6 the parse takes 2.6 s and an actor test about 3 minutes on the Mac and 4.5 on nix. The compiler's peak memory grew from 4.9 GB to 12 GB of footprint (7.7 GB resident), so pix (4 GB) swaps and takes about 15 minutes per actor test.

### 34. A dangerous actor's thread refused on Linux when static TLS exceeds its stack

**Status:** Done — fixed in Silica main (PR #136), published in v0.1.6. Found 2026-12-18 with `silica-999915-linux-x86_64`.

**Why:** The Linux runtimes gave a dangerous actor's thread a fixed 128 KB stack, and glibc puts the program's static TLS inside it. The console and sockets wrappers each hold a 64 KB `__thread` buffer, so a program with both (131,496 bytes of TLS) had `pthread_create` return EINVAL before any system call, reported as `(:explicit, :thread_limit)` when `PqcKeys` started its children. `tcp_link_kat` failed on Linux for that reason. v0.1.6 sizes the stack from the program's TLS, and the test passes on nix and pix.

---

## Already fine

Checked and needing no change:

- `uint64` addition, subtraction and multiplication wrap modulo 2⁶⁴. Tested: `(2⁶⁴−1) × 3` gives `2⁶⁴−3`, `(2⁶⁴−1) + 2` gives `1`, and `1 − 2` gives `2⁶⁴−1`.
- A tail call compiles to a jump. Tested: 10 million iterations of a 64-bit mixing step ran in 0.1 s.
- `to_uint64`, `to_int64` and the truncating width conversions exist (§22.19).
- A library module in another directory compiles into an application when it is listed in `silica.config` and exports at least one function. Tested.
