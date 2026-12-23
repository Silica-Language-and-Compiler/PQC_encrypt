# Using the extension on boards

This guide is for people who put the extension on a board and build programs for it, or who add a new board. It explains how boards take part in post-quantum communication, how differences between boards are handled, and what to do for each kind of change.

The design behind it, for people implementing it, is in [partner-protocol.md](partner-protocol.md). How packages are built is in [packaging.md](packaging.md).

## What works today, and what is planned

| | NUCLEO-L476RG | ESP32-S3 | Linux, macOS |
|---|---|---|---|
| AES-256-GCM encryption and decryption | Tested 2026-12-10 (from flash) | Tested 2026-12-10 (from RAM, both boards) | Tested on macOS and Linux AArch64 |
| AES-256 one block at a time | Tested 2026-12-10 (from flash) | Tested 2026-12-10 (from RAM, both boards) | Tested on macOS and Linux AArch64 |
| ML-KEM-1024 | Tested 2026-12-10 (from flash, Nucleo pack) | Does not fit in RAM; needs code in flash | Tested on macOS and Linux AArch64 |
| SHA-384/512, SHA-256, SHA-3 and SHAKE | Tested 2026-12-10 (from flash, Nucleo pack) | Too large for RAM (`:memory_fault`); needs code in flash | Tested on macOS and Linux AArch64 |
| HMAC, HKDF | Tested 2026-12-10 (from flash) | Tested 2026-12-10 (from RAM, both boards) | Tested on macOS and Linux AArch64 |
| ML-DSA-87 | Tested 2026-12-10 (from flash; signing and verification) | Does not fit in RAM; needs code in flash | Tested on macOS and Linux AArch64 |
| The actors | Tested 2026-12-10 (from flash): `:pqc_kem`, `:pqc_key_deriver` and `:pqc_cipher` (`kem_actor_kat`, `key_actor_kat`), `:pqc_signer`, and `:pqc_hasher` with a long message of 10,000 bytes (`actor_board_kat`). `:pqc_session` does not run a handshake there yet: its image fits the flash since Silica's native Thumb-2 emitter (537,440 bytes for `session_board_kat`, 2026-12-17), and identities and the first message of a handshake are made, but the board runs out of memory when the second party of the same program reads that message (see "The session actor on the Nucleo" below) | `:pqc_hasher` tested 2026-12-10 (from RAM, both boards); the others do not fit in RAM and need code in flash | Tested on macOS and Linux AArch64 |
| Partner protocol: sessions, controller, bridge | Does not fit yet | Does not fit yet | Built 2026-12-12 (sessions, enrollment, trust lists, temporary peers, controller); tested on macOS; links and bridge planned |
| Links | UART (planned) | UART, Bluetooth LE, Wi-Fi (planned) | TCP, USB serial (planned) |
| Signing its own data (ML-DSA-87) | No: does not fit | Planned | Planned |
| Checking a hardware maker's signed firmware (LMS; offered, not part of the partner plan) | Verification tested 2026-12-10 (from flash; too large beside the partner modules until smaller) | Does not fit in RAM; needs code in flash | Verification tested on macOS and Linux AArch64 |

Sections marked **(planned)** below describe how things will work once they are built.

The ESP32-S3 runs programs from RAM only: Silica's board runtime cannot yet run program code from flash (`docs/needed-silica-changes.md`, item 21). Every test that does not fit in its RAM waits for that.

ML-KEM-1024 on the Nucleo takes 1.5 s to make a key pair, 1.7 s to encapsulate and 2.8 s to decapsulate, so a handshake (PQNoise's pqKK pattern) costs a Nucleo 6 to 9 seconds of work. On a Mac each takes under 1 ms. Sessions with a Nucleo should therefore last a long time. Details are in [partner-protocol.md](partner-protocol.md#speed-on-the-nucleo).

## How boards communicate

Each device that uses the extension is a **partner**: a Nucleo, an ESP32-S3, or a Linux or macOS machine.

- **Partners talk to each other directly.** Two partners agree on fresh keys with ML-KEM-1024 and then encrypt with AES-256-GCM. Only those two devices ever have the keys. A device in between cannot read the messages, even one that carries them.
- **Partners are subservient to one controller.** A partner talks only to the devices its controller has approved. It takes commands only from its controller.
- **Any device can be the controller**, as long as its board pack says it can hold the role. The controller is in charge of trust: it is not in the path of the messages.
- **A bridge carries messages between links.** The Nucleo has only a UART. To reach a device on Wi-Fi or Bluetooth, it connects by UART to a device that has those links, such as an ESP32-S3 or a Linux machine. That device forwards the Nucleo's encrypted messages without being able to read them. The Nucleo remains a full partner.

So a Nucleo on a UART, an ESP32-S3 on Wi-Fi and a Linux machine on Ethernet can all talk to each other end to end. Each uses the same protocol code. Only the parts below it differ.

### Clusters of boards (possible, not recommended)

Several boards could act together as one device, a **cluster**, to do what none can do alone. For example, a Nucleo that does the handshakes and sessions could be wired to a second Nucleo that signs with ML-DSA-87, and a third that holds the controller's registry. Peers, including Linux and macOS machines, would see one partner with one identity.

This is a possible design, not a recommended one, and nothing for it is built. Each private key would stay on one board, and every message between the boards would have to be encrypted and authenticated. Even so, a cluster has more to attack than one board: exposed wires between boards, a debug port and firmware image on every member, and a signer that signs whatever the front board asks. Read the design and its full list of security issues in [partner-protocol.md](partner-protocol.md#clusters-a-possible-design-not-a-recommendation) before considering one.

## How differences between boards are handled

Boards differ in memory, in links (UART, Bluetooth, Wi-Fi), and in extra hardware, such as a secure element or an add-on radio. Two boards of the same kind can differ too. None of these differences go into the shared code in `lib/`. They go in layers on top of it:

```
lib/                                   the same on every device: algorithms, protocol, controller
boards/<target>/                       one kind of board: its board pack
boards/<target>/variants/<name>/       one variant of that board, with different or extra hardware
```

A build lays the layers over each other in that order. If a board pack has a module with the same name as one in `lib/`, the pack's module is used instead. A variant's module likewise replaces the pack's.

| Layer | What goes in it | Example |
|---|---|---|
| `lib/` | Anything that is the same on every device | ML-KEM-1024, the handshake, the controller role |
| Board pack | What every board of that kind needs that others do not | The Nucleo's smaller AES-GCM; the ESP32-S3's Bluetooth link |
| Variant | What only some boards of that kind have | An ESP32-S3 with a secure element to hold its keys |

A pack or variant also has a manifest, `pack.json` **(deferred with the boards, 2026-12-19: the boards are not currently supported)**. It says which links the board has, which roles it can take (partner, controller, bridge), whether it can sign its own data, and where it keeps its keys. See [partner-protocol.md](partner-protocol.md#the-pack-manifest).

Today there is one board pack, `boards/STM32-L476RG_raw/`, and it holds three modules: versions of `pqc_mlkem1024`, `pqc_sha512` and `pqc_keccak` that are small enough for the Nucleo. (Its AES-256-GCM was dropped on 2026-12-17: its 32-bit word packing used type conversions, which Silica no longer has.)

A pack also holds the target's package settings, in `boards/<target>/package.conf` (`name = value` lines, read by `tools/package.py`). There is one setting today:

| Setting | Means | Nucleo | ESP32-S3 | Hosts (no pack) |
|---|---|---|---|---|
| `actor_release` | The stack release algorithm the extension's root supervisor is spawned with; its actors take it | `:release_on_return` | `:release_on_return` | `:keep_last_message` |

`boards/ESP32-S3_raw/` has only this file so far; its modules are the shared ones.

## Tasks

### Run a test on a board

Attach the board and run:

```
tools/board_test.sh ESP32-S3_raw aes_gcm_kat /dev/cu.usbserial-120
BOARD_EXEC=flash tools/board_test.sh STM32-L476RG_raw aes_gcm_kat
```

The tool lays the board's pack over `lib/` and compiles the test with that board's cross compiler on this computer. Then it loads the program onto the board, runs it, and compares what it prints with the test's `expected.py`. It prints `PASS` or `FAIL` with the difference. Lines that start with `time:` are measurements: the tool shows them and leaves them out of the comparison. `tests/mlkem_timing` prints such lines.

- The cross compilers come from `../silica/binaries/silica-compiler-<target>`. Set `SILICA_BOARD_COMPILER` to use another.
- On the ESP32-S3 the program is loaded into RAM, and nothing is written to flash.
- On the Nucleo, programs are too large for RAM, so `BOARD_EXEC=flash` writes them to flash and runs them from there. Each run writes the flash once. The STM32L476's flash takes about 10,000 writes.
- Build output goes to `build/board/<target>/<port>/`. Each run replaces the previous run's.
- Now and then a flash run on the Nucleo restarts the board part-way through: the output shows `SILICA:START` a second time and the run fails with a meaningless status. It happened twice on 2026-12-09, right after a seven-minute run, and both tests passed when run again. It comes from loading and resetting the board, not from the program. Run the test again.

Programs never run on Linux machines this way: a Linux machine compiles and runs its own programs with its own compiler.

### Build a package for a board program

```
python3 tools/package.py --target nucleo --actors cipher --out ../my_board_app/pqc
```

A Nucleo package uses the modules of the Nucleo pack in place of the shared ones, and lists them under "from the board pack". See [packaging.md](packaging.md) for the options. Packages for other boards and for variants will choose their layers from `--board` and `--variant` options **(planned)**.

### Replace a module for one kind of board

Do this when a shared module does not fit a board, or when a board has hardware that does the job better.

1. Put the new module in `boards/<target>/lib/`, in the same folder and with the same file name as the shared one, for example `boards/STM32-L476RG_raw/lib/hash/pqc_sha512.silica`.
2. Keep the interface exactly the same: the module name, its exported functions and their parameters, buffer sizes, and results. Programs, actors and tests must not notice the change.
3. If the shared module is generated, generate the board's version too, with a generator in `boards/<target>/tools/`. Reuse the shared generator for everything that does not change, as `boards/STM32-L476RG_raw/tools/gen_sha512.py` does.
4. Check the module on your computer with the shared test, then on the board with `tools/board_test.sh`. Both must pass.
5. Never change `lib/` or `tools/gen_*.py` to suit one board.

### Add a variant of a board **(planned)**

Do this when some boards of a kind have different or extra hardware, such as a Nucleo with an add-on radio.

1. Create `boards/<target>/variants/<name>/`.
2. Add only what differs: a link actor for the extra hardware, a key store for a secure element, or a module that uses an accelerator. Everything else comes from the board pack.
3. Write its `pack.json` with the links and roles the variant has.
4. Test it with `tools/board_test.sh`, naming the variant.

### Add a new kind of board

1. Make sure Silica supports the board: a cross compiler and board tools under the Silica repository's `compiler/src/emitter/<target>/board/`.
2. Create `boards/<target>/` and its `pack.json` **(deferred with the boards)**.
3. Run the tests with `tools/board_test.sh <target> <test>`. Where a module does not fit, replace it as described above.
4. Write a link actor for each of the board's links **(planned)**.
5. Add the board to the table at the top of this guide.

### Set up a group of devices **(planned)**

1. **Choose a controller.** Any device whose pack lists the `controller` role can be one.
2. **Enroll each device**, once, before it is deployed. The device makes its own keys. Each side's program is given the other's fingerprint over a channel an attacker cannot change (a label, a display, a cable): the device's program arms enrollment for the controller's fingerprint, and the controller's program names the device's. The device then holds only that controller's offer, and pins it only when the controller confirms it inside their first session; the controller registers only that device, and what it may do, once the device has confirmed (spec §12.8).
3. **Approve who talks to whom.** The controller sends each device the list of peers it may talk to.
4. **Deploy.** Devices then start sessions with their peers on their own. A Nucleo reaches devices beyond its UART through a bridge.
5. **Manage.** From the controller you can add or revoke a device, force new keys, move the controller role to another device, or wipe a device. A wiped device, or every device of a lost controller, must be enrolled again, the same way.

## Things to keep in mind

- **Board memory is small.** The Nucleo has 1 MB of flash and 128 KB of RAM. A Nucleo can encrypt and decrypt, hash, derive keys and run ML-KEM-1024 today. The partner modules together come to about 677 KB, so a partner image fits, with about 320 KB left for the protocol, the links and the runtime. A single Nucleo will not sign its own data, because ML-DSA-87 does not fit beside the partner modules.
- **On a board, actors should give their stack back after every message.** An ML-DSA-87 request needs up to 49 KB of stack (measured on the Nucleo: 47,200 bytes for key generation, 49,232 for signing), out of the Nucleo's 89 KB heap and 29 KB SRAM2 arena. An actor that kept that much between messages would leave the next request too little. A board package starts the extension's actors with `:release_on_return` (`actor_release` above). Give the program's own actors the same: spawn them, or the supervisor above them, with `stack_policy(0, :release_on_return)`. If the extension is started as a child of the program's supervisor, not as a tree of its own, it takes that supervisor's algorithm. In the Nucleo tests, a runner that kept its stack between messages split the heap so that the second ML-DSA verification found no block large enough.
- **Lock the debug port before deploying.** The Nucleo's on-board ST-LINK can read all of flash and RAM, keys included. Set the STM32's readout protection on a deployed board (level 2 is permanent). On the ESP32-S3, turn on flash encryption and turn JTAG off in eFuse.
- **Keys are in plain flash on the Nucleo.** It has no secure element and no tamper detection, so a stolen board can give up its keys. Revoke a lost device from its controller at once.
- **A Nucleo is easy to keep busy.** Each handshake costs it seconds. It must refuse handshakes from devices not in its trust list before any ML-KEM work, and limit how often it accepts them.
- **A nonce must never repeat under one key.** `:pqc_cipher` issues the nonce of each message it seals and answers with it, so a program that seals through the actor cannot repeat one. The partner protocol takes care of it for sessions. A program that calls `pqc_aes256_gcm` directly must make sure itself that no nonce is used twice with the same key.
- **Randomness.** Keys are made with Silica's `random_bytes`. On the ESP32-S3 it is truly random only while the radio or the ADC entropy source is on, and Silica's runtime turns on neither, so do not make keys on an ESP32-S3 yet (`docs/needed-silica-changes.md`, item 23).
- **Firmware is the hardware maker's business.** This project does not sign or issue firmware. The extension offers LMS signature verification for a hardware maker who signs their own and wants devices to check it. The signing itself must be done in a hardware security module, never by a board and never by this code.

## The session actor on the Nucleo

Measured 2026-12-17 on the NUCLEO-L476RG, from flash, with `tests/session_board_kat` (the test of `:pqc_session` as a board can hold it: `tests/session_actor_kat` asks for a message of 65,535 bytes, more than half the board's memory in one string). The test runs both parties of every handshake in one program. It makes three identities and the first message of a handshake (requests 1 to 4), and the actor ends with `(:explicit, :out_of_memory)` in request 5, when the second party reads that message.

The board has 119 KB for everything: an 89 KB heap in SRAM1 and a 29.7 KB arena in SRAM2 that holds only actors' stacks. About 12 KB of the heap and 9 KB of the arena are held by the rest of the program (what the runtime reports in use after the session actor and the test's actor have ended).

What was changed, and what it gave (bytes of the actor's stack, from `get_actor_memory_usage`):

| | Before | After |
|---|---|---|
| Held when a new identity has been put in the table, at the end of that message | 26,224 | 10,576 |
| Held when the request that begins a handshake ends, as the runtime copies the new state into the state area | 46,048 (the copy found no room: the actor ended here, in request 4) | 15,328 |
| Most held during that request | (ended before) | 54,720 |

- **A result that is returned onward keeps the memory of the function that made it.** Silica's compiler copies a call's result out of the function that made it, and releases that function's memory, only where the result does not go on to be the caller's own result. Where it does, the caller keeps the function's whole memory with it, and so on up to the behavior, so a request ended with every buffer and string it had used still held. A function that calls itself as its last act keeps none of the calls it makes on the way: `pqc_session@settled` passes the state through a recursion of two steps for that reason. The rule is the compiler's (`sir_generator/sir_return_position.silica` and section 3.3 of `chunk15_stack_memory_design.md` in the Silica repository); Silica's specification does not state it.
- **A handshake's table entry is made directly from its buffer** (`pqc_strings@entry_of_hs`). Before, the 8,112 bytes were copied to another buffer, made a string, and joined to the entry's first byte: three more copies on the way.
- **The buffer of a handshake message belongs to a function of its own**, so its memory can be used again before the entry is made.

What still stands in the way is the actor's state, not its stack:

- **The whole table is copied at the end of every request.** Silica releases an actor's old state exactly only when it can prove what the request replaced; it cannot for a list that functions rebuild (the compiler says so for `:pqc_session`: warning W2300, Silica specification section 15.1.1.2), and then copies the whole live state into a fresh state area, with the old one still there. On the board the state area is a chain of blocks of 2, 4 and then 8 KB each. The table after request 5 is three identities (3.2 KB each) and two handshakes (8.1 KB each), 26 KB, to be copied beside the 18 KB table it replaces, each in blocks that are not filled to the last byte. With the test's own actor (it keeps three public keys and the message, 8 KB, and its state is copied the same way) and what the rest of the program holds, that is about the heap. This part is reckoned from the sizes, not measured: the actor ends earlier in request 5.
- **Making the entry needs 17.5 KB at once**: the two halves and the string joined from them. Request 5 ends there, with 24,400 bytes of stack held, 18,224 bytes of state, and the message it is reading.

So a Nucleo cannot be both parties of a handshake. Whether it can be one party, as a device is, is not measured: it needs a link to the other party, which is not built (the table above).

**Keeping the handshake as a buffer.** Silica lets an actor keep a buffer in its state. Its specification says so of a dangerous actor's buffer (section 12.1.6: it "may be that actor's state", and is never part of a message or of a spawn's initial state) and lists region handles among what a state may hold (section 15.1.1); the compiler's design says it of any actor (`chunk15_stack_memory_design.md` section 4.2: "Any buffer a behaviour creates may be actor state"). A small program whose plain actor allocates a buffer in one message, keeps it in its state with its region, and reads it in the next runs on macOS and on the Nucleo. When the buffers are fields of the state record itself and a request replaces one and leaves the rest as it was, the old buffer is released exactly and nothing else is copied (`chunk15_stack_memory_design.md` section 4.2, "Buffers in state"); a buffer inside a list does not get this. That would remove the string, the copies on the way to it, and the copy of the table: but the state's type is one for all nine actors of the group `PqcKeys` (`{ next, keys: List[{ id, key: string }] }`, written into each of them and into the group), a buffer's length and lifetime are part of its type, and a handshake would be a field of the state, not an entry of the table. It is a change to the group's state, not to this actor alone, and has not been made.
