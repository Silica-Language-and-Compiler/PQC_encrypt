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
| The actors | Tested 2026-12-10 (from flash): `:pqc_kem`, `:pqc_key_deriver` and `:pqc_cipher` (`kem_actor_kat`, `key_actor_kat`), `:pqc_signer`, and `:pqc_hasher` with a long message of 10,000 bytes (`actor_board_kat`). The image of `session_actor_kat` (`:pqc_session`) is 201,744 bytes too large for the flash (2026-12-11); its library alone is about 122 KB too large (docs/needed-silica-changes.md, item 20) | `:pqc_hasher` tested 2026-12-10 (from RAM, both boards); the others do not fit in RAM and need code in flash | Tested on macOS and Linux AArch64 |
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

A pack or variant also has a manifest, `pack.json` **(planned)**. It says which links the board has, which roles it can take (partner, controller, bridge), whether it can sign its own data, and where it keeps its keys. See [partner-protocol.md](partner-protocol.md#the-pack-manifest).

Today there is one board pack, `boards/STM32-L476RG_raw/`, and it holds four modules: versions of `pqc_aes256_gcm`, `pqc_mlkem1024`, `pqc_sha512` and `pqc_keccak` that are small enough for the Nucleo.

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

1. Put the new module in `boards/<target>/lib/`, in the same folder and with the same file name as the shared one, for example `boards/STM32-L476RG_raw/lib/cipher/pqc_aes256_gcm.silica`.
2. Keep the interface exactly the same: the module name, its exported functions and their parameters, buffer sizes, and results. Programs, actors and tests must not notice the change.
3. If the shared module is generated, generate the board's version too, with a generator in `boards/<target>/tools/`. Reuse the shared generator for everything that does not change, as `boards/STM32-L476RG_raw/tools/gen_aes256_gcm.py` does.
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
2. Create `boards/<target>/` and its `pack.json` **(planned)**.
3. Run the tests with `tools/board_test.sh <target> <test>`. Where a module does not fit, replace it as described above.
4. Write a link actor for each of the board's links **(planned)**.
5. Add the board to the table at the top of this guide.

### Set up a group of devices **(planned)**

1. **Choose a controller.** Any device whose pack lists the `controller` role can be one.
2. **Enroll each device**, once, over a cable, before it is deployed. The device makes its own keys. It stores the controller's public key. The controller records the device and what it may do.
3. **Approve who talks to whom.** The controller sends each device the list of peers it may talk to.
4. **Deploy.** Devices then start sessions with their peers on their own. A Nucleo reaches devices beyond its UART through a bridge.
5. **Manage.** From the controller you can add or revoke a device, force new keys, move the controller role to another device, or wipe a device. A wiped device, or every device of a lost controller, must be enrolled again over a cable.

## Things to keep in mind

- **Board memory is small.** The Nucleo has 1 MB of flash and 128 KB of RAM. A Nucleo can encrypt and decrypt, hash, derive keys and run ML-KEM-1024 today. The partner modules together come to about 677 KB, so a partner image fits, with about 320 KB left for the protocol, the links and the runtime. A single Nucleo will not sign its own data, because ML-DSA-87 does not fit beside the partner modules.
- **On a board, actors should give their stack back after every message.** An ML-DSA-87 request needs up to 49 KB of stack (measured on the Nucleo: 47,200 bytes for key generation, 49,232 for signing), out of the Nucleo's 89 KB heap and 29 KB SRAM2 arena. An actor that kept that much between messages would leave the next request too little. A board package starts the extension's actors with `:release_on_return` (`actor_release` above). Give the program's own actors the same: spawn them, or the supervisor above them, with `stack_policy(0, :release_on_return)`. If the extension is started as a child of the program's supervisor, not as a tree of its own, it takes that supervisor's algorithm. In the Nucleo tests, a runner that kept its stack between messages split the heap so that the second ML-DSA verification found no block large enough.
- **Lock the debug port before deploying.** The Nucleo's on-board ST-LINK can read all of flash and RAM, keys included. Set the STM32's readout protection on a deployed board (level 2 is permanent). On the ESP32-S3, turn on flash encryption and turn JTAG off in eFuse.
- **Keys are in plain flash on the Nucleo.** It has no secure element and no tamper detection, so a stolen board can give up its keys. Revoke a lost device from its controller at once.
- **A Nucleo is easy to keep busy.** Each handshake costs it seconds. It must refuse handshakes from devices not in its trust list before any ML-KEM work, and limit how often it accepts them.
- **A nonce must never repeat under one key.** `:pqc_cipher` issues the nonce of each message it seals and answers with it, so a program that seals through the actor cannot repeat one. The partner protocol takes care of it for sessions. A program that calls `pqc_aes256_gcm` directly must make sure itself that no nonce is used twice with the same key.
- **Randomness.** Keys are made with Silica's `random_bytes`. On the ESP32-S3 it is truly random only while the radio or the ADC entropy source is on, and Silica's runtime turns on neither, so do not make keys on an ESP32-S3 yet (`docs/needed-silica-changes.md`, item 23).
- **Firmware is the hardware maker's business.** This project does not sign or issue firmware. The extension offers LMS signature verification for a hardware maker who signs their own and wants devices to check it. The signing itself must be done in a hardware security module, never by a board and never by this code.
