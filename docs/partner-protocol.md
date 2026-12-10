# Boards as full, subservient partners

Status: design, 2026-12-09. Nothing here is implemented yet.

## Goal

Every device that uses this extension, whether a NUCLEO-L476RG, an ESP32-S3, a Linux machine or a BEES node, can communicate with any other device using the CNSA 2.0 algorithms. Each one is:

- **A full partner.** It holds its own long-term keys, runs its own key exchange with a peer, and encrypts end to end. Session keys exist only on the two devices of a session. No device in between can read the traffic.
- **A subservient partner.** All trust comes from one **controller**. A device talks only to the peers its controller has approved, obeys commands only from its controller, and runs only firmware signed by the firmware authority. It never vouches for another device.

A **gateway** that terminates the encryption on a board's behalf is not part of this design. A board behind such a gateway is only a dependent: the gateway sees its plaintext, and peers can trust only the gateway. A device that forwards frames between two links, such as an ESP32-S3 carrying a Nucleo's UART traffic onto Wi-Fi, is a **bridge**. It forwards ciphertext it cannot read.

## Layers

| Layer | Where | What |
|---|---|---|
| Shared | `lib/` | The algorithms; the partner protocol (handshake, sessions, enrollment, trust lists, controller commands); the controller role; the link interface |
| Board pack | `boards/<target>/` | Smaller versions of modules; link actors for the board's links; key storage; entropy notes; optional hardware; the pack's manifest |
| Variant | `boards/<target>/variants/<name>/` | A board of that kind with different or extra hardware, such as an ESP32-S3 with a secure element or a Nucleo with an add-on radio |

A build lays them over each other in that order: `lib/`, then the board pack, then the variant. A module with the same name in a later layer replaces the earlier one, and it must keep that module's interface. `tools/board_test.sh` already does the first overlay. Every difference between boards belongs in a pack or a variant, never in `lib/`.

Hosted targets are packs too. `boards/hosted/` would hold the TCP and USB-serial links for Linux and macOS.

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

The protocol never knows what carries its messages. It casts whole frames to an actor registered as `:pqc_link`, and the link actor casts each received frame back. A frame is at most 4,096 bytes.

The link actor handles everything below a whole frame:

- **UART:** a length prefix and a CRC-32 per frame. The CRC catches line noise only. AES-GCM catches tampering.
- **BLE:** fragments of the connection's MTU (about 244 bytes) and reassembly.
- **Wi-Fi and TCP:** a length prefix on the stream.
- **Bridging:** a bridge passes frames from one link actor to another unchanged.

An ML-KEM-1024 public key and ciphertext are each 1,568 bytes, so a handshake message is about 3.2 KB. On BLE that is about 14 fragments.

## Identities and enrollment

Each device generates its own long-term ML-KEM-1024 key pair with `random_bytes`. The private key never leaves the device. A device that signs also generates an ML-DSA-87 key pair.

Enrollment happens once, in a trusted setting: on the bench, over a cable, before deployment.

1. The controller and the device exchange public keys over the cable. The device stores the controller's ML-KEM public key, and the firmware authority's LMS public key, in its key store. These are its **pins**.
2. The controller records the device in its registry: identity, public keys, manifest, and what the device may do.
3. From then on the device accepts commands only from a session with the pinned controller key.

A lost controller cannot be recovered over the air. Its devices must be enrolled again in a trusted setting.

## The handshake

Two enrolled devices already know each other's long-term public keys from their trust lists. The handshake authenticates both sides with ML-KEM alone, with no signatures. It also gives forward secrecy through a one-off (ephemeral) ML-KEM key pair.

For initiator I and responder R, with long-term keys `sI` and `sR`:

```
msg1  I -> R   I's identity, ephemeral public key eI, ct1 = Encaps(sR)           I knows ss1
msg2  R -> I   ct2 = Encaps(eI), ct3 = Encaps(sI), confirmation tag of R        R knows ss1, ss2, ss3
msg3  I -> R   confirmation tag of I                                            I knows ss2, ss3
```

- Only R can decapsulate `ct1`, so R's correct confirmation proves R's identity. Only I can decapsulate `ct3`, so I's confirmation proves I's.
- `ss2` needs eI's private key, which I erases after the handshake. If both long-term keys are stolen later, past sessions still cannot be decrypted.
- Session keys are derived with HKDF-SHA-384. The input is `ss1 || ss2 || ss3`, and the salt is the SHA-384 hash of the transcript (every byte of msg1 and msg2). The output is one AES-256 key and one 32-bit nonce prefix for each direction.
- Each confirmation tag is AES-256-GCM over an empty message, with the transcript hash as additional data, under that side's direction key.
- A device that is not in the other's trust list is refused with no reply.

**This handshake must be checked before it is built.** It follows the pattern of published, analysed KEM-only protocols (PQ-Noise's KK pattern; KEMTLS with mutual authentication). Two options:

- (a) Adopt one of them exactly, message for message.
- (b) Have this variant reviewed by someone who does protocol analysis.

A homemade protocol is the most likely place for a serious flaw.

## Sessions

Each message is AES-256-GCM. The 96-bit nonce is the direction's 32-bit prefix followed by a 64-bit message counter. The session identity and the counter travel in the clear as additional data.

- A counter never repeats within a session. A receiver rejects a counter it has already accepted. A sliding window of 64 allows for the reordering that BLE and Wi-Fi can cause.
- A session ends, and a new handshake starts, after 2^32 messages, after a command from the controller, or when either side restarts. Counters are never stored, because a restart always means a new session and so new keys.
- Neither board has a reliable clock, so nothing depends on time. Ordering uses counters and the controller's epoch numbers.

## The controller

The controller role is shared code in `lib/`, so any device whose manifest lists `controller` can hold it, including a BEES node. It uses only what every partner already has (ML-KEM, HKDF, SHA-384, AES-GCM) plus storage for its registry. It does not need ML-DSA.

The controller sends its commands over its own authenticated session with each device. Each command carries an epoch number that only increases, and a device ignores any epoch it has already seen.

| Command | Effect on the device |
|---|---|
| `trust_list` | Replaces the list of peers it may talk to: each peer's identity, ML-KEM public key, ML-DSA public key if the peer signs, and permissions |
| `rekey` | Ends a named session, or all of them, and starts new handshakes |
| `revoke` | Removes a peer and ends any session with it at once |
| `new_controller` | Replaces the controller pin with a new controller's key. This is how the role moves to another device |
| `firmware` | Announces an update. The device then checks its LMS signature against the firmware authority pin |
| `wipe` | Erases the device's keys and pins. The device must then be enrolled again |

The controller also sends trust lists to both sides of any pair it approves, so each knows the other's public key before their first handshake.

## Firmware

Firmware images are signed with LMS (NIST SP 800-208), as CNSA 2.0 requires for software and firmware. A device checks the signature against its firmware authority pin before using an image.

LMS signing is stateful: a one-time key must never be used twice. So the **firmware authority** is the build system or a hardware security module, never a board, and it is separate from the controller. Boards only verify. LMS verification is small. It needs SHA-256, which is already written, and the verification module itself, which is not.

## Signing a device's own data

A board signs its own data with ML-DSA-87 only where it fits. Its pack declares `"sign": true`. Its ML-DSA public key is recorded at enrollment and placed in the trust lists of peers that need to verify it. A board whose pack does not fit ML-DSA does not sign its own data. Its messages are still authenticated to its session peer by AES-GCM.

## Will it fit?

Cortex-M4 code size of each module, measured on 2026-12-09 with `silica-999960-STM32_L476RG_raw`:

| Module | Needed for | Size |
|---|---|---|
| `pqc_aes256_gcm` (Nucleo pack) | Sessions | 101 KB |
| `pqc_hkdf`, `pqc_hmac` | Session keys | 58 KB, 75 KB |
| `pqc_sha512` (SHA-384) | Transcript hash, HKDF | 120 KB |
| `pqc_keccak` | ML-KEM | 105 KB |
| `pqc_mlkem1024` | Handshake, identity | 389 KB |
| `pqc_sha256` + LMS verification | Firmware | 97 KB + not written |
| `pqc_mldsa87` | Signing own data (optional) | 478 KB |

- **NUCLEO-L476RG** (1 MB flash, 128 KB SRAM, programs run from flash): a partner needs about 945 KB before the protocol, the links and the runtime. That does not fit yet. The pack needs smaller versions of ML-KEM, Keccak and SHA-512, as it already has for AES-GCM. ML-DSA (`"sign": false`) will not fit on this board.
- **ESP32-S3** (several MB of external flash, 512 KB SRAM): everything fits, ML-DSA included, once program code runs from flash (`BOARD_FLASH_FILES`).
- **Hosted** (pix, Mac): no limits that matter.

## Order of work

1. Choose (a) or (b) for the handshake (see "The handshake").
2. Write the message formats, the session actor and the controller role in `lib/`. Test them between two programs on pix and the Mac over TCP.
3. Write `boards/hosted/` with its TCP and USB-serial links.
4. Write the ESP32-S3 pack: run code from flash, the UART, BLE and Wi-Fi links, and bridging. Test ESP32-S3 to pix.
5. Make the Nucleo pack's ML-KEM, Keccak and SHA-512 smaller until a partner image fits. Then write the UART link. Test Nucleo to ESP32-S3 bridge to pix.
6. Write LMS verification and the firmware command.
7. Add ML-DSA signing to the ESP32-S3 pack.
8. Have `tools/package.py` read `pack.json`, and lay variants over packs.

## Open questions

- Which published protocol to adopt for the handshake, or who reviews it.
- How large a registry a small controller must hold. This decides whether a Nucleo can be a controller in practice.
- How a revocation reaches a device that is offline when it is issued.
- Where each board's key store lives. On the Nucleo it would be a flash page that the program does not use. On the ESP32-S3 it could be flash encryption or eFuse, and on some variants a secure element.
