# What your software is responsible for

PQC_encrypt owns every secret and every cryptographic step. Everything else belongs to the program that uses it. This
document lists that "everything else" as it stands on 2026-12-22, including the gaps a security review found that
are not closed yet, and which of them were decided to be the program's (section 9). The API is in [specification.md](specification.md); the division of work is summarised in the
README ("What PQC_encrypt does, and what the program using it does"). For how little PQC_encrypt does, and how
freely it can be used, see [minimal-core.md](minimal-core.md).

A session with the wrong peer is perfectly encrypted. Nothing below is optional because the cryptography is strong:
each item is something PQC_encrypt does not and cannot do for you.

## 1. Trust

- **Decide whom you talk to.** `:pqc_session` checks only that a key is well formed and that messages open. It has
  no list of peers. Keep your own list (or use the partner protocol's controller), learn keys over a channel you
  trust, and pin them.
- **Act on nothing a peer sent until it is authenticated.** In pqKK and pqIK the responder knows the initiator only
  once a transport message from it opens; until then answers carry `:pqc_done_initiator_unauthenticated`. Do not
  act on message 1's payload, log a peer as connected, or charge anything to a fingerprint before then.
- **Decide what an authenticated peer may do,** and when that ends. PQC_encrypt has no permissions.
- **Name peers yourself.** The public key is the identity. A name derived from it (a hash, a label) is yours.
- **Signatures:** decide what is signed, its format and context string, and refuse a signed thing used twice
  (replay of signed data is not detected by ML-DSA).

## 2. Links and bytes

- **Carry the bytes.** PQC_encrypt takes and gives bytes, at most 65,535 per message (65,519 of plaintext). The
  link, framing, cutting larger data into messages and joining it, order and resending are yours.
- **Frames are your choice.** CNSA 2.0 defines no wire format. The partner protocol's frames exist for shared
  links; with one session per connection, a length prefix is enough and leaves an attacker less to forge.
- **Anything in plaintext on your wire is attacker-controlled.** Never let a plaintext field end a session, route a
  session's traffic, or charge a peer.
- **Bound handshakes in time.** A handshake that is not finished must be closed by your timer (the partner protocol
  has its own; `:pqc_session` used directly has none).

## 3. The life of each session

- **End sessions** on every path: orderly close, timeout, error, a message that fails to open, and the link going
  down. Send `:pqc_forget_key` for the session, or for the handshake if one is still under way, on each path.
- **A failed `:pqc_handshake_finish` leaves the handshake.** A message 2 that does not open no longer removes it, so
  a false message 2 cannot end it; if you give up, forget it.
- **The session limit.** A session refuses to seal after 2^32 messages (`:pqc_noise_session_used_up`); begin a new
  handshake before then if you need more.

## 4. Load

- **Limit what you accept.** PQC_encrypt has no fixed limit: a handshake in progress holds about 8 KB, a session 152
  bytes, an identity about 3.2 KB, and requests cost time in proportion to what is held. Nothing is answered "full".
  Cap the connections you begin and accept, and how often.
- **Bound work from strangers.** Each accepted pqKK or pqIK message 1 costs an ML-KEM decapsulation. Check what you
  can (a whitelisted fingerprint, a connection cap) before you ask for one. pqIK cannot be checked before message 1
  is read; limiting pqIK callers by address is yours.
- **Memory.** At least 16 MB of RAM free for the program is suggested (README, "Supported platforms"); more for
  many connections or large messages.

## 5. Keys and the platform

- **Keep handles.** Keep the handle of each identity and key pair. After a restart, ask `:pqc_session_identity`
  with it; `:pqc_key_store_not_ready` means ask again. `:pqc_key_store_unavailable` means the store could not give
  its records back and is out of use: the keys exist and cannot be had until the program starts again. Do not make
  a new identity in their place.
- **Do not reuse a handle after `:pqc_unknown_key`.** An actor that was started again has lost its sessions and
  its other non-durable keys, and its handles begin at another random number each time it starts, so an old
  handle goes on answering `:pqc_unknown_key`. Make the key or the session again; do not compute or guess handles.
  Only the handles of what the store keeps (identities, signing keys) are the same after a restart.
- **Give every key derived from one PRK its own `info`.** HKDF is deterministic: the same PRK, hash and `info` give
  the same bytes, whatever they are asked for. A cipher key (32 bytes) derived with the `info` of a MAC key of the
  same hash would be the first 32 bytes of that MAC key (RFC 5869 by design). The extension keeps each secret to
  its purpose, but it does not choose your `info`: use a different one for every key, and put the purpose in it.
- **Protect the store file and the machine.** Records are wrapped under a key the platform holds, and each commit
  of the store is sealed under that key, so a record removed or changed in the file stops the store from loading
  (spec §5). What the seal cannot do is yours:
  - **Where the file lives, who may write it, and its backups.** Keep the store in a directory only the program's
    user can reach. A seal shows that a file was changed; it cannot bring back what was taken, so an attacker who
    can write the file can still stop your program from starting. A backup of the store is a copy of wrapped keys:
    protect it as you would the keys, and know that restoring an older sealed copy brings back what was in it then
    (spec §5 says which older copies the store notices).
  - **A store written by v0.2 is refused** until it is sealed once: build the program with
    `PQC_SEAL_UNSEALED_STORE=1` (tools/build_app.sh), run it once so that it seals the store, then build it again
    without the variable. A migration build takes any unsealed store as genuine for as long as it runs, so never
    deploy one (docs/key-store.md).
  - **The platform key's own protection, and backups on macOS.** The KEK is an item in the user's login Keychain. It
    is never synchronised to other devices, and only the program may use it. It cannot be kept to this device: the
    Keychain that could do that needs a program signed with an entitlement, which `tools/build_app.sh` does not do.
    A backup of the home folder holds `login.keychain-db`, so restoring it brings back a KEK that a forget
    destroyed, and with an old copy of the store file the forgotten records can be read again. Exclude the login
    Keychain and the store from backups, or keep backups encrypted and as well guarded as the keys themselves. The
    item is also only as strong as the user's account: lock the account down and run no other software as that
    user.
  - **On Linux, the TPM's authorization is yours.** The KEKs are TPM 2.0 NV indices with no authorization value:
    any process that may open the TPM may read or delete them. PQC_encrypt does not set one, because an
    authorization value is itself a secret that must be kept somewhere, and where (a file, an operator, a sealing
    policy tied to the machine's boot state) is a decision about your deployment, not about the cryptography. Give
    the TPM device (`/dev/tpmrm0`) only to the program's user, for example with a dedicated user and a udev rule
    or the `tss` group, and run no other software as that user. If you need more, put the machine's TPM under a
    policy of your own (measured boot, full-disk encryption) below the program;
  - a program built with `PQC_TPM_TCTI_FROM_ENV=1` (a machine with no TPM, or a test) takes its TPM from the
    environment variable `PQC_TPM_TCTI`. Build a production program without it: it then uses the machine's TPM
    whatever its environment says (docs/key-store.md, "Linux").
- **Act on `:pqc_key_store_not_erased`.** A forget is answered `:pqc_done` only when the platform has destroyed the
  old KEK. If it could not, the answer is `:pqc_key_store_not_erased`: the key is gone from the extension, but a
  copy of the old store file could still be opened until the old KEK is destroyed, and the store is out of use.
  Put the platform in order and start the program again; the store finishes the erasure at its start.
- **Never describe it as FIPS 140-3 validated.** It is not, and PQNoise is a published protocol, not an
  NSA-endorsed or NIAP-profiled one. A system that needs formal approval needs validated modules and protocols.

## 6. The local machine

- **Only your program should reach the extension's actors.** Internal answers and carrier messages are taken from
  any local sender that can reach the actors' registered names: an answer is matched to its request by a random
  number that is never shown, not by who sent it. A forged answer would need code of someone else's running inside
  your program, and what runs inside your program is your decision, so this stays yours (section 9). Run the
  extension in a program you control, link no code you do not trust into it, and do not expose its names to such
  code.
- **Use the package, not the sources.** A hosted package keeps the buffer functions private. A program that
  compiles `lib/` directly can call them and bypass every rule above.
- **The exported behaviours are for the supervisor.** A package exports each actor's behaviour
  (`pqc_*_serve/2`) so that its supervisor can start it. A program can call one as a function, with a state of its
  own making: it then works on that copy only, never on a running actor's state, so it reaches no key the
  extension holds. "A program cannot import or read a key" is said of the running actors; a program that calls a
  behaviour with secrets of its own is running the algorithms outside the extension, with none of its rules.
- **Send the extension's internal messages from nowhere else.** Between themselves the extension's actors mark
  what must not be forged with the group's token, which a program does not have. What passes between
  `:pqc_partner` and a link has no such mark (section 7).

## 7. If you use the partner protocol

The partner protocol (`:pqc_partner`, `:pqc_controller`, the TCP link) makes more decisions for you, and leaves these:

- **Carry the fingerprints for enrollment.** A device takes an enrollment offer only after its program has armed
  enrollment (`:pqc_partner_expect_controller`) with the fingerprint of the controller it expects, and a controller
  registers a device only when its program named that device's fingerprint in `:pqc_controller_enroll`; another
  device is answered `:pqc_controller_unexpected_device` (spec §12.8). PQC_encrypt compares the fingerprints;
  getting the right ones to each side is yours. Arming does not expire and enrolling has no timeout: clear the
  arming (`:pqc_partner_expect_controller` with an empty key) if you give up, and time out your own
  `:pqc_controller_enroll` request if no device answers. Read them from the other machine over a channel an attacker cannot
  change: a label or QR code on the device, a display read by the person enrolling it, a cable, or a directory you
  already trust. A fingerprint learned over the same network the enrollment runs on proves nothing. Arm a device
  only when you mean to enroll it.
- **Know what an enrollment in progress looks like.** An armed device that has answered an offer only holds it,
  in memory, until the controller confirms it inside their first pqKK session (spec §12.8). Meanwhile
  `:pqc_partner_status` names no controller, no command or token is honoured, and your program cannot send to the
  controller (`:pqc_partner_not_trusted`). Your device's program is told `:pqc_partner_enrolled` when the pin is
  durable, or `:pqc_partner_enrollment_rejected` when the confirmation did not match: someone else's offer was on
  the link, the device is no longer armed, and whether to arm it again there is your decision. Your controller's
  program is told `:pqc_done` only once the device has confirmed, or `:pqc_controller_enrollment_rejected`,
  `:pqc_controller_device_store_failed` or the partner's own answer (such as `:pqc_partner_no_answer`).
  A device restarted during an enrollment has forgotten the offer and the arming: arm it again. If your controller's
  program never hears that an enrollment is done, the device may have a pin and be in no registry; reset the device
  where it is and enroll it again. The manifest in the device's answer is not covered by the fingerprint: treat it
  as a claim, not a proof.
- **Tokens are not bound to a device.** A controller's token admits whoever holds it, at every device of that
  controller, for as long as it is valid. Keep token lifetimes short: `key_id` is how many more commands a token
  survives, and the controller refuses one below 0 or above 65,535, but a device that gets no command keeps
  honouring a token, so send each device a command when a token must end.
- **Temporary peers (pqIK) cannot be challenged** before message 1 is read: each costs a decapsulation, one at a
  time. Limit them by address on your listener. A recorded pqIK message 1 is refused (the device's watchword, spec §12.5.4), but someone holding a temporary peer's token can still occupy that peer's two waiting places, and a false watchword frame after each hail can keep one call unanswered: the program is told `:pqc_partner_no_answer` and may call again.
- **On TCP,** a connection is nobody until a handshake is finished on it: until then it gets none of a peer's
  session, cannot stand in a peer's way, and is closed after 30 seconds, or sooner when 32 others have come (spec
  §12.4.1). What is left to you: limit connections by address at your firewall (someone who connects 32 times
  faster than a handshake takes keeps new peers out while they keep it up); have a controller send its first
  command within 30 seconds of dialing a device.
- **Only the link and `:pqc_partner` speak the link's messages.** A link and `:pqc_partner` share no secret, so
  neither can tell the other from another actor of your program. No actor of yours may send `:pqc_link_frame`,
  `:pqc_link_down` or `:pqc_link_attach` to `:pqc_partner` (only your link does), or `:pqc_link_send` or
  `:pqc_link_bound` to the link (only `:pqc_partner` does): an actor that did could put any frame before the
  partner, end a peer's session, or have a connection bound to a fingerprint that proved nothing on it. To the TCP
  link your program sends `:pqc_tcp_listen`, `:pqc_tcp_connect` and `:pqc_tcp_close`, and nothing else; the
  messages of the link's own actors (`:pqc_tcp_up`, `:pqc_tcp_frame`, `:pqc_tcp_down`, `:pqc_tcp_accepted`,
  `:pqc_tcp_listening`, `:pqc_tcp_listen_failed`, `:pqc_tcp_tick`) are taken only with a number the link draws for
  itself, so one sent by another actor is dropped. Start the link with `mark: 0`.
- **Dial the peers you want to call.** A device begins a handshake only over a connection your program dialed (or
  one already bound to the peer), so someone who connects and names a peer's fingerprint is sent nothing of your
  calls. A message for a peer that has only opened a connection to you, and has not begun, is answered
  `:pqc_partner_link_down`: dial the peer and send again. Whoever answers at an address you dial is sent your
  call, so dial addresses you mean to. Frame headers are not encrypted: someone on the path between two peers
  still sees who calls whom, when, and the session number. If that must be hidden, hide it below the link.
- **After `new_controller`,** the device has no trust list until the new controller sends one, and every session
  the old controller authorised is ended (spec §12.8). Send the new trust list before you expect listed peers to
  talk again. Give `:pqc_controller_move` the new controller's current epoch (`length`): the device begins there,
  and the new controller's next command must be above it.
- **A wipe answered `:pqc_controller_device_store_failed` is not a wipe you can count on.** The device is either
  as it was or wiped with its key store unable to confirm that the identity is erased; it stays in the registry.
  See to the device, then wipe it again or drop it. On the device, the listener is told `:pqc_partner_wiped` only
  for a complete wipe; an event with a key store's answer in its place means the same doubt.
- **A device that answers `:pqc_key_store_unavailable`** has a store that is out of use (a change it could not
  finish, or a platform key it cannot reach). It does nothing until its program starts again; it does not go on
  with a pin, a trust list or an epoch its store does not hold.
- **Events marked unauthenticated** (see the specification) are hints: confirm before acting on them.
- **Drop the link's own failure reports** in your failure reporter: `:normal`, `(:explicit, :link_lost)`,
  `(:explicit, :link_timeout)` and `(:explicit, :link_unavailable)`.

## 8. What is closed (you need not do these)

- No request takes a secret in or gives one out. HMAC tags come only from MAC keys, and nothing is derived from a MAC
  key; an expand gives no fewer than 32 bytes.
- The cipher chooses every nonce, so none repeats under a key.
- A transport message that fails to open (altered, replayed, out of order, too long) is refused and the session
  goes on unchanged.
- In the partner protocol, no frame that anyone on the link could make ends or replaces a session, stops a
  listed peer's handshake, or makes a message wait (a message waits only for a handshake the device began or one a
  listed peer proved its own). A listed peer's message 1 is read only after a call and
  challenge, and unanswered handshakes end by themselves.
- Enrollment refuses an offer the device's program did not expect, and a device the controller's program did not
  name; a manifest is at most 2,048 bytes. An offer's ML-DSA-87 key and epoch become the device's only when the
  controller confirms the whole offer inside their first session, and nothing is pinned or registered before.
- A record removed from or changed in a store file is noticed: the store does not load.
- A rekey that names a peer ends only that peer's sessions; a controller's registry changes only once its store has
  kept the change.
- Keys and session state are cleared when they are forgotten or leave an actor's state (Silica clears released
  memory).

## 9. Decided: what stays with your program (2026-12-22)

The second round of review left gaps that could be closed either in PQC_encrypt or in the program. Each was decided
by asking whether the weakness lies in something PQC_encrypt owns (its protocol, its file, its actors) and whether
closing it there would make PQC_encrypt take decisions only a deployment can make. PQC_encrypt closed the first
kind; the rest are yours, as described above.

| Gap | Rating | Closed in PQC_encrypt | Yours |
|---|---|---|---|
| Enrollment was trust on first use | High (over a network) | Offers and devices are taken only for the fingerprints the programs named (section 7) | Carrying those fingerprints between the machines over a channel an attacker cannot change |
| An enrollment offer's ML-DSA-87 key and epoch were not covered by the fingerprint | Medium | The offer is held until the controller confirms it (SHA-384 of the whole offer) inside the first pqKK session; a mismatch drops it and unarms the device (section 7) | Deciding whether to arm again after `:pqc_partner_enrollment_rejected`; resetting a device whose enrollment never reported done; the manifest is a claim |
| Store files could be changed unnoticed | Medium | Each commit is sealed; a changed or shortened file does not load (section 5) | Where the file lives, who may write it, its backups (an older copy of the same generation is not noticed); migrating a v0.2 store once; an attacker who can write it can still stop the program |
| Platform key protection | Medium (Linux), Low to Medium (macOS) | macOS: the Keychain item is never synchronised (keeping it to this device needs a signed program, which the build does not make) | Linux: the TPM's authorization and who may open the TPM. macOS: backups of the login Keychain and the store. On both, the user account the program runs as |
| Internal answers taken from any local sender | Low | Nothing: answers are matched by a secret random number | What code runs inside your program (section 6) |
| A rekey that named a peer rekeyed every session | Low | Fixed: only that peer's sessions end | Nothing |
| The controller's registry changed before its store kept it | Low | Fixed: it changes only once the store has kept it | Nothing |

PQC_encrypt will not take on: managing a TPM authorization value, enrollment codes or other ways of carrying
fingerprints, protecting files from someone who can write them, or isolating code inside your program. Each would be
a decision about your deployment rather than about the cryptography.
