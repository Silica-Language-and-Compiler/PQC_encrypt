#!/usr/bin/env python3
"""Generate lib/noise/pqc_pqnoise.silica: the PQNoise handshakes pqKK and pqIK and the session that follows.

The protocol is written out below as Silica text. What is generated is the copying between buffers: Silica
matches a buffer's size by name, has no views into part of a buffer, and passes at most eight arguments, so
moving n bytes from one kind of buffer to another needs a pair of functions for each pair of kinds. They
differ only in their types, which is why they come from a table.

Run from the repository root:  python3 tools/gen_pqnoise.py
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LICENSE = (ROOT / "lib" / "mac" / "pqc_hmac.silica").read_text().split("-}\n")[0] + "-}\n\n"

# --- the handshake state, one buffer ------------------------------------------------------------------------------
H, CK, K, N, HAS_KEY, PATTERN, ROLE, STAGE = 0, 64, 128, 160, 168, 169, 170, 171
SDK, SEEC, RS, EPH, HS_N = 176, 3344, 3376, 4944, 8112
SEK = SDK + 1536   # the encapsulation key inside a decapsulation key (FIPS 203: dk = dk_pke, ek, H(ek), z)
EEK = EPH + 1536
# --- the session state, one buffer ----------------------------------------------------------------------------------
C_SEND_K, C_SEND_N, C_RECV_K, C_RECV_N, C_HASH, C_ROLE, C_AUTH, CS_N = 0, 32, 40, 72, 80, 144, 145, 152
# --- messages ---------------------------------------------------------------------------------------------------------
EK_N = CT_N = 1568
TAG_N = 16
PAY_1_KK = CT_N + EK_N                    # skem (in the clear), e
PAY_1_IK = CT_N + EK_N + EK_N + TAG_N     # skem (in the clear), e, s (sealed)
PAY_2 = CT_N + CT_N + TAG_N               # ekem, skem (sealed)
MAX_MESSAGE = 65535
NAME = "Noise_pqKK_MLKEM1024_AESGCM_SHA512"
assert len(NAME) == 34 and NAME[8] == "K" and HS_N == EPH + 3168 and RS == SEEC + 32 and SEEC == SDK + 3168

# kind -> (parameters with lifetime {L}, arguments, the buffer's name)
KINDS = {
    "hs": ("hs_p: (region({L}, normal), buf({L}, normal, uint8, %d))" % HS_N, "hs_p", "hs"),
    "cs": ("cs_p: (region({L}, normal), buf({L}, normal, uint8, %d))" % CS_N, "cs_p", "cs"),
    "coins": ("coins_p: (region({L}, normal), buf({L}, normal, uint8, 96))", "coins_p", "coins"),
    "wire": ("wire_n: int64, wire_p: (region({L}, normal), buf({L}, normal, uint8, wire_n))", "wire_n, wire_p", "wire"),
    "msg": ("msg_n: int64, msg_p: (region({L}, normal), buf({L}, normal, uint8, msg_n))", "msg_n, msg_p", "msg"),
    "key": ("key_n: int64, key_p: (region({L}, normal), buf({L}, normal, uint8, key_n))", "key_n, key_p", "key"),
    "aad": ("aad_n: int64, aad_p: (region({L}, normal), buf({L}, normal, uint8, aad_n))", "aad_n, aad_p", "aad"),
    "out": ("out_n: int64, out_p: (region({L}, normal), buf({L}, normal, uint8, out_n))", "out_n, out_p", "out"),
    "b16": ("b16_p: (region({L}, normal), buf({L}, normal, uint8, 16))", "b16_p", "b16"),
    "b32": ("b32_p: (region({L}, normal), buf({L}, normal, uint8, 32))", "b32_p", "b32"),
    "b64": ("b64_p: (region({L}, normal), buf({L}, normal, uint8, 64))", "b64_p", "b64"),
    "b1568": ("b1568_p: (region({L}, normal), buf({L}, normal, uint8, 1568))", "b1568_p", "b1568"),
    "b3168": ("b3168_p: (region({L}, normal), buf({L}, normal, uint8, 3168))", "b3168_p", "b3168"),
}

# (source, destination, the source has an offset, the destination has an offset). A side without an offset is
# copied from or to its first byte: that keeps every function within eight parameters.
COPIES = [
    ("hs", "msg", True, False), ("hs", "key", True, False), ("hs", "aad", True, False),
    ("hs", "b32", True, False), ("hs", "b1568", True, False), ("hs", "b3168", True, False),
    ("hs", "wire", True, True), ("wire", "hs", True, True), ("hs", "cs", True, True),
    ("b64", "hs", False, True), ("b32", "hs", False, True), ("b1568", "hs", False, True), ("b3168", "hs", False, True),
    ("out", "hs", True, True), ("out", "msg", True, False), ("out", "cs", True, True),
    ("wire", "msg", True, False), ("msg", "wire", False, True),
    ("wire", "b16", True, False), ("b16", "wire", False, True),
    ("wire", "b1568", True, False), ("b1568", "wire", False, True),
    ("coins", "b32", True, False), ("coins", "b64", True, False), ("coins", "b16", True, False), ("b16", "coins", False, True),
    ("b32", "msg", False, False),
    ("cs", "b32", True, False), ("cs", "b64", True, False),
]


def taken(sig):
    """The statement that takes the buffer out of the (region, buffer) parameter that sig declares.

    A buffer parameter is the pair of its region and the buffer, named <buffer>_p; a function that reads or writes
    the buffer takes it out of the pair at the start of its sequence (README, "Calling the buffer functions").
    """
    name, region, buf = re.search(r"(\w+)_p: \((region\([^)]*\)), (buf\(.*\))\)$", sig).groups()
    return f"(_: {region}, {name}: {buf}) <- {name}_p;"


def copy_fns(src, dst, has_from, has_at):
    sp, sa, sb = KINDS[src]
    dp, da, db = KINDS[dst]
    sp, dp = sp.format(L="LA"), dp.format(L="LB")
    name = f"{src}_to_{dst}"
    from_p, from_a, from_i = ("from: int64, ", "from, ", "(from + n) - 1") if has_from else ("", "", "n - 1")
    at_p, at_a, at_i = ("at: int64, ", "at, ", "(at + n) - 1") if has_at else ("", "", "n - 1")
    count = len(sa.split(", ")) + len(da.split(", ")) + has_from + has_at + 1
    assert count <= 8, name
    return f"""fn {name}({sp}, {from_p}{dp}, {at_p}n: int64) -> atom {{
    case n <= 0 of {{
        true -> :pqc_done;
        false -> {name}({sa}, {from_a}{da}, {at_a}n - {name}_1({sa}, {from_i}, {da}, {at_i}))
    }}
}}

fn {name}_1({sp}, i: int64, {dp}, j: int64) -> int64 {{
    sequence proc[mem(normal)]
        {taken(sp)}
        {taken(dp)}
        v: uint8 <- read_buf({sb}, i);
        _: atom <- write_buf({db}, j, v)
    produces
        pure 1
    end
}}
"""


HEADER = f"""// pqc_pqnoise: the PQNoise handshakes pqKK and pqIK with ML-KEM-1024, AES-256-GCM and SHA-512, and the session
// of transport messages that follows a handshake. The protocol names are
//   Noise_pqKK_MLKEM1024_AESGCM_SHA512        Noise_pqIK_MLKEM1024_AESGCM_SHA512
//
// GENERATED by tools/gen_pqnoise.py. Do not edit by hand: change the generator and run it again.
//
// Sources
//   - Post Quantum Noise (Angel, Dowling, Huelsing, Schwabe, Weber, ACM CCS 2022, IACR ePrint 2022/539): the
//     patterns (figure 2), the tokens (section 2.1, algorithm 1) and PRP-SEEC (appendix E).
//         pqKK:  -> s   <- s   ...   -> skem, e      <- ekem, skem
//         pqIK:         <- s   ...   -> skem, e, s   <- ekem, skem
//   - The Noise Protocol Framework, revision 34: everything else. The symmetric state (section 5.2: the
//     protocol name, MixHash, MixKey, MixKeyAndHash, EncryptAndHash, DecryptAndHash, Split), HKDF with
//     HMAC-SHA-512 (4.3), the AESGCM nonce of 32 zero bits and the 64-bit big-endian counter (12.4), the
//     prologue and the pre-messages (5.3), the limit of 65535 bytes on a message (3) and the reserved nonce
//     2^64 - 1 (5.1).
//
// The tokens, as this module processes them (the writer's side; the reader mirrors it):
//   e      a new ML-KEM-1024 key pair; the encapsulation key goes out in the clear; MixHash(key)
//   s      EncryptAndHash(the sender's long-term encapsulation key)
//   ekem   encapsulate to the peer's ephemeral key; the ciphertext goes out in the clear; MixHash(ciphertext);
//          MixKey(shared secret)
//   skem   encapsulate to the peer's long-term key; EncryptAndHash(ciphertext); MixKeyAndHash(shared secret)
//   and after the tokens of a message, EncryptAndHash(payload).
// EncryptAndHash encrypts only once a key exists, so the first skem ciphertext of a handshake goes out in the
// clear. The paper's text gives these rules in words (ephemeral keys and ephemeral ciphertexts are never
// encrypted; a long-term ciphertext is, once there is a key) and leaves the exact calls to implementations.
// The calls above are those of the authors' own implementation (the Go package nyquist, branch
// experimental/pqnoise) and of the Rust crate Clatter, which agree with each other; the appendix of the paper
// shows the patterns in a more abstract form that is not a wire format (docs/partner-protocol.md says more).
//
// A handshake, for both sides
//   set_identity((rh, hs), (rk, dk), seec)      this side's long-term decapsulation key and its SEEC key
//   set_peer((rh, hs), (re, ek))                the peer's long-term encapsulation key, when it is known in advance
//                                           (both sides of pqKK, the initiator of pqIK)
//   begin((rh, hs), pattern, role, msg_n, (rm, prologue))
//   initiator                                   responder
//     write_1((rh, hs), wire_n, (rw, wire))   --->    read_1((rh, hs), wire_n, (rw, wire))
//     read_2((rh, hs), wire_n, (rw, wire))    <---    write_2((rh, hs), wire_n, (rw, wire))
//     split((rh, hs), (rz, cs))                       split((rh, hs), (rz, cs))
// hs is a buf(LH, normal, uint8, {HS_N}) that the caller allocates and clears (zeroize) before set_identity. cs
// is a buf(LZ, normal, uint8, {CS_N}): the session.
//
// A message is built and read in place, in a buffer `wire` of exactly the message's length (wire_n):
//   message 1 of pqKK   ciphertext 1568, e 1568, payload, tag 16                        payload at {PAY_1_KK}
//   message 1 of pqIK   ciphertext 1568, e 1568, s 1568, tag 16, payload, tag 16        payload at {PAY_1_IK}
//   message 2           ciphertext 1568, ciphertext 1568, tag 16, payload, tag 16       payload at {PAY_2}
// To write, the caller puts the payload at its place (payload_at_1((rh, hs)), payload_at_2()) and the function
// fills in the rest and encrypts the payload where it lies. To read, the caller gives the message, and on
// :pqc_done finds the payload at the same place, decrypted. A message with an empty payload is 16 bytes
// longer than the payload's offset.
//
// Answers of the four message functions
//   :pqc_done
//   :pqc_noise_out_of_turn             the handshake is not at this step, or has failed, or was never begun
//   :pqc_noise_bad_message_length      wire_n is less than the shortest message of this kind
//   :pqc_noise_message_too_long        wire_n is more than 65535
//   :pqc_gcm_tag_mismatch              (reading) the message is not one the peer made for this handshake: it was
//                                      altered, or the two sides differ in a key, the prologue or the pattern
//   :pqc_mlkem_bad_encapsulation_key   (writing) the peer's key fails the check of FIPS 203 section 7.2
//   :pqc_mlkem_bad_decapsulation_key   (reading) this side's own key fails the check of section 7.3
// After the first three the handshake is as it was. After the last three it is over: hs and wire are cleared,
// and every later call answers :pqc_noise_out_of_turn.
//
// The session
//   seal((rz, cs), msg_n, (rm, msg), (rt, tag))    encrypts msg in place with this side's sending key and counter
//   open((rz, cs), msg_n, (rm, msg), (rt, tag))    checks the tag with the receiving key and counter, and only if
//                                            it is right decrypts msg in place
//   A transport message on the wire is msg followed by the 16 bytes of tag. Each direction has its own key
//   and its own counter, which starts at 0 and goes up by one with each message sealed or opened, so a
//   message opens only in the order it was sealed: one that is replayed, out of order or altered answers
//   :pqc_gcm_tag_mismatch, with msg untouched and the counter where it was. A counter of 2^64 - 1 is never
//   used: seal and open then answer :pqc_noise_session_used_up. msg may be at most 65519 bytes
//   (:pqc_noise_message_too_long).
//   peer_authenticated((rz, cs))               see "When the peer is authenticated"
//   handshake_hash((rz, cs), (ro, out))          the 64 bytes of the handshake hash, the same on both sides,
//                                            and not a secret
//
// When the peer is authenticated (table 2 of the paper, the same for pqKK and pqIK). The initiator knows it
// is talking to the holder of the responder's long-term key when read_2 answers :pqc_done. The responder knows
// nothing about who sent message 1 until it has opened the initiator's first transport message: only the
// holder of the initiator's long-term key can have sealed it. peer_authenticated is true for an initiator's
// session from the start, and for a responder's only after its first open that answered :pqc_done. In pqIK the
// responder learns the initiator's long-term key from message 1 (peer_static after read_1); until that first
// open, it is only the key somebody claimed.
//
// SEEC (static-ephemeral entropy combination, section 2.2 and appendix E of the paper). The random bytes of
// an ephemeral key pair and of every encapsulation are not used as the system gave them: they are first
// encrypted with AES-256 under the SEEC key, a long-term secret used for nothing else, so the coins stay
// secret from someone who learns or predicts the system's random bytes but does not have that key. The
// paper's PRP-SEEC is GenRand(sk, r) = PRP.enc(sk, r) and leaves the permutation open. Here it is AES-256
// applied to each 16-byte block of r in turn. That is a permutation of the whole of r, so good random bytes
// stay uniformly random, and with a secret key its output cannot be told from random as long as no 16-byte
// block of the input repeats. It is not a pseudorandom permutation of the whole string, which the authors'
// implementation gets from the wide-block mode EME: the two differ only when blocks of the random input repeat.
// write_1 and write_2 draw 96 bytes from the system's random source and pass them through seec_coins.
//
// write_1_with_coins and write_2_with_coins take the coins as an argument (after SEEC: bytes 0..31 for the
// first encapsulation, then 32..95 for the ephemeral key pair in message 1, or 32..63 for the second
// encapsulation in message 2). They exist for known-answer tests, as pqc_mlkem1024's *_from_seed functions
// do: a program must never call them, because coins used twice or known to anyone else give the session away.
//
// Secrets do not outlive their use. The ephemeral decapsulation key, the copy of the long-term key and the
// SEEC key are cleared from hs as soon as the last step that needs them is done, hs is cleared whole by split
// and by a failed step, and every working buffer that held a key or a shared secret is cleared with zeroize.
//
// Layout of hs (bytes)
//   {H} .. 63 h, the handshake hash      {CK} .. 127 ck, the chaining key      {K} .. 159 k, the cipher key
//   {N} .. 167 n, its counter (big-endian)      {HAS_KEY} whether there is a key      {PATTERN} the pattern (1 pqKK, 2 pqIK)
//   {ROLE} the role (1 initiator, 2 responder)      {STAGE} the step that comes next (0 none, 1 write_1, 2 read_1,
//   3 write_2, 4 read_2, 5 split)
//   {SDK} .. {SEEC - 1} this side's long-term decapsulation key (its encapsulation key is bytes {SEK} .. {SEK + EK_N - 1})
//   {SEEC} .. {RS - 1} the SEEC key      {RS} .. {EPH - 1} the peer's long-term encapsulation key
//   {EPH} .. {HS_N - 1} the initiator's ephemeral decapsulation key; for a responder, the initiator's ephemeral
//   encapsulation key in the first 1568 of these bytes
// Layout of cs (bytes)
//   {C_SEND_K} .. 31 the sending key      {C_SEND_N} .. 39 its counter      {C_RECV_K} .. 71 the receiving key      {C_RECV_N} .. 79 its counter
//   {C_HASH} .. 143 the handshake hash      {C_ROLE} the role      {C_AUTH} whether the peer is authenticated
//
// Across modules, lifetimes are matched by name: LH the handshake state, LZ the session, LW a handshake
// message (wire_n), LD the coins, LM a transport message or the prologue (msg_n), LT a tag, LK this side's
// keys, LE an encapsulation key, LO the output of handshake_hash.
//
// Recursion. Silica has no loops: repeated work is tail recursion, a function whose last act is to call itself,
// with the count reduced by the result of a leaf function that does one step. The compiler turns that self call
// into a jump, so the recursion runs in constant stack.

use pqc_numbers, pqc_sha512, pqc_hkdf, pqc_aes256_gcm, pqc_mlkem1024;

export set_identity/3, set_peer/2, begin/5, peer_static/2, payload_at_1/1, payload_at_2/0, seec_coins/2, write_1/3, write_1_with_coins/4, read_1/3, write_2/3, write_2_with_coins/4, read_2/3, split/2, seal/4, open/4, peer_authenticated/1, handshake_hash/2;
"""

HS = "hs_p: (region(LH, normal), buf(LH, normal, uint8, %d))" % HS_N
CSP = "cs_p: (region(LZ, normal), buf(LZ, normal, uint8, %d))" % CS_N
WIRE = "wire_n: int64, wire_p: (region(LW, normal), buf(LW, normal, uint8, wire_n))"
COINS = "coins_p: (region(LD, normal), buf(LD, normal, uint8, 96))"
MSG = "msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n))"
WRITE_ANSWER = ":pqc_done | :pqc_noise_out_of_turn | :pqc_noise_bad_message_length | :pqc_noise_message_too_long | :pqc_mlkem_bad_encapsulation_key"
READ_ANSWER = ":pqc_done | :pqc_noise_out_of_turn | :pqc_noise_bad_message_length | :pqc_noise_message_too_long | :pqc_gcm_tag_mismatch | :pqc_mlkem_bad_decapsulation_key"

BODY = f"""
// --- the other modules, under this module's own lifetime names ---------------------------------------------------
// Silica matches lifetime names across modules, and within a module it matches them by position. Each function
// here only passes its arguments on, so that the rest of the module can name its regions freely.

fn sha_init(cx_p: (region(LC, normal), buf(LC, normal, uint64, 40))) -> atom {{
    pqc_sha512@init512(cx_p)
}}

fn sha_update(cx_p: (region(LC, normal), buf(LC, normal, uint64, 40)), msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n))) -> atom {{
    pqc_sha512@update(cx_p, msg_n, msg_p, 0, msg_n)
}}

fn sha_final(cx_p: (region(LC, normal), buf(LC, normal, uint64, 40)), out_p: (region(LO, normal), buf(LO, normal, uint8, 64))) -> atom {{
    pqc_sha512@final512(cx_p, out_p)
}}

fn hkdf_extract(key_n: int64, key_p: (region(LK, normal), buf(LK, normal, uint8, key_n)), msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), prk_p: (region(LO, normal), buf(LO, normal, uint8, 64))) -> atom {{
    pqc_hkdf@extract_sha512(key_n, key_p, msg_n, msg_p, prk_p)
}}

fn hkdf_expand(prk_p: (region(LK, normal), buf(LK, normal, uint8, 64)), info_n: int64, info_p: (region(LM, normal), buf(LM, normal, uint8, info_n)), out_n: int64, out_p: (region(LO, normal), buf(LO, normal, uint8, out_n))) -> atom {{
    sequence
        answer: :pqc_done | :pqc_hkdf_output_too_long <- pqc_hkdf@expand_sha512(prk_p, info_n, info_p, out_n, out_p)
    produces
        pure answer
    end
}}

fn gcm_start(cx_p: (region(LC, normal), buf(LC, normal, uint8, 288)), gx_p: (region(LC, normal), buf(LC, normal, uint64, 10)), key_p: (region(LK, normal), buf(LK, normal, uint8, 32)), nonce_p: (region(LN, normal), buf(LN, normal, uint8, 12))) -> atom {{
    pqc_aes256_gcm@start(cx_p, gx_p, key_p, nonce_p)
}}

fn gcm_aad(cx_p: (region(LC, normal), buf(LC, normal, uint8, 288)), gx_p: (region(LC, normal), buf(LC, normal, uint64, 10)), aad_n: int64, aad_p: (region(LA, normal), buf(LA, normal, uint8, aad_n))) -> atom {{
    pqc_aes256_gcm@aad(cx_p, gx_p, aad_n, aad_p)
}}

fn gcm_seal(cx_p: (region(LC, normal), buf(LC, normal, uint8, 288)), gx_p: (region(LC, normal), buf(LC, normal, uint64, 10)), msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), tag_p: (region(LT, normal), buf(LT, normal, uint8, 16))) -> atom {{
    sequence
        answer: :pqc_done | :pqc_gcm_message_too_long <- pqc_aes256_gcm@seal(cx_p, gx_p, msg_n, msg_p, tag_p)
    produces
        pure answer
    end
}}

fn gcm_open(cx_p: (region(LC, normal), buf(LC, normal, uint8, 288)), gx_p: (region(LC, normal), buf(LC, normal, uint64, 10)), msg_n: int64, msg_p: (region(LM, normal), buf(LM, normal, uint8, msg_n)), tag_p: (region(LT, normal), buf(LT, normal, uint8, 16))) -> atom {{
    sequence
        answer: :pqc_done | :pqc_gcm_tag_mismatch | :pqc_gcm_message_too_long <- pqc_aes256_gcm@open(cx_p, gx_p, msg_n, msg_p, tag_p)
    produces
        pure answer
    end
}}

fn gcm_wipe(cx_p: (region(LC, normal), buf(LC, normal, uint8, 288)), gx_p: (region(LC, normal), buf(LC, normal, uint64, 10))) -> atom {{
    pqc_aes256_gcm@wipe(cx_p, gx_p)
}}

fn aes_key(cx_p: (region(LC, normal), buf(LC, normal, uint8, 288)), key_p: (region(LK, normal), buf(LK, normal, uint8, 32))) -> atom {{
    pqc_aes256_gcm@block_key(cx_p, key_p)
}}

fn aes_block(cx_p: (region(LC, normal), buf(LC, normal, uint8, 288)), block_p: (region(LB, normal), buf(LB, normal, uint8, 16))) -> atom {{
    pqc_aes256_gcm@block_encrypt(cx_p, block_p)
}}

fn aes_wipe(cx_p: (region(LC, normal), buf(LC, normal, uint8, 288))) -> atom {{
    pqc_aes256_gcm@block_wipe(cx_p)
}}

fn kem_keygen(seed_p: (region(LD, normal), buf(LD, normal, uint8, 64)), ek_p: (region(LE, normal), buf(LE, normal, uint8, 1568)), dk_p: (region(LK, normal), buf(LK, normal, uint8, 3168))) -> atom {{
    pqc_mlkem1024@keygen_from_seed(seed_p, ek_p, dk_p)
}}

fn kem_encaps(ek_p: (region(LE, normal), buf(LE, normal, uint8, 1568)), m_p: (region(LM, normal), buf(LM, normal, uint8, 32)), ct_p: (region(LX, normal), buf(LX, normal, uint8, 1568)), ss_p: (region(LS, normal), buf(LS, normal, uint8, 32))) -> atom {{
    sequence
        answer: :pqc_done | :pqc_mlkem_bad_encapsulation_key <- pqc_mlkem1024@encaps_from_seed(ek_p, m_p, ct_p, ss_p)
    produces
        pure answer
    end
}}

fn kem_decaps(dk_p: (region(LK, normal), buf(LK, normal, uint8, 3168)), ct_p: (region(LX, normal), buf(LX, normal, uint8, 1568)), ss_p: (region(LS, normal), buf(LS, normal, uint8, 32))) -> atom {{
    sequence
        answer: :pqc_done | :pqc_mlkem_bad_decapsulation_key <- pqc_mlkem1024@decaps(dk_p, ct_p, ss_p)
    produces
        pure answer
    end
}}

// --- single bytes of the handshake state ---------------------------------------------------------------------------

fn byte_of({HS}, i: int64) -> int64 {{
    sequence proc[mem(normal)]
        (_: region(LH, normal), hs: buf(LH, normal, uint8, {HS_N})) <- hs_p;
        v: uint8 <- read_buf(hs, i)
    produces
        pure pqc_numbers@int_of_u8(v)
    end
}}

fn set_byte({HS}, i: int64, v: int64) -> atom {{
    sequence proc[mem(normal)]
        (_: region(LH, normal), hs: buf(LH, normal, uint8, {HS_N})) <- hs_p;
        _: atom <- write_buf(hs, i, pqc_numbers@u8_of(v))
    produces
        pure :pqc_done
    end
}}

// Clears n bytes of hs from `from`.
fn forget({HS}, from: int64, n: int64) -> atom {{
    case n <= 0 of {{
        true -> :pqc_done;
        false -> forget(hs_p, from, n - forget_1(hs_p, (from + n) - 1))
    }}
}}

fn forget_1({HS}, i: int64) -> int64 {{
    sequence proc[mem(normal)]
        (_: region(LH, normal), hs: buf(LH, normal, uint8, {HS_N})) <- hs_p;
        _: atom <- write_buf(hs, i, 0)
    produces
        pure 1
    end
}}

// --- the symmetric state (Noise section 5.2) ---------------------------------------------------------------------

// MixHash(msg): h = SHA-512(h || msg).
fn mix_hash_msg({HS}, {MSG}) -> atom {{
    sequence proc[mem(normal)]
        LC: lifetime <- fresh_lifetime();
        rc: region(LC, normal) <- alloc_region(normal);
        cx: buf(LC, normal, uint64, 40) <- alloc_buf(rc, 40);
        _: atom <- sha_init((rc, cx));
        _: atom <- absorb_h((rc, cx), hs_p);
        _: atom <- sha_update((rc, cx), msg_n, msg_p);
        _: atom <- finish_h((rc, cx), hs_p)
    produces
        pure :pqc_done
    end
}}

fn absorb_h(cx_p: (region(LC, normal), buf(LC, normal, uint64, 40)), {HS}) -> atom {{
    sequence proc[mem(normal)]
        LM: lifetime <- fresh_lifetime();
        rm: region(LM, normal) <- alloc_region(normal);
        msg_n: int64 <- 64;
        msg: buf(LM, normal, uint8, msg_n) <- alloc_buf(rm, msg_n);
        _: atom <- hs_to_msg(hs_p, {H}, msg_n, (rm, msg), 64);
        _: atom <- sha_update(cx_p, msg_n, (rm, msg))
    produces
        pure :pqc_done
    end
}}

fn finish_h(cx_p: (region(LC, normal), buf(LC, normal, uint64, 40)), {HS}) -> atom {{
    sequence proc[mem(normal)]
        LO: lifetime <- fresh_lifetime();
        ro: region(LO, normal) <- alloc_region(normal);
        out: buf(LO, normal, uint8, 64) <- alloc_buf(ro, 64);
        _: atom <- sha_final(cx_p, (ro, out));
        _: atom <- b64_to_hs((ro, out), hs_p, {H}, 64)
    produces
        pure :pqc_done
    end
}}

// MixHash of n bytes of hs itself, from `from`: a key this side holds.
fn mix_hash_hs({HS}, from: int64, n: int64) -> atom {{
    sequence proc[mem(normal)]
        LM: lifetime <- fresh_lifetime();
        rm: region(LM, normal) <- alloc_region(normal);
        msg_n: int64 <- n;
        msg: buf(LM, normal, uint8, msg_n) <- alloc_buf(rm, msg_n);
        _: atom <- hs_to_msg(hs_p, from, msg_n, (rm, msg), n);
        _: atom <- mix_hash_msg(hs_p, msg_n, (rm, msg))
    produces
        pure :pqc_done
    end
}}

// MixHash of n bytes of the message, from `from`.
fn mix_hash_wire({HS}, {WIRE}, from: int64, n: int64) -> atom {{
    sequence proc[mem(normal)]
        LM: lifetime <- fresh_lifetime();
        rm: region(LM, normal) <- alloc_region(normal);
        msg_n: int64 <- n;
        msg: buf(LM, normal, uint8, msg_n) <- alloc_buf(rm, msg_n);
        _: atom <- wire_to_msg(wire_n, wire_p, from, msg_n, (rm, msg), n);
        _: atom <- mix_hash_msg(hs_p, msg_n, (rm, msg))
    produces
        pure :pqc_done
    end
}}

// Noise's HKDF (section 4.3): out_n bytes, 64 for each output, from the chaining key and the first ikm_n bytes
// of ss (32 for a shared secret, 0 for Split). It is RFC 5869's HKDF with the chaining key as the salt and no info.
fn kdf({HS}, ss_p: (region(LS, normal), buf(LS, normal, uint8, 32)), ikm_n: int64, out_n: int64, out_p: (region(LO, normal), buf(LO, normal, uint8, out_n))) -> atom {{
    sequence proc[mem(normal)]
        LK: lifetime <- fresh_lifetime();
        rk: region(LK, normal) <- alloc_region(normal);
        key_n: int64 <- 64;
        key: buf(LK, normal, uint8, key_n) <- alloc_buf(rk, key_n);
        _: atom <- hs_to_key(hs_p, {CK}, key_n, (rk, key), 64);
        LM: lifetime <- fresh_lifetime();
        rm: region(LM, normal) <- alloc_region(normal);
        msg_n: int64 <- ikm_n;
        msg: buf(LM, normal, uint8, msg_n) <- alloc_buf(rm, msg_n);
        _: atom <- b32_to_msg(ss_p, msg_n, (rm, msg), msg_n);
        LP: lifetime <- fresh_lifetime();
        rp: region(LP, normal) <- alloc_region(normal);
        prk: buf(LP, normal, uint8, 64) <- alloc_buf(rp, 64);
        _: atom <- hkdf_extract(key_n, (rk, key), msg_n, (rm, msg), (rp, prk));
        LI: lifetime <- fresh_lifetime();
        ri: region(LI, normal) <- alloc_region(normal);
        info_n: int64 <- 0;
        info: buf(LI, normal, uint8, info_n) <- alloc_buf(ri, info_n);
        _: atom <- hkdf_expand((rp, prk), info_n, (ri, info), out_n, out_p);
        _: atom <- zeroize(rk, key);
        _: atom <- zeroize(rm, msg);
        _: atom <- zeroize(rp, prk)
    produces
        pure :pqc_done
    end
}}

// MixKey(ss): ck, k = HKDF(ck, ss, 2); k is the first 32 bytes of its output; n = 0.
fn mix_key({HS}, ss_p: (region(LS, normal), buf(LS, normal, uint8, 32))) -> atom {{
    sequence proc[mem(normal)]
        (_: region(LH, normal), hs: buf(LH, normal, uint8, {HS_N})) <- hs_p;
        LO: lifetime <- fresh_lifetime();
        ro: region(LO, normal) <- alloc_region(normal);
        out_n: int64 <- 128;
        out: buf(LO, normal, uint8, out_n) <- alloc_buf(ro, out_n);
        _: atom <- kdf(hs_p, ss_p, 32, out_n, (ro, out));
        _: atom <- out_to_hs(out_n, (ro, out), 0, hs_p, {CK}, 64);
        _: atom <- out_to_hs(out_n, (ro, out), 64, hs_p, {K}, 32);
        _: atom <- write_buf_be64(hs, {N}, 0);
        _: atom <- write_buf(hs, {HAS_KEY}, 1);
        _: atom <- zeroize(ro, out)
    produces
        pure :pqc_done
    end
}}

// MixKeyAndHash(ss): ck, temp_h, k = HKDF(ck, ss, 3); MixHash(temp_h); n = 0.
fn mix_key_and_hash({HS}, ss_p: (region(LS, normal), buf(LS, normal, uint8, 32))) -> atom {{
    sequence proc[mem(normal)]
        (_: region(LH, normal), hs: buf(LH, normal, uint8, {HS_N})) <- hs_p;
        LO: lifetime <- fresh_lifetime();
        ro: region(LO, normal) <- alloc_region(normal);
        out_n: int64 <- 192;
        out: buf(LO, normal, uint8, out_n) <- alloc_buf(ro, out_n);
        _: atom <- kdf(hs_p, ss_p, 32, out_n, (ro, out));
        _: atom <- out_to_hs(out_n, (ro, out), 0, hs_p, {CK}, 64);
        LM: lifetime <- fresh_lifetime();
        rm: region(LM, normal) <- alloc_region(normal);
        msg_n: int64 <- 64;
        msg: buf(LM, normal, uint8, msg_n) <- alloc_buf(rm, msg_n);
        _: atom <- out_to_msg(out_n, (ro, out), 64, msg_n, (rm, msg), 64);
        _: atom <- mix_hash_msg(hs_p, msg_n, (rm, msg));
        _: atom <- out_to_hs(out_n, (ro, out), 128, hs_p, {K}, 32);
        _: atom <- write_buf_be64(hs, {N}, 0);
        _: atom <- write_buf(hs, {HAS_KEY}, 1);
        _: atom <- zeroize(ro, out);
        _: atom <- zeroize(rm, msg)
    produces
        pure :pqc_done
    end
}}

// The working buffers of AES-256-GCM, started with the handshake's key k, the nonce of its counter n (four
// zero bytes, then n, big-endian) and h as the additional data. The counter then goes up by one.
fn cipher_ready({HS}, cx_p: (region(LC, normal), buf(LC, normal, uint8, 288)), gx_p: (region(LC, normal), buf(LC, normal, uint64, 10))) -> atom {{
    sequence proc[mem(normal)]
        (_: region(LH, normal), hs: buf(LH, normal, uint8, {HS_N})) <- hs_p;
        LK: lifetime <- fresh_lifetime();
        rk: region(LK, normal) <- alloc_region(normal);
        key: buf(LK, normal, uint8, 32) <- alloc_buf(rk, 32);
        _: atom <- hs_to_b32(hs_p, {K}, (rk, key), 32);
        LN: lifetime <- fresh_lifetime();
        rn: region(LN, normal) <- alloc_region(normal);
        nonce: buf(LN, normal, uint8, 12) <- alloc_buf(rn, 12);
        _: atom <- zeroize(rn, nonce);
        n: uint64 <- read_buf_be64(hs, {N});
        _: atom <- write_buf_be64(nonce, 4, n);
        LA: lifetime <- fresh_lifetime();
        ra: region(LA, normal) <- alloc_region(normal);
        aad_n: int64 <- 64;
        aad: buf(LA, normal, uint8, aad_n) <- alloc_buf(ra, aad_n);
        _: atom <- hs_to_aad(hs_p, {H}, aad_n, (ra, aad), 64);
        _: atom <- gcm_start(cx_p, gx_p, (rk, key), (rn, nonce));
        _: atom <- gcm_aad(cx_p, gx_p, aad_n, (ra, aad));
        _: atom <- write_buf_be64(hs, {N}, n + 1);
        _: atom <- zeroize(rk, key)
    produces
        pure :pqc_done
    end
}}

fn has_key({HS}) -> boolean {{
    byte_of(hs_p, {HAS_KEY}) == 1
}}

// The length on the wire of n bytes that go through EncryptAndHash: 16 more once there is a key.
fn sealed_length({HS}, n: int64) -> int64 {{
    case has_key(hs_p) of {{
        true -> n + {TAG_N};
        false -> n
    }}
}}

// EncryptAndHash of the n bytes of the message at `at`, in place. With a key, the 16 bytes after them receive
// the tag. Returns the number of bytes now on the wire: n, or n + 16.
fn encrypt_and_hash({HS}, {WIRE}, at: int64, n: int64) -> int64 {{
    case has_key(hs_p) of {{
        true -> sealed_and_hashed(hs_p, wire_n, wire_p, at, n);
        false -> hashed(hs_p, wire_n, wire_p, at, n)
    }}
}}

fn hashed({HS}, {WIRE}, at: int64, n: int64) -> int64 {{
    sequence
        _: atom <- mix_hash_wire(hs_p, wire_n, wire_p, at, n)
    produces
        pure n
    end
}}

fn sealed_and_hashed({HS}, {WIRE}, at: int64, n: int64) -> int64 {{
    sequence proc[mem(normal)]
        LM: lifetime <- fresh_lifetime();
        rm: region(LM, normal) <- alloc_region(normal);
        msg_n: int64 <- n;
        msg: buf(LM, normal, uint8, msg_n) <- alloc_buf(rm, msg_n);
        _: atom <- wire_to_msg(wire_n, wire_p, at, msg_n, (rm, msg), n);
        LT: lifetime <- fresh_lifetime();
        rt: region(LT, normal) <- alloc_region(normal);
        tag: buf(LT, normal, uint8, 16) <- alloc_buf(rt, 16);
        LC: lifetime <- fresh_lifetime();
        rc: region(LC, normal) <- alloc_region(normal);
        cx: buf(LC, normal, uint8, 288) <- alloc_buf(rc, 288);
        gx: buf(LC, normal, uint64, 10) <- alloc_buf(rc, 10);
        _: atom <- cipher_ready(hs_p, (rc, cx), (rc, gx));
        _: atom <- gcm_seal((rc, cx), (rc, gx), msg_n, (rm, msg), (rt, tag));
        _: atom <- gcm_wipe((rc, cx), (rc, gx));
        _: atom <- msg_to_wire(msg_n, (rm, msg), wire_n, wire_p, at, n);
        _: atom <- b16_to_wire((rt, tag), wire_n, wire_p, at + n, 16);
        _: atom <- mix_hash_wire(hs_p, wire_n, wire_p, at, n + {TAG_N})
    produces
        pure n + {TAG_N}
    end
}}

// DecryptAndHash of the n bytes of the message at `at`, in place. With a key, the last 16 of them are the tag,
// and the n - 16 before it are decrypted only if the tag is right. h takes in the bytes as they arrived.
fn decrypt_and_hash({HS}, {WIRE}, at: int64, n: int64) -> atom {{
    case has_key(hs_p) of {{
        true -> opened_and_hashed(hs_p, wire_n, wire_p, at, n);
        false -> mix_hash_wire(hs_p, wire_n, wire_p, at, n)
    }}
}}

fn opened_and_hashed({HS}, {WIRE}, at: int64, n: int64) -> atom {{
    sequence proc[mem(normal)]
        LM: lifetime <- fresh_lifetime();
        rm: region(LM, normal) <- alloc_region(normal);
        msg_n: int64 <- n - {TAG_N};
        msg: buf(LM, normal, uint8, msg_n) <- alloc_buf(rm, msg_n);
        _: atom <- wire_to_msg(wire_n, wire_p, at, msg_n, (rm, msg), msg_n);
        LT: lifetime <- fresh_lifetime();
        rt: region(LT, normal) <- alloc_region(normal);
        tag: buf(LT, normal, uint8, 16) <- alloc_buf(rt, 16);
        _: atom <- wire_to_b16(wire_n, wire_p, at + msg_n, (rt, tag), 16);
        LC: lifetime <- fresh_lifetime();
        rc: region(LC, normal) <- alloc_region(normal);
        cx: buf(LC, normal, uint8, 288) <- alloc_buf(rc, 288);
        gx: buf(LC, normal, uint64, 10) <- alloc_buf(rc, 10);
        _: atom <- cipher_ready(hs_p, (rc, cx), (rc, gx));
        answer: atom <- gcm_open((rc, cx), (rc, gx), msg_n, (rm, msg), (rt, tag));
        _: atom <- gcm_wipe((rc, cx), (rc, gx));
        result: atom <- opened(answer, hs_p, wire_n, wire_p, at, n);
        _: atom <- plaintext_back(result, msg_n, (rm, msg), wire_n, wire_p, at);
        _: atom <- zeroize(rm, msg)
    produces
        pure result
    end
}}

// After the tag is found right, h takes in the n bytes that arrived, which are still in the message.
fn opened(answer: atom, {HS}, {WIRE}, at: int64, n: int64) -> atom {{
    case answer == :pqc_done of {{
        true -> mix_hash_wire(hs_p, wire_n, wire_p, at, n);
        false -> :pqc_gcm_tag_mismatch
    }}
}}

fn plaintext_back(result: atom, {MSG}, {WIRE}, at: int64) -> atom {{
    case result == :pqc_done of {{
        true -> msg_to_wire(msg_n, msg_p, wire_n, wire_p, at, msg_n);
        false -> :pqc_done
    }}
}}

// --- the tokens ----------------------------------------------------------------------------------------------------

// The offset in the coins of the 32 bytes for a long-term encapsulation: the first encapsulation of message 1
// (at 0 in the message), the second of message 2.
fn skem_coins(at: int64) -> int64 {{
    case at == 0 of {{
        true -> 0;
        false -> 32
    }}
}}

// skem, written at `at`: encapsulates to the peer's long-term key; EncryptAndHash(ciphertext);
// MixKeyAndHash(shared secret). When the key is refused there is no ciphertext and no secret; the steps still
// run, on cleared buffers, and the answer makes the caller end the handshake and clear the message.
fn skem_write({HS}, {COINS}, {WIRE}, at: int64) -> atom {{
    sequence proc[mem(normal)]
        LE: lifetime <- fresh_lifetime();
        re: region(LE, normal) <- alloc_region(normal);
        ek: buf(LE, normal, uint8, 1568) <- alloc_buf(re, 1568);
        _: atom <- hs_to_b1568(hs_p, {RS}, (re, ek), 1568);
        LM: lifetime <- fresh_lifetime();
        rm: region(LM, normal) <- alloc_region(normal);
        m: buf(LM, normal, uint8, 32) <- alloc_buf(rm, 32);
        _: atom <- coins_to_b32(coins_p, skem_coins(at), (rm, m), 32);
        LX: lifetime <- fresh_lifetime();
        rx: region(LX, normal) <- alloc_region(normal);
        ct: buf(LX, normal, uint8, 1568) <- alloc_buf(rx, 1568);
        _: atom <- zeroize(rx, ct);
        LS: lifetime <- fresh_lifetime();
        rs: region(LS, normal) <- alloc_region(normal);
        ss: buf(LS, normal, uint8, 32) <- alloc_buf(rs, 32);
        _: atom <- zeroize(rs, ss);
        answer: atom <- kem_encaps((re, ek), (rm, m), (rx, ct), (rs, ss));
        _: atom <- b1568_to_wire((rx, ct), wire_n, wire_p, at, 1568);
        _: int64 <- encrypt_and_hash(hs_p, wire_n, wire_p, at, 1568);
        _: atom <- mix_key_and_hash(hs_p, (rs, ss));
        _: atom <- zeroize(rm, m);
        _: atom <- zeroize(rs, ss)
    produces
        pure answer
    end
}}

// skem, read at `at`: DecryptAndHash(ciphertext); decapsulate with this side's long-term key;
// MixKeyAndHash(shared secret).
fn skem_read({HS}, {WIRE}, at: int64) -> atom {{
    answer: atom <- decrypt_and_hash(hs_p, wire_n, wire_p, at, sealed_length(hs_p, 1568));
    case answer == :pqc_done of {{
        true -> skem_decapsulated(hs_p, wire_n, wire_p, at);
        false -> answer
    }}
}}

fn skem_decapsulated({HS}, {WIRE}, at: int64) -> atom {{
    sequence proc[mem(normal)]
        LX: lifetime <- fresh_lifetime();
        rx: region(LX, normal) <- alloc_region(normal);
        ct: buf(LX, normal, uint8, 1568) <- alloc_buf(rx, 1568);
        _: atom <- wire_to_b1568(wire_n, wire_p, at, (rx, ct), 1568);
        LK: lifetime <- fresh_lifetime();
        rk: region(LK, normal) <- alloc_region(normal);
        dk: buf(LK, normal, uint8, 3168) <- alloc_buf(rk, 3168);
        _: atom <- hs_to_b3168(hs_p, {SDK}, (rk, dk), 3168);
        LS: lifetime <- fresh_lifetime();
        rs: region(LS, normal) <- alloc_region(normal);
        ss: buf(LS, normal, uint8, 32) <- alloc_buf(rs, 32);
        _: atom <- zeroize(rs, ss);
        answer: atom <- kem_decaps((rk, dk), (rx, ct), (rs, ss));
        _: atom <- mix_key_and_hash(hs_p, (rs, ss));
        _: atom <- zeroize(rk, dk);
        _: atom <- zeroize(rs, ss)
    produces
        pure answer
    end
}}

// e, written after the first ciphertext of message 1: a new key pair from coins 32 .. 95; the encapsulation
// key goes out in the clear; MixHash(key). The decapsulation key stays in hs until read_2.
fn e_write({HS}, {COINS}, {WIRE}) -> atom {{
    sequence proc[mem(normal)]
        LS: lifetime <- fresh_lifetime();
        rs: region(LS, normal) <- alloc_region(normal);
        seed: buf(LS, normal, uint8, 64) <- alloc_buf(rs, 64);
        _: atom <- coins_to_b64(coins_p, 32, (rs, seed), 64);
        LE: lifetime <- fresh_lifetime();
        re: region(LE, normal) <- alloc_region(normal);
        ek: buf(LE, normal, uint8, 1568) <- alloc_buf(re, 1568);
        LK: lifetime <- fresh_lifetime();
        rk: region(LK, normal) <- alloc_region(normal);
        dk: buf(LK, normal, uint8, 3168) <- alloc_buf(rk, 3168);
        _: atom <- kem_keygen((rs, seed), (re, ek), (rk, dk));
        _: atom <- b3168_to_hs((rk, dk), hs_p, {EPH}, 3168);
        _: atom <- b1568_to_wire((re, ek), wire_n, wire_p, {CT_N}, 1568);
        _: atom <- mix_hash_wire(hs_p, wire_n, wire_p, {CT_N}, 1568);
        _: atom <- zeroize(rs, seed);
        _: atom <- zeroize(rk, dk)
    produces
        pure :pqc_done
    end
}}

// s, written in message 1 of pqIK: EncryptAndHash(this side's long-term encapsulation key). Returns the
// offset of the payload.
fn s_write({HS}, {WIRE}) -> int64 {{
    case byte_of(hs_p, {PATTERN}) == 2 of {{
        true -> s_written(hs_p, wire_n, wire_p);
        false -> {PAY_1_KK}
    }}
}}

fn s_written({HS}, {WIRE}) -> int64 {{
    sequence
        _: atom <- hs_to_wire(hs_p, {SEK}, wire_n, wire_p, {PAY_1_KK}, 1568);
        used: int64 <- encrypt_and_hash(hs_p, wire_n, wire_p, {PAY_1_KK}, 1568)
    produces
        pure {PAY_1_KK} + used
    end
}}

// ekem, written at the start of message 2: encapsulates to the initiator's ephemeral key with coins 0 .. 31;
// the ciphertext goes out in the clear; MixHash(ciphertext); MixKey(shared secret).
fn ekem_write({HS}, {COINS}, {WIRE}) -> atom {{
    sequence proc[mem(normal)]
        LE: lifetime <- fresh_lifetime();
        re: region(LE, normal) <- alloc_region(normal);
        ek: buf(LE, normal, uint8, 1568) <- alloc_buf(re, 1568);
        _: atom <- hs_to_b1568(hs_p, {EPH}, (re, ek), 1568);
        LM: lifetime <- fresh_lifetime();
        rm: region(LM, normal) <- alloc_region(normal);
        m: buf(LM, normal, uint8, 32) <- alloc_buf(rm, 32);
        _: atom <- coins_to_b32(coins_p, 0, (rm, m), 32);
        LX: lifetime <- fresh_lifetime();
        rx: region(LX, normal) <- alloc_region(normal);
        ct: buf(LX, normal, uint8, 1568) <- alloc_buf(rx, 1568);
        _: atom <- zeroize(rx, ct);
        LS: lifetime <- fresh_lifetime();
        rs: region(LS, normal) <- alloc_region(normal);
        ss: buf(LS, normal, uint8, 32) <- alloc_buf(rs, 32);
        _: atom <- zeroize(rs, ss);
        answer: atom <- kem_encaps((re, ek), (rm, m), (rx, ct), (rs, ss));
        _: atom <- b1568_to_wire((rx, ct), wire_n, wire_p, 0, 1568);
        _: atom <- mix_hash_wire(hs_p, wire_n, wire_p, 0, 1568);
        _: atom <- mix_key(hs_p, (rs, ss));
        _: atom <- zeroize(rm, m);
        _: atom <- zeroize(rs, ss)
    produces
        pure answer
    end
}}

// ekem, read at the start of message 2: MixHash(ciphertext); decapsulate with the ephemeral key;
// MixKey(shared secret).
fn ekem_read({HS}, {WIRE}) -> atom {{
    sequence proc[mem(normal)]
        _: atom <- mix_hash_wire(hs_p, wire_n, wire_p, 0, 1568);
        LX: lifetime <- fresh_lifetime();
        rx: region(LX, normal) <- alloc_region(normal);
        ct: buf(LX, normal, uint8, 1568) <- alloc_buf(rx, 1568);
        _: atom <- wire_to_b1568(wire_n, wire_p, 0, (rx, ct), 1568);
        LK: lifetime <- fresh_lifetime();
        rk: region(LK, normal) <- alloc_region(normal);
        dk: buf(LK, normal, uint8, 3168) <- alloc_buf(rk, 3168);
        _: atom <- hs_to_b3168(hs_p, {EPH}, (rk, dk), 3168);
        LS: lifetime <- fresh_lifetime();
        rs: region(LS, normal) <- alloc_region(normal);
        ss: buf(LS, normal, uint8, 32) <- alloc_buf(rs, 32);
        _: atom <- zeroize(rs, ss);
        answer: atom <- kem_decaps((rk, dk), (rx, ct), (rs, ss));
        _: atom <- mix_key(hs_p, (rs, ss));
        _: atom <- zeroize(rk, dk);
        _: atom <- zeroize(rs, ss)
    produces
        pure answer
    end
}}

// --- starting a handshake ------------------------------------------------------------------------------------------

// Puts this side's long-term decapsulation key and its SEEC key into hs, which the caller has cleared.
fn set_identity({HS}, dk_p: (region(LK, normal), buf(LK, normal, uint8, 3168)), seec_p: (region(LK, normal), buf(LK, normal, uint8, 32))) -> atom {{
    sequence
        _: atom <- b3168_to_hs(dk_p, hs_p, {SDK}, 3168);
        _: atom <- b32_to_hs(seec_p, hs_p, {SEEC}, 32)
    produces
        pure :pqc_done
    end
}}

// Puts the peer's long-term encapsulation key into hs.
fn set_peer({HS}, ek_p: (region(LE, normal), buf(LE, normal, uint8, 1568))) -> atom {{
    b1568_to_hs(ek_p, hs_p, {RS}, 1568)
}}

// Copies the peer's long-term encapsulation key out of hs: for the responder of pqIK, after read_1, the key
// that message 1 carried.
fn peer_static({HS}, ek_p: (region(LE, normal), buf(LE, normal, uint8, 1568))) -> atom {{
    hs_to_b1568(hs_p, {RS}, ek_p, 1568)
}}

fn pattern_number(pattern: :pqc_noise_pqkk | :pqc_noise_pqik) -> int64 {{
    case pattern of {{
        :pqc_noise_pqkk -> 1;
        :pqc_noise_pqik -> 2
    }}
}}

fn role_number(role: :pqc_noise_initiator | :pqc_noise_responder) -> int64 {{
    case role of {{
        :pqc_noise_initiator -> 1;
        :pqc_noise_responder -> 2
    }}
}}

// Writes the protocol name into h. It is 34 bytes, less than a hash, so h is the name followed by zeros
// (Noise section 5.2), and the two names differ in one letter.
fn write_name({HS}, i: int64) -> atom {{
    case i >= {len(NAME)} of {{
        true -> :pqc_done;
        false -> write_name(hs_p, i + write_name_1(hs_p, i))
    }}
}}

fn write_name_1({HS}, i: int64) -> int64 {{
    sequence proc[mem(normal), transport]
        (_: region(LH, normal), hs: buf(LH, normal, uint8, {HS_N})) <- hs_p;
        _: atom <- write_buf(hs, i, pqc_numbers@u8_of(byte_at("{NAME}", i)))
    produces
        pure 1
    end
}}

// The letter that differs: K (75) in pqKK, I (73) in pqIK.
fn name_letter(pattern: int64) -> int64 {{
    case pattern == 2 of {{
        true -> 73;
        false -> 75
    }}
}}

// Starts a handshake in hs, which holds this side's keys (set_identity) and, when the pattern has the peer's
// key known in advance, that key (set_peer). msg is the prologue: bytes both sides must agree on, which may be
// none. h and ck start as the protocol name; then MixHash(prologue); then MixHash of each key known in
// advance, the initiator's first (Noise section 5.3).
fn begin({HS}, pattern: :pqc_noise_pqkk | :pqc_noise_pqik, role: :pqc_noise_initiator | :pqc_noise_responder, {MSG}) -> atom {{
    sequence
        _: atom <- forget(hs_p, 0, {SDK});
        _: atom <- forget(hs_p, {EPH}, 3168);
        _: atom <- write_name(hs_p, 0);
        _: atom <- set_byte(hs_p, 8, name_letter(pattern_number(pattern)));
        _: atom <- hs_to_hs_ck(hs_p, 64);
        _: atom <- set_byte(hs_p, {PATTERN}, pattern_number(pattern));
        _: atom <- set_byte(hs_p, {ROLE}, role_number(role));
        _: atom <- set_byte(hs_p, {STAGE}, role_number(role));
        _: atom <- mix_hash_msg(hs_p, msg_n, msg_p);
        _: atom <- pre_messages(hs_p, pattern_number(pattern), role_number(role))
    produces
        pure :pqc_done
    end
}}

// ck = h, at the start.
fn hs_to_hs_ck({HS}, n: int64) -> atom {{
    case n <= 0 of {{
        true -> :pqc_done;
        false -> hs_to_hs_ck(hs_p, n - hs_to_hs_ck_1(hs_p, n - 1))
    }}
}}

fn hs_to_hs_ck_1({HS}, i: int64) -> int64 {{
    sequence proc[mem(normal)]
        (_: region(LH, normal), hs: buf(LH, normal, uint8, {HS_N})) <- hs_p;
        v: uint8 <- read_buf(hs, {H} + i);
        _: atom <- write_buf(hs, {CK} + i, v)
    produces
        pure 1
    end
}}

fn pre_messages({HS}, pattern: int64, role: int64) -> atom {{
    case pattern == 1 of {{
        true -> pre_messages_kk(hs_p, role);
        false -> pre_messages_ik(hs_p, role)
    }}
}}

// pqKK:  -> s, then <- s.
fn pre_messages_kk({HS}, role: int64) -> atom {{
    case role == 1 of {{
        true -> mixed_twice(hs_p, {SEK}, {RS});
        false -> mixed_twice(hs_p, {RS}, {SEK})
    }}
}}

fn mixed_twice({HS}, first: int64, second: int64) -> atom {{
    sequence
        _: atom <- mix_hash_hs(hs_p, first, 1568);
        _: atom <- mix_hash_hs(hs_p, second, 1568)
    produces
        pure :pqc_done
    end
}}

// pqIK:  <- s only.
fn pre_messages_ik({HS}, role: int64) -> atom {{
    case role == 1 of {{
        true -> mix_hash_hs(hs_p, {RS}, 1568);
        false -> mix_hash_hs(hs_p, {SEK}, 1568)
    }}
}}

// The offset of the payload in message 1: {PAY_1_KK} in pqKK, {PAY_1_IK} in pqIK.
fn payload_at_1({HS}) -> int64 {{
    case byte_of(hs_p, {PATTERN}) == 2 of {{
        true -> {PAY_1_IK};
        false -> {PAY_1_KK}
    }}
}}

// The offset of the payload in message 2.
fn payload_at_2() -> int64 {{
    {PAY_2}
}}

// --- SEEC ----------------------------------------------------------------------------------------------------------

// Replaces the 96 random bytes in coins with their encryption under the SEEC key in hs, AES-256 on each of the
// six blocks: the coins.
fn seec_coins({HS}, {COINS}) -> atom {{
    sequence proc[mem(normal)]
        LK: lifetime <- fresh_lifetime();
        rk: region(LK, normal) <- alloc_region(normal);
        key: buf(LK, normal, uint8, 32) <- alloc_buf(rk, 32);
        _: atom <- hs_to_b32(hs_p, {SEEC}, (rk, key), 32);
        LC: lifetime <- fresh_lifetime();
        rc: region(LC, normal) <- alloc_region(normal);
        cx: buf(LC, normal, uint8, 288) <- alloc_buf(rc, 288);
        _: atom <- aes_key((rc, cx), (rk, key));
        LB: lifetime <- fresh_lifetime();
        rb: region(LB, normal) <- alloc_region(normal);
        block: buf(LB, normal, uint8, 16) <- alloc_buf(rb, 16);
        _: atom <- seec_blocks((rc, cx), coins_p, (rb, block), 0);
        _: atom <- aes_wipe((rc, cx));
        _: atom <- zeroize(rk, key);
        _: atom <- zeroize(rb, block)
    produces
        pure :pqc_done
    end
}}

fn seec_blocks(cx_p: (region(LC, normal), buf(LC, normal, uint8, 288)), {COINS}, block_p: (region(LB, normal), buf(LB, normal, uint8, 16)), at: int64) -> atom {{
    case at >= 96 of {{
        true -> :pqc_done;
        false -> seec_blocks(cx_p, coins_p, block_p, at + seec_block(cx_p, coins_p, block_p, at))
    }}
}}

fn seec_block(cx_p: (region(LC, normal), buf(LC, normal, uint8, 288)), {COINS}, block_p: (region(LB, normal), buf(LB, normal, uint8, 16)), at: int64) -> int64 {{
    sequence
        _: atom <- coins_to_b16(coins_p, at, block_p, 16);
        _: atom <- aes_block(cx_p, block_p);
        _: atom <- b16_to_coins(block_p, coins_p, at, 16)
    produces
        pure 16
    end
}}

// --- the messages --------------------------------------------------------------------------------------------------

// What every message function does last. When the step is done, the handshake moves to its next step. When
// it is not, the handshake is over: hs and the message are cleared.
fn concluded(answer: atom, {HS}, next: int64, {WIRE}) -> atom {{
    case answer == :pqc_done of {{
        true -> set_byte(hs_p, {STAGE}, next);
        false -> ended(hs_p, wire_n, wire_p)
    }}
}}

fn ended({HS}, {WIRE}) -> atom {{
    sequence proc[mem(normal)]
        (rh: region(LH, normal), hs: buf(LH, normal, uint8, {HS_N})) <- hs_p;
        (rw: region(LW, normal), wire: buf(LW, normal, uint8, wire_n)) <- wire_p;
        _: atom <- zeroize(rh, hs);
        _: atom <- zeroize(rw, wire)
    produces
        pure :pqc_done
    end
}}

// Whether a message function may run: the handshake is at `stage` and the message has a length the step can have.
fn admitted({HS}, stage: int64, wire_n: int64, least: int64) -> atom {{
    case byte_of(hs_p, {STAGE}) == stage of {{
        false -> :pqc_noise_out_of_turn;
        true -> case wire_n > {MAX_MESSAGE} of {{
            true -> :pqc_noise_message_too_long;
            false -> case wire_n < least of {{
                true -> :pqc_noise_bad_message_length;
                false -> :pqc_done
            }}
        }}
    }}
}}

fn write_answer(answer: atom) -> {WRITE_ANSWER} {{
    case answer of {{
        :pqc_done -> :pqc_done;
        :pqc_noise_bad_message_length -> :pqc_noise_bad_message_length;
        :pqc_noise_message_too_long -> :pqc_noise_message_too_long;
        :pqc_mlkem_bad_encapsulation_key -> :pqc_mlkem_bad_encapsulation_key;
        _: atom -> :pqc_noise_out_of_turn
    }}
}}

fn read_answer(answer: atom) -> {READ_ANSWER} {{
    case answer of {{
        :pqc_done -> :pqc_done;
        :pqc_noise_bad_message_length -> :pqc_noise_bad_message_length;
        :pqc_noise_message_too_long -> :pqc_noise_message_too_long;
        :pqc_gcm_tag_mismatch -> :pqc_gcm_tag_mismatch;
        :pqc_mlkem_bad_decapsulation_key -> :pqc_mlkem_bad_decapsulation_key;
        _: atom -> :pqc_noise_out_of_turn
    }}
}}

// Message 1, written by the initiator, with random bytes from the system passed through SEEC.
//   pqKK: skem, e, payload          pqIK: skem, e, s, payload
fn write_1({HS}, {WIRE}) -> {WRITE_ANSWER} {{
    sequence proc[mem(normal), entropy]
        LD: lifetime <- fresh_lifetime();
        rd: region(LD, normal) <- alloc_region(normal);
        coins: buf(LD, normal, uint8, 96) <- alloc_buf(rd, 96);
        _: atom <- random_bytes(rd, coins, 96);
        _: atom <- seec_coins(hs_p, (rd, coins));
        answer: {WRITE_ANSWER} <- write_1_with_coins(hs_p, (rd, coins), wire_n, wire_p);
        _: atom <- zeroize(rd, coins)
    produces
        pure answer
    end
}}

// Message 1 with the coins given. For known-answer tests only: see the header.
fn write_1_with_coins({HS}, {COINS}, {WIRE}) -> {WRITE_ANSWER} {{
    admission: atom <- admitted(hs_p, 1, wire_n, payload_at_1(hs_p) + {TAG_N});
    case admission == :pqc_done of {{
        true -> write_answer(written_1(hs_p, coins_p, wire_n, wire_p));
        false -> write_answer(admission)
    }}
}}

fn written_1({HS}, {COINS}, {WIRE}) -> atom {{
    sequence
        answer: atom <- skem_write(hs_p, coins_p, wire_n, wire_p, 0);
        _: atom <- e_write(hs_p, coins_p, wire_n, wire_p);
        at: int64 <- s_write(hs_p, wire_n, wire_p);
        _: int64 <- encrypt_and_hash(hs_p, wire_n, wire_p, at, (wire_n - at) - {TAG_N});
        _: atom <- forget(hs_p, {SEEC}, 32);
        _: atom <- concluded(answer, hs_p, 4, wire_n, wire_p)
    produces
        pure answer
    end
}}

// Message 1, read by the responder. On :pqc_done the payload is at payload_at_1((rh, hs)), decrypted, and in
// pqIK peer_static gives the initiator's long-term key. Nothing in this message is authenticated yet.
fn read_1({HS}, {WIRE}) -> {READ_ANSWER} {{
    admission: atom <- admitted(hs_p, 2, wire_n, payload_at_1(hs_p) + {TAG_N});
    case admission == :pqc_done of {{
        true -> read_answer(was_read_1(hs_p, wire_n, wire_p));
        false -> read_answer(admission)
    }}
}}

fn was_read_1({HS}, {WIRE}) -> atom {{
    sequence
        answer: atom <- tokens_1(hs_p, wire_n, wire_p);
        _: atom <- concluded(answer, hs_p, 3, wire_n, wire_p);
        _: atom <- forget(hs_p, {SDK}, 3168)
    produces
        pure answer
    end
}}

fn tokens_1({HS}, {WIRE}) -> atom {{
    answer: atom <- skem_read(hs_p, wire_n, wire_p, 0);
    case answer == :pqc_done of {{
        true -> tokens_1_e(hs_p, wire_n, wire_p);
        false -> answer
    }}
}}

// e: the initiator's ephemeral key, kept for message 2; MixHash(key).
fn tokens_1_e({HS}, {WIRE}) -> atom {{
    sequence
        _: atom <- wire_to_hs(wire_n, wire_p, {CT_N}, hs_p, {EPH}, 1568);
        _: atom <- mix_hash_wire(hs_p, wire_n, wire_p, {CT_N}, 1568)
    produces
        pure tokens_1_s(hs_p, wire_n, wire_p)
    end
}}

fn tokens_1_s({HS}, {WIRE}) -> atom {{
    case byte_of(hs_p, {PATTERN}) == 2 of {{
        true -> tokens_1_s_ik(hs_p, wire_n, wire_p);
        false -> decrypt_and_hash(hs_p, wire_n, wire_p, {PAY_1_KK}, wire_n - {PAY_1_KK})
    }}
}}

// s, in pqIK: DecryptAndHash gives the initiator's long-term key, which is kept as the peer's.
fn tokens_1_s_ik({HS}, {WIRE}) -> atom {{
    answer: atom <- decrypt_and_hash(hs_p, wire_n, wire_p, {PAY_1_KK}, {EK_N + TAG_N});
    case answer == :pqc_done of {{
        true -> tokens_1_payload_ik(hs_p, wire_n, wire_p);
        false -> answer
    }}
}}

fn tokens_1_payload_ik({HS}, {WIRE}) -> atom {{
    sequence
        _: atom <- wire_to_hs(wire_n, wire_p, {PAY_1_KK}, hs_p, {RS}, 1568)
    produces
        pure decrypt_and_hash(hs_p, wire_n, wire_p, {PAY_1_IK}, wire_n - {PAY_1_IK})
    end
}}

// Message 2, written by the responder, with random bytes from the system passed through SEEC.
//   ekem, skem, payload
fn write_2({HS}, {WIRE}) -> {WRITE_ANSWER} {{
    sequence proc[mem(normal), entropy]
        LD: lifetime <- fresh_lifetime();
        rd: region(LD, normal) <- alloc_region(normal);
        coins: buf(LD, normal, uint8, 96) <- alloc_buf(rd, 96);
        _: atom <- random_bytes(rd, coins, 96);
        _: atom <- seec_coins(hs_p, (rd, coins));
        answer: {WRITE_ANSWER} <- write_2_with_coins(hs_p, (rd, coins), wire_n, wire_p);
        _: atom <- zeroize(rd, coins)
    produces
        pure answer
    end
}}

// Message 2 with the coins given. For known-answer tests only: see the header.
fn write_2_with_coins({HS}, {COINS}, {WIRE}) -> {WRITE_ANSWER} {{
    admission: atom <- admitted(hs_p, 3, wire_n, {PAY_2 + TAG_N});
    case admission == :pqc_done of {{
        true -> write_answer(written_2(hs_p, coins_p, wire_n, wire_p));
        false -> write_answer(admission)
    }}
}}

fn written_2({HS}, {COINS}, {WIRE}) -> atom {{
    sequence
        first: atom <- ekem_write(hs_p, coins_p, wire_n, wire_p);
        second: atom <- skem_write(hs_p, coins_p, wire_n, wire_p, {CT_N});
        _: int64 <- encrypt_and_hash(hs_p, wire_n, wire_p, {PAY_2}, (wire_n - {PAY_2}) - {TAG_N});
        answer: atom <- first_failure(first, second);
        _: atom <- concluded(answer, hs_p, 5, wire_n, wire_p);
        _: atom <- forget(hs_p, {SDK}, {HS_N - SDK})
    produces
        pure answer
    end
}}

fn first_failure(first: atom, second: atom) -> atom {{
    case first == :pqc_done of {{
        true -> second;
        false -> first
    }}
}}

// Message 2, read by the initiator. On :pqc_done the payload is at payload_at_2(), decrypted, and the
// responder is authenticated: it holds the long-term key this side began with.
fn read_2({HS}, {WIRE}) -> {READ_ANSWER} {{
    admission: atom <- admitted(hs_p, 4, wire_n, {PAY_2 + TAG_N});
    case admission == :pqc_done of {{
        true -> read_answer(was_read_2(hs_p, wire_n, wire_p));
        false -> read_answer(admission)
    }}
}}

fn was_read_2({HS}, {WIRE}) -> atom {{
    sequence
        answer: atom <- tokens_2(hs_p, wire_n, wire_p);
        _: atom <- concluded(answer, hs_p, 5, wire_n, wire_p);
        _: atom <- forget(hs_p, {SDK}, {HS_N - SDK})
    produces
        pure answer
    end
}}

fn tokens_2({HS}, {WIRE}) -> atom {{
    answer: atom <- ekem_read(hs_p, wire_n, wire_p);
    case answer == :pqc_done of {{
        true -> tokens_2_skem(hs_p, wire_n, wire_p);
        false -> answer
    }}
}}

fn tokens_2_skem({HS}, {WIRE}) -> atom {{
    answer: atom <- skem_read(hs_p, wire_n, wire_p, {CT_N});
    case answer == :pqc_done of {{
        true -> decrypt_and_hash(hs_p, wire_n, wire_p, {PAY_2}, wire_n - {PAY_2});
        false -> answer
    }}
}}

// --- the session ---------------------------------------------------------------------------------------------------

// Split (Noise section 5.2): two keys from HKDF(ck, nothing, 2), the first for what the initiator sends, the
// second for what the responder sends, each with a counter of 0. Writes the session into cs and clears hs.
fn split({HS}, {CSP}) -> :pqc_done | :pqc_noise_out_of_turn {{
    case byte_of(hs_p, {STAGE}) == 5 of {{
        true -> was_split(hs_p, cs_p, byte_of(hs_p, {ROLE}));
        false -> :pqc_noise_out_of_turn
    }}
}}

fn was_split({HS}, {CSP}, role: int64) -> :pqc_done | :pqc_noise_out_of_turn {{
    sequence proc[mem(normal)]
        (rh: region(LH, normal), hs: buf(LH, normal, uint8, {HS_N})) <- hs_p;
        (rz: region(LZ, normal), cs: buf(LZ, normal, uint8, {CS_N})) <- cs_p;
        LS: lifetime <- fresh_lifetime();
        rs: region(LS, normal) <- alloc_region(normal);
        none: buf(LS, normal, uint8, 32) <- alloc_buf(rs, 32);
        LO: lifetime <- fresh_lifetime();
        ro: region(LO, normal) <- alloc_region(normal);
        out_n: int64 <- 128;
        out: buf(LO, normal, uint8, out_n) <- alloc_buf(ro, out_n);
        _: atom <- kdf(hs_p, (rs, none), 0, out_n, (ro, out));
        _: atom <- zeroize(rz, cs);
        _: atom <- out_to_cs(out_n, (ro, out), sending_half(role), cs_p, {C_SEND_K}, 32);
        _: atom <- out_to_cs(out_n, (ro, out), 64 - sending_half(role), cs_p, {C_RECV_K}, 32);
        _: atom <- hs_to_cs(hs_p, {H}, cs_p, {C_HASH}, 64);
        _: atom <- write_buf(cs, {C_ROLE}, pqc_numbers@u8_of(role));
        _: atom <- write_buf(cs, {C_AUTH}, pqc_numbers@u8_of(2 - role));
        _: atom <- zeroize(ro, out);
        _: atom <- zeroize(rh, hs)
    produces
        pure :pqc_done
    end
}}

// Where the key this side sends with lies in the output of Split: the first half for the initiator.
fn sending_half(role: int64) -> int64 {{
    case role == 1 of {{
        true -> 0;
        false -> 64
    }}
}}

// The working buffers of AES-256-GCM, started with the key at key_at in cs and the nonce of the counter after it.
fn session_cipher({CSP}, key_at: int64, cx_p: (region(LC, normal), buf(LC, normal, uint8, 288)), gx_p: (region(LC, normal), buf(LC, normal, uint64, 10))) -> atom {{
    sequence proc[mem(normal)]
        (_: region(LZ, normal), cs: buf(LZ, normal, uint8, {CS_N})) <- cs_p;
        LK: lifetime <- fresh_lifetime();
        rk: region(LK, normal) <- alloc_region(normal);
        key: buf(LK, normal, uint8, 32) <- alloc_buf(rk, 32);
        _: atom <- cs_to_b32(cs_p, key_at, (rk, key), 32);
        LN: lifetime <- fresh_lifetime();
        rn: region(LN, normal) <- alloc_region(normal);
        nonce: buf(LN, normal, uint8, 12) <- alloc_buf(rn, 12);
        _: atom <- zeroize(rn, nonce);
        n: uint64 <- read_buf_be64(cs, key_at + 32);
        _: atom <- write_buf_be64(nonce, 4, n);
        _: atom <- gcm_start(cx_p, gx_p, (rk, key), (rn, nonce));
        _: atom <- zeroize(rk, key)
    produces
        pure :pqc_done
    end
}}

fn counter_of({CSP}, key_at: int64) -> uint64 {{
    sequence proc[mem(normal)]
        (_: region(LZ, normal), cs: buf(LZ, normal, uint8, {CS_N})) <- cs_p;
        n: uint64 <- read_buf_be64(cs, key_at + 32)
    produces
        pure n
    end
}}

// Whether a transport message may be sealed or opened with the key at key_at: its counter is not the reserved
// value 2^64 - 1, and the message is no longer than a Noise message may be.
fn session_admitted({CSP}, key_at: int64, msg_n: int64) -> atom {{
    case counter_of(cs_p, key_at) == 18446744073709551615 of {{
        true -> :pqc_noise_session_used_up;
        false -> case msg_n > {MAX_MESSAGE - TAG_N} of {{
            true -> :pqc_noise_message_too_long;
            false -> :pqc_done
        }}
    }}
}}

// Seals a transport message: encrypts all of msg in place with this side's sending key and the nonce of its
// counter, writes the tag, and moves the counter on. There is no additional data.
fn seal({CSP}, {MSG}, tag_p: (region(LT, normal), buf(LT, normal, uint8, 16))) -> :pqc_done | :pqc_noise_session_used_up | :pqc_noise_message_too_long {{
    case session_admitted(cs_p, {C_SEND_K}, msg_n) of {{
        :pqc_done -> sealed(cs_p, msg_n, msg_p, tag_p);
        :pqc_noise_session_used_up -> :pqc_noise_session_used_up;
        _: atom -> :pqc_noise_message_too_long
    }}
}}

fn sealed({CSP}, {MSG}, tag_p: (region(LT, normal), buf(LT, normal, uint8, 16))) -> :pqc_done | :pqc_noise_session_used_up | :pqc_noise_message_too_long {{
    sequence proc[mem(normal)]
        (_: region(LZ, normal), cs: buf(LZ, normal, uint8, {CS_N})) <- cs_p;
        LC: lifetime <- fresh_lifetime();
        rc: region(LC, normal) <- alloc_region(normal);
        cx: buf(LC, normal, uint8, 288) <- alloc_buf(rc, 288);
        gx: buf(LC, normal, uint64, 10) <- alloc_buf(rc, 10);
        _: atom <- session_cipher(cs_p, {C_SEND_K}, (rc, cx), (rc, gx));
        _: atom <- gcm_seal((rc, cx), (rc, gx), msg_n, msg_p, tag_p);
        _: atom <- gcm_wipe((rc, cx), (rc, gx));
        n: uint64 <- read_buf_be64(cs, {C_SEND_N});
        _: atom <- write_buf_be64(cs, {C_SEND_N}, n + 1)
    produces
        pure :pqc_done
    end
}}

// Opens a transport message: checks the tag with this side's receiving key and the nonce of its counter, and
// only if it is right decrypts all of msg in place and moves the counter on. A responder's first message
// opened is what authenticates the initiator.
fn open({CSP}, {MSG}, tag_p: (region(LT, normal), buf(LT, normal, uint8, 16))) -> :pqc_done | :pqc_gcm_tag_mismatch | :pqc_noise_session_used_up | :pqc_noise_message_too_long {{
    case session_admitted(cs_p, {C_RECV_K}, msg_n) of {{
        :pqc_done -> opened_message(cs_p, msg_n, msg_p, tag_p);
        :pqc_noise_session_used_up -> :pqc_noise_session_used_up;
        _: atom -> :pqc_noise_message_too_long
    }}
}}

fn opened_message({CSP}, {MSG}, tag_p: (region(LT, normal), buf(LT, normal, uint8, 16))) -> :pqc_done | :pqc_gcm_tag_mismatch | :pqc_noise_session_used_up | :pqc_noise_message_too_long {{
    sequence proc[mem(normal)]
        LC: lifetime <- fresh_lifetime();
        rc: region(LC, normal) <- alloc_region(normal);
        cx: buf(LC, normal, uint8, 288) <- alloc_buf(rc, 288);
        gx: buf(LC, normal, uint64, 10) <- alloc_buf(rc, 10);
        _: atom <- session_cipher(cs_p, {C_RECV_K}, (rc, cx), (rc, gx));
        answer: atom <- gcm_open((rc, cx), (rc, gx), msg_n, msg_p, tag_p);
        _: atom <- gcm_wipe((rc, cx), (rc, gx))
    produces
        pure received(cs_p, answer)
    end
}}

fn received({CSP}, answer: atom) -> :pqc_done | :pqc_gcm_tag_mismatch | :pqc_noise_session_used_up | :pqc_noise_message_too_long {{
    case answer == :pqc_done of {{
        true -> counted(cs_p);
        false -> :pqc_gcm_tag_mismatch
    }}
}}

fn counted({CSP}) -> :pqc_done | :pqc_gcm_tag_mismatch | :pqc_noise_session_used_up | :pqc_noise_message_too_long {{
    sequence proc[mem(normal)]
        (_: region(LZ, normal), cs: buf(LZ, normal, uint8, {CS_N})) <- cs_p;
        n: uint64 <- read_buf_be64(cs, {C_RECV_N});
        _: atom <- write_buf_be64(cs, {C_RECV_N}, n + 1);
        _: atom <- write_buf(cs, {C_AUTH}, 1)
    produces
        pure :pqc_done
    end
}}

// Whether the peer is authenticated: always for an initiator's session; for a responder's, once it has opened
// a transport message.
fn peer_authenticated({CSP}) -> boolean {{
    sequence proc[mem(normal)]
        (_: region(LZ, normal), cs: buf(LZ, normal, uint8, {CS_N})) <- cs_p;
        v: uint8 <- read_buf(cs, {C_AUTH})
    produces
        pure v == 1
    end
}}

// Copies the handshake hash out of the session.
fn handshake_hash({CSP}, out_p: (region(LO, normal), buf(LO, normal, uint8, 64))) -> atom {{
    cs_to_b64(cs_p, {C_HASH}, out_p, 64)
}}

// --- copies between buffers (generated from a table) -------------------------------------------------------------
"""


def main():
    parts = [LICENSE + HEADER, BODY] + [copy_fns(*c) for c in COPIES]
    out = ROOT / "lib" / "noise" / "pqc_pqnoise.silica"
    out.parent.mkdir(exist_ok=True)
    out.write_text("\n".join(p.strip("\n") + "\n" for p in parts))
    print("wrote", out)


if __name__ == "__main__":
    main()
