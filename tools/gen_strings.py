#!/usr/bin/env python3
"""Generate lib/actors/pqc_strings.silica: the copies between message strings and buffers that the actors need.

A message carries bytes as a `string`; the algorithm modules work on buffers. Silica matches a buffer's size
by name and, across modules, a region's lifetime by name too, so there is one loader and one reader for each
kind of buffer the algorithm modules take. They differ only in those names, which is why they are generated.

Run from the repository root:  python3 tools/gen_strings.py
"""
import sys
from pathlib import Path

sys.dont_write_bytecode = True
import gen_pqnoise  # noqa: E402  (beside this file: the sizes of the handshake and session buffers of pqc_pqnoise)

LICENSE = (Path(__file__).resolve().parent.parent / "lib" / "mac" / "pqc_hmac.silica").read_text().split("-}\n")[0] + "-}\n\n"
HS_N, CS_N = gen_pqnoise.HS_N, gen_pqnoise.CS_N
LIST = "List[int64, mem(normal)]"
SLIST = "List[string, mem(normal)]"
# The bytes turned into one string at a time by bytes_of, before the pieces are joined.
PIECE = 16

# name, lifetime, size (a literal, or the name the size is bound to)
LOADERS = [
    ("msg", "LM", "msg_n"), ("key", "LK", "key_n"), ("info", "LM", "info_n"), ("aad", "LA", "aad_n"),
    ("key32", "LK", 32), ("key48", "LK", 48), ("key64", "LK", 64), ("nonce12", "LN", 12), ("tag16", "LT", 16),
    ("ek1568", "LE", 1568), ("ct1568", "LX", 1568), ("dk3168", "LK", 3168),
    ("pk2592", "LP", 2592), ("sk4896", "LK", 4896), ("sig4627", "LG", 4627),
    ("hs", "LH", HS_N), ("cs", "LZ", CS_N), ("wire", "LW", "wire_n"),
]
READERS = [
    ("out", "LO", "out_n"), ("msg", "LM", "msg_n"),
    ("out32", "LO", 32), ("out48", "LO", 48), ("out64", "LO", 64), ("tag16", "LT", 16),
    ("key32", "LK", 32), ("nonce12", "LN", 12),
    ("ek1568", "LE", 1568), ("ct1568", "LX", 1568), ("dk3168", "LK", 3168), ("ss32", "LS", 32),
    ("pk2592", "LP", 2592), ("sk4896", "LK", 4896), ("sig4627", "LG", 4627),
    ("cs", "LZ", CS_N), ("wire", "LW", "wire_n"),
]
# The kinds read as a table entry of :pqc_session: one byte that says what the entry is, then the buffer.
ENTRY_READERS = [("hs", "LH", HS_N)]


def params(lifetime, size):
    if isinstance(size, int):
        return f"b_p: (region({lifetime}, normal), buf({lifetime}, normal, uint8, {size}))", "b_p", str(size)
    return f"{size}: int64, b_p: (region({lifetime}, normal), buf({lifetime}, normal, uint8, {size}))", f"{size}, b_p", size


def loader(name, lifetime, size):
    p, a, n = params(lifetime, size)
    return f"""// Fills b with the {n} bytes of text that start at byte `from`.
fn load_{name}({p}, text: string, from: int64) -> atom {{
    fill_{name}({a}, text, from, 0)
}}

fn fill_{name}({p}, text: string, from: int64, i: int64) -> atom {{
    case i >= {n} of {{
        true -> :pqc_done;
        false -> fill_{name}({a}, text, from, i + set_{name}({a}, i, text, from + i))
    }}
}}

fn set_{name}({p}, i: int64, text: string, at: int64) -> int64 {{
    sequence proc[mem(normal)]
        (_: region({lifetime}, normal), b: buf({lifetime}, normal, uint8, {size})) <- b_p;
        _: atom <- write_buf(b, i, uint8_of_text(text, at))
    produces
        pure 1
    end
}}
"""


# The kinds whose reader builds the string itself. msg is the one every other kind copies into; wire stays because
# text_of_wire_part reads part of a wire buffer. The ML-DSA-87 kinds (pk2592, sk4896, sig4627) build theirs in place
# too, with no copy of up to 4,896 bytes: :pqc_signer has almost no heap to spare on the Nucleo
# (docs/needed-silica-changes.md, item 13).
TREE_READERS = {"msg", "wire", "pk2592", "sk4896", "sig4627"}


def reader(name, lifetime, size):
    if name not in TREE_READERS:
        return copying_reader(name, lifetime, size)
    return tree_reader(name, lifetime, size)


def copying_reader(name, lifetime, size):
    """A reader that copies b into a msg buffer of the same length with copy_buf and reads that with text_of_msg.

    One function in place of the six of a tree reader. copy_buf takes a buffer whose length has another name, and
    checks once at run time that the two lengths are equal. The copy may hold secret bytes (a private key, a shared
    secret), so it is zeroized before it is released, as well as cleared by the runtime on release."""
    p, a, n = params(lifetime, size)
    return f"""// The {n} bytes of b as a string: b is copied into a msg buffer of the same length, which text_of_msg reads.
fn text_of_{name}({p}) -> string {{
    sequence proc[mem(normal)]
        (_: region({lifetime}, normal), b: buf({lifetime}, normal, uint8, {size})) <- b_p;
        LM: lifetime <- fresh_lifetime();
        rm: region(LM, normal) <- alloc_region(normal);
        msg_n: int64 <- {n};
        copy: buf(LM, normal, uint8, msg_n) <- alloc_buf(rm, msg_n);
        _: atom <- copy_buf(copy, b);
        text: string <- text_of_msg(msg_n, (rm, copy));
        _: atom <- zeroize(rm, copy)
    produces
        pure text
    end
}}
"""


def tree_reader(name, lifetime, size):
    p, a, n = params(lifetime, size)
    return f"""// The {n} bytes of b as a string, made from pieces of at most {PIECE} bytes.
fn text_of_{name}({p}) -> string {{
    text_part_{name}({a}, 0, {n})
}}

// Bytes start up to (not including) stop, as a string. A part longer than {PIECE} bytes is made as two halves,
// each made the same way, and joined; a shorter one comes from a byte list. See "Building a string" above.
fn text_part_{name}({p}, start: int64, stop: int64) -> string {{
    case stop - start > {PIECE} of {{
        true -> joined_{name}({a}, start, start + (stop - start) / 2, stop);
        false -> piece_{name}({a}, start, stop)
    }}
}}

fn joined_{name}({p}, start: int64, middle: int64, stop: int64) -> string {{
    sequence proc[mem(normal), transport]
        left: string <- text_part_{name}({a}, start, middle);
        right: string <- text_part_{name}({a}, middle, stop);
        halves: {SLIST} <- [left, right];
        text: string <- join_bytes(halves)
    produces
        pure text
    end
}}

fn piece_{name}({p}, start: int64, stop: int64) -> string {{
    sequence proc[mem(normal), transport]
        none: {LIST} <- empty[int64, mem(normal)]();
        text: string <- bytes_of(gather_{name}({a}, stop - 1, start, none))
    produces
        pure text
    end
}}

fn gather_{name}({p}, i: int64, start: int64, after: {LIST}) -> {LIST} {{
    case i < start of {{
        true -> after;
        false -> gather_{name}({a}, i - 1, start, before_{name}({a}, i, after))
    }}
}}

fn before_{name}({p}, i: int64, after: {LIST}) -> {LIST} {{
    sequence proc[mem(normal)]
        (_: region({lifetime}, normal), b: buf({lifetime}, normal, uint8, {size})) <- b_p;
        v: uint8 <- read_buf(b, i);
        longer: {LIST} <- prepend[int64, mem(normal)](int_of_byte(v), after)
    produces
        pure longer
    end
}}
"""


def entry_reader(name, lifetime, size):
    """A tree reader whose string begins with one more byte, `kind`, before the buffer's own.

    The tree is over the positions -1 .. n - 1, where position -1 is `kind`, so the entry is made once: reading the
    buffer and then joining the kind byte in front would hold the bytes two more times (the copy a copying reader
    makes, and the string without its kind)."""
    p, a, n = params(lifetime, size)
    return f"""// A table entry from b: the byte `kind` and then the {n} bytes of b, as one string. It is made as text_of_msg makes
// its string, as a balanced tree of pieces of at most {PIECE} bytes, over the positions -1 .. {n} - 1: position -1 is
// `kind`.
fn entry_of_{name}({p}, kind: int64) -> string {{
    entry_part_{name}({a}, kind, 0 - 1, {n})
}}

fn entry_part_{name}({p}, kind: int64, start: int64, stop: int64) -> string {{
    case stop - start > {PIECE} of {{
        true -> entry_joined_{name}({a}, kind, start, start + (stop - start) / 2, stop);
        false -> entry_piece_{name}({a}, kind, start, stop)
    }}
}}

fn entry_joined_{name}({p}, kind: int64, start: int64, middle: int64, stop: int64) -> string {{
    sequence proc[mem(normal), transport]
        left: string <- entry_part_{name}({a}, kind, start, middle);
        right: string <- entry_part_{name}({a}, kind, middle, stop);
        halves: {SLIST} <- [left, right];
        text: string <- join_bytes(halves)
    produces
        pure text
    end
}}

fn entry_piece_{name}({p}, kind: int64, start: int64, stop: int64) -> string {{
    sequence proc[mem(normal), transport]
        none: {LIST} <- empty[int64, mem(normal)]();
        text: string <- bytes_of(entry_gather_{name}({a}, kind, stop - 1, start, none))
    produces
        pure text
    end
}}

fn entry_gather_{name}({p}, kind: int64, i: int64, start: int64, after: {LIST}) -> {LIST} {{
    case i < start of {{
        true -> after;
        false -> entry_gather_{name}({a}, kind, i - 1, start, entry_before_{name}({a}, kind, i, after))
    }}
}}

fn entry_before_{name}({p}, kind: int64, i: int64, after: {LIST}) -> {LIST} {{
    sequence proc[mem(normal)]
        longer: {LIST} <- prepend[int64, mem(normal)](entry_item_{name}({a}, kind, i), after)
    produces
        pure longer
    end
}}

// What is at position i of the entry: `kind` at -1, and byte i of b from 0 on.
fn entry_item_{name}({p}, kind: int64, i: int64) -> int64 {{
    case i < 0 of {{
        true -> kind;
        false -> entry_byte_{name}({a}, i)
    }}
}}

fn entry_byte_{name}({p}, i: int64) -> int64 {{
    sequence proc[mem(normal)]
        (_: region({lifetime}, normal), b: buf({lifetime}, normal, uint8, {size})) <- b_p;
        v: uint8 <- read_buf(b, i)
    produces
        pure int_of_byte(v)
    end
}}
"""


# Two more for a handshake message of pqc_pqnoise, which holds a payload at an offset: the payload is put there
# before the message is written, and taken from there after it is read. They use set_wire and text_part_wire, which
# the loader and the reader of `wire` above define.
WIRE = "wire_n: int64, b_p: (region(LW, normal), buf(LW, normal, uint8, wire_n))"
WIRE_PARTS = f"""// Puts all the bytes of text into b from byte `at` on. b must have room for them.
fn place_wire({WIRE}, text: string, at: int64) -> atom {{
    place_wire_from(wire_n, b_p, text, at, 0)
}}

fn place_wire_from({WIRE}, text: string, at: int64, i: int64) -> atom {{
    case i >= length_bytes(text) of {{
        true -> :pqc_done;
        false -> place_wire_from(wire_n, b_p, text, at, i + set_wire(wire_n, b_p, at + i, text, i))
    }}
}}

// The n bytes of b from byte `from` on as a string, made the same way as text_of_wire.
fn text_of_wire_part({WIRE}, from: int64, n: int64) -> string {{
    text_part_wire(wire_n, b_p, from, from + n)
}}
"""


BYTES = f"""// Byte `at` of text as a uint8: the frame [97, byte], ETF's SMALL_INTEGER_EXT, read by the wire decoder in its
// own type. The same steps whatever the byte is.
//
// The decoder cannot refuse that frame. Were it to, there is no byte to give: a 0 in its place would put a zero
// into a key, a nonce or a message without anyone being told. So that arm fails the actor (no_byte), and the
// request is not answered (docs/specification.md, section 3.3).
fn uint8_of_text(text: string, at: int64) -> uint8 {{
    sequence proc[mem(normal), transport]
        parts: {LIST} <- [97, byte_at(text, at)];
        frame: string <- bytes_of(parts)
    produces
        pure case wire_etf@dec_uint8(frame, 0) of {{
            (:ok, v: uint8, _: int64) -> v;
            (:rejected, _: atom) -> no_byte(at)
        }}
    end
}}

// Never answers: it fails the actor that runs it, with an integer division by zero (Silica's specification,
// section 14.4.2; a plain function may not call fail_self, E2091). The divisor is at - at, which is 0 whatever at is.
fn no_byte(at: int64) -> uint8 {{
    _: int64 <- 1 / (at - at);
    0
}}

// v as an int64: the second byte of its ETF encoding, [97, v]. The same steps whatever v is.
fn int_of_byte(v: uint8) -> int64 {{
    sequence proc[transport]
        frame: string <- wire_etf@enc_uint8(v)
    produces
        pure byte_at(frame, 1)
    end
}}
"""


# Handles. The actors that keep keys name each by a handle (lib/groups/PqcKeys.silica.in says why they are drawn).
HANDLES = """// --- handles -----------------------------------------------------------------------------------------------------
// The actors that keep keys name each key by a handle, and no handle may come to name another key: not when an
// actor is started again alone and has lost its table. So an actor does not count its handles up from 1. It
// draws where it begins from the system's random source each time it starts (first_handle). A handle the key
// store keeps for it must be the same after a restart, and the store's records hold it in four bytes: those the
// owner counts up from 1, past the ones the store gave back (:pqc_session and :pqc_signer, kept_next). The two
// never meet: a kept handle is below 2^32 and every other is 2^32 or more. A handle is not a secret; drawing it
// is what keeps a handle from before a restart from naming a key made after it (one chance in 2^56 for each
// handle a program still holds).

// Where an actor's handles begin: 2^32 plus 56 random bits. Counting up from there stays far below 2^61, so
// that four times a handle plus 3 (the key deriver's entry numbers) is still an int64.
fn first_handle() -> int64 {{
    4294967296 + drawn_number(7)
}}

// The first `count` (at most 7) of eight bytes from the system's random source, as one number.
fn drawn_number(count: int64) -> int64 {{
    sequence proc[mem(normal), entropy]
        LQ: lifetime <- fresh_lifetime();
        rq: region(LQ, normal) <- alloc_region(normal);
        drawn: buf(LQ, normal, uint8, 8) <- alloc_buf(rq, 8);
        _: atom <- random_bytes(rq, drawn, 8)
    produces
        pure number_of_drawn((rq, drawn), count - 1, 0)
    end
}}

fn number_of_drawn(drawn_p: (region(LQ, normal), buf(LQ, normal, uint8, 8)), i: int64, acc: int64) -> int64 {{
    case i < 0 of {{
        true -> acc;
        false -> number_of_drawn(drawn_p, i - 1, acc * 256 + drawn_byte(drawn_p, i))
    }}
}}

fn drawn_byte(drawn_p: (region(LQ, normal), buf(LQ, normal, uint8, 8)), i: int64) -> int64 {{
    sequence proc[mem(normal)]
        (_: region(LQ, normal), drawn: buf(LQ, normal, uint8, 8)) <- drawn_p;
        v: uint8 <- read_buf(drawn, i)
    produces
        pure int_of_byte(v)
    end
}}
"""


def main():
    exports = ", ".join([f"load_{n}/{4 if isinstance(s, str) else 3}" for n, _, s in LOADERS]
                        + [f"text_of_{n}/{2 if isinstance(s, str) else 1}" for n, _, s in READERS]
                        + [f"entry_of_{n}/{3 if isinstance(s, str) else 2}" for n, _, s in ENTRY_READERS]
                        + ["place_wire/4", "text_of_wire_part/4", "first_handle/0"])
    header = LICENSE + f"""// pqc_strings: the copies between message strings and buffers that the extension's actors need.
//
// GENERATED by tools/gen_strings.py. Do not edit by hand: change the generator and run it again.
//
// A message carries bytes as a string; the algorithm modules work on buffers. load_X fills a buffer of kind X
// from a string, and text_of_X gives a buffer of kind X back as a string. There is one of each per kind of
// buffer, because Silica matches a buffer's size by name and, across modules, a region's lifetime by name:
//   loads   msg (LM, msg_n)  key (LK, key_n)  info (LM, info_n)  aad (LA, aad_n)
//           key32, key48, key64 (LK)  nonce12 (LN)  tag16 (LT)  ek1568 (LE)  ct1568 (LX)  dk3168 (LK)
//           pk2592 (LP)  sk4896 (LK)  sig4627 (LG)  hs (LH)  cs (LZ)  wire (LW, wire_n)
//   reads   out (LO, out_n)  msg (LM, msg_n)  out32, out48, out64 (LO)  tag16 (LT)  key32 (LK)  nonce12 (LN)
//           ek1568 (LE)  ct1568 (LX)  dk3168 (LK)  ss32 (LS)  pk2592 (LP)  sk4896 (LK)  sig4627 (LG)
//           cs (LZ)  wire (LW, wire_n)
//   entry   hs (LH)
// hs and cs are the handshake and the session of pqc_pqnoise, and wire one of its handshake messages. For a
// payload inside such a message there are place_wire (text into part of a buffer) and text_of_wire_part (part of
// a buffer as text). first_handle draws where the handles of an actor that keeps keys begin (see "handles"
// at the end). entry_of_hs gives a handshake as :pqc_session keeps it in its table: one byte that says what
// the entry is, then the buffer's bytes, made as one string and not as the buffer's string with a byte joined in
// front. A handshake is {HS_N:,} bytes, and on a Nucleo, with 119 KB of memory for everything, each further copy of
// it counts (docs/boards.md).
//
// A string built here from a buffer of secret bytes is a value like any other: the runtime clears its memory
// when it is released (Silica clears all memory on release), and the caller clears the buffer.
//
// Recursion. Silica has no loops: repeated work is tail recursion, a function whose last act is to call itself,
// with a leaf function doing each step, so the compiler turns the self call into a jump and the recursion runs in
// constant stack. A list is built from its last item to its first, because a list grows at its front.
//
// Building a string. bytes_of makes a string from a list of byte values, but a list that grows by one element
// per step of a recursion is a value returned at every step, and on a board each returned value is kept until
// the recursion ends: the memory grows with the square of the length, and a key of 1,568 bytes ran a Nucleo
// out of memory. So text_of_msg makes its string as a balanced tree: a part longer than {PIECE} bytes is made
// as two halves, each made the same way, and the halves are joined with join_bytes. No list is longer than
// {PIECE}, and the recursion is only log2(n / {PIECE}) deep (9 for the 4,896 bytes of an ML-DSA-87 private key).
//
// Bytes and types. Silica has no type conversions: a byte of a string is an int64 (byte_at) and a byte of a
// buffer a uint8. The two meet in the ETF wire format, whose decoder and encoder work in a value's own type:
// uint8_of_text reads the frame [97, byte] (SMALL_INTEGER_EXT) with wire_etf@dec_uint8, and int_of_byte reads the
// second byte of wire_etf@enc_uint8 with byte_at. Both take the same steps whatever the byte is, so they carry
// keys as well as public bytes.
// uint8_of_text has no byte to fall back on: if the decoder refused its frame, the actor fails (no_byte), and no
// zero stands in for the byte.
//
// Code size. Every other reader (all but msg, wire and the ML-DSA-87 kinds) copies its buffer into a msg buffer of the same length with
// copy_buf, reads that with text_of_msg and zeroizes the copy. That is one function per kind in place of six: a
// small function takes 1 to 2 KB on the Nucleo, and the tree readers came to about 6 KB per kind.

use wire_etf;

export {exports};

"""
    parts = [header, BYTES] + [loader(*x) for x in LOADERS] + [reader(*x) for x in READERS] + [entry_reader(*x) for x in ENTRY_READERS] + [WIRE_PARTS, HANDLES.format()]
    out = Path(__file__).resolve().parent.parent / "lib" / "actors" / "pqc_strings.silica"
    out.write_text("\n".join(p.rstrip("\n") + "\n" for p in parts))
    print("wrote", out)


if __name__ == "__main__":
    main()
