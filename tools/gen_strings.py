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
    ("hs", "LH", HS_N), ("cs", "LZ", CS_N), ("wire", "LW", "wire_n"),
]


def params(lifetime, size):
    if isinstance(size, int):
        return f"r: region({lifetime}, normal), b: buf({lifetime}, normal, uint8, {size})", "r, b", str(size)
    return f"r: region({lifetime}, normal), {size}: int64, b: buf({lifetime}, normal, uint8, {size})", f"r, {size}, b", size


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
    sequence proc[mem(normal), transport]
        _: atom <- write_buf(b, i, to_uint8(byte_at(text, at)))
    produces
        pure 1
    end
}}
"""


PIECE = 64
PIECES = "List[string, mem(normal)]"

SHARED = f"""// The index of the first byte of the last piece of n bytes.
fn last_piece(n: int64) -> int64 {{
    case n <= 0 of {{
        true -> 0;
        false -> ((n - 1) / {PIECE}) * {PIECE}
    }}
}}

// The index of the last byte of the piece that starts at `start`, in n bytes.
fn piece_end(start: int64, n: int64) -> int64 {{
    case start + {PIECE} > n of {{
        true -> n - 1;
        false -> start + {PIECE - 1}
    }}
}}
"""


def reader(name, lifetime, size):
    p, a, n = params(lifetime, size)
    return f"""// The {n} bytes of b as a string, made {PIECE} bytes at a time.
fn text_of_{name}({p}) -> string {{
    sequence proc[mem(normal), transport]
        none: {PIECES} <- empty[string, mem(normal)]();
        text: string <- join_bytes(pieces_{name}({a}, last_piece({n}), none))
    produces
        pure text
    end
}}

fn pieces_{name}({p}, start: int64, after: {PIECES}) -> {PIECES} {{
    case start < 0 of {{
        true -> after;
        false -> pieces_{name}({a}, start - {PIECE}, with_piece_{name}({a}, start, after))
    }}
}}

// The piece is bound to a name before it joins the list: that is what releases the byte list it was made from.
fn with_piece_{name}({p}, start: int64, after: {PIECES}) -> {PIECES} {{
    sequence proc[mem(normal)]
        piece: string <- piece_{name}({a}, start);
        longer: {PIECES} <- prepend[string, mem(normal)](piece, after)
    produces
        pure longer
    end
}}

fn piece_{name}({p}, start: int64) -> string {{
    sequence proc[mem(normal), transport]
        none: {LIST} <- empty[int64, mem(normal)]();
        text: string <- bytes_of(gather_{name}({a}, piece_end(start, {n}), start, none))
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
        v: uint8 <- read_buf(b, i);
        longer: {LIST} <- prepend[int64, mem(normal)](to_int64(v), after)
    produces
        pure longer
    end
}}
"""


# Two more for a handshake message of pqc_pqnoise, which holds a payload at an offset: the payload is put there
# before the message is written, and taken from there after it is read. They use set_wire and gather_wire, which
# the loader and the reader of `wire` above define.
WIRE = "r: region(LW, normal), wire_n: int64, b: buf(LW, normal, uint8, wire_n)"
WIRE_PARTS = f"""// Puts all the bytes of text into b from byte `at` on. b must have room for them.
fn place_wire({WIRE}, text: string, at: int64) -> atom {{
    place_wire_from(r, wire_n, b, text, at, 0)
}}

fn place_wire_from({WIRE}, text: string, at: int64, i: int64) -> atom {{
    case i >= length_bytes(text) of {{
        true -> :pqc_done;
        false -> place_wire_from(r, wire_n, b, text, at, i + set_wire(r, wire_n, b, at + i, text, i))
    }}
}}

// The n bytes of b from byte `from` on as a string, made {PIECE} bytes at a time.
fn text_of_wire_part({WIRE}, from: int64, n: int64) -> string {{
    sequence proc[mem(normal), transport]
        none: {PIECES} <- empty[string, mem(normal)]();
        text: string <- join_bytes(part_pieces_wire(r, wire_n, b, from, from + last_piece(n), from + n, none))
    produces
        pure text
    end
}}

fn part_pieces_wire({WIRE}, from: int64, start: int64, stop: int64, after: {PIECES}) -> {PIECES} {{
    case start < from of {{
        true -> after;
        false -> part_pieces_wire(r, wire_n, b, from, start - {PIECE}, stop, with_part_piece_wire(r, wire_n, b, start, stop, after))
    }}
}}

fn with_part_piece_wire({WIRE}, start: int64, stop: int64, after: {PIECES}) -> {PIECES} {{
    sequence proc[mem(normal)]
        piece: string <- part_piece_wire(r, wire_n, b, start, stop);
        longer: {PIECES} <- prepend[string, mem(normal)](piece, after)
    produces
        pure longer
    end
}}

fn part_piece_wire({WIRE}, start: int64, stop: int64) -> string {{
    sequence proc[mem(normal), transport]
        none: {LIST} <- empty[int64, mem(normal)]();
        text: string <- bytes_of(gather_wire(r, wire_n, b, part_end(start, stop), start, none))
    produces
        pure text
    end
}}

// The index of the last byte of the piece that starts at `start`, in a part that ends before `stop`.
fn part_end(start: int64, stop: int64) -> int64 {{
    case start + {PIECE} > stop of {{
        true -> stop - 1;
        false -> start + {PIECE - 1}
    }}
}}
"""


def main():
    exports = ", ".join([f"load_{n}/{5 if isinstance(s, str) else 4}" for n, _, s in LOADERS]
                        + [f"text_of_{n}/{3 if isinstance(s, str) else 2}" for n, _, s in READERS]
                        + ["place_wire/5", "text_of_wire_part/5"])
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
//           hs (LH)  cs (LZ)  wire (LW, wire_n)
// hs and cs are the handshake and the session of pqc_pqnoise, and wire one of its handshake messages. For a
// payload inside such a message there are place_wire (text into part of a buffer) and text_of_wire_part (part of
// a buffer as text).
//
// A string built here from a buffer of secret bytes is a value like any other: the runtime clears its memory
// when it is released (Silica clears all memory on release), and the caller clears the buffer.
//
// Recursion. Silica has no loops: repeated work is tail recursion, a function whose last act is to call itself,
// with a leaf function doing each step, so the compiler turns the self call into a jump and the recursion runs in
// constant stack. A list is built from its last item to its first, because a list grows at its front.
//
// Memory. bytes_of takes a list with one cell for each byte, and a cell is 24 bytes on the Nucleo, so a list
// for a whole 4896-byte key would take 117 KB, more than the board has. text_of_X therefore makes the string
// {PIECE} bytes at a time and joins the pieces with join_bytes. Each piece is bound to a name before it is used,
// because that is when Silica releases the function that made it, and its byte list with it: a call in return
// position would keep the list. The most held at once is one piece's list, the pieces and the final string:
// about three times the bytes, where it was 24 times.

export {exports};

"""
    parts = [header] + [loader(*x) for x in LOADERS] + [SHARED] + [reader(*x) for x in READERS] + [WIRE_PARTS]
    out = Path(__file__).resolve().parent.parent / "lib" / "actors" / "pqc_strings.silica"
    out.write_text("\n".join(p.rstrip("\n") + "\n" for p in parts))
    print("wrote", out)


if __name__ == "__main__":
    main()
