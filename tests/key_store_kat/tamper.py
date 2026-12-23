#!/usr/bin/env python3
"""Change the key store's file as someone who can write it, and has no KEK, could: tests/key_store_kat runs the
program on the result (run.sh), and expected.py says what it must answer.

    python3 tamper.py pqc_keys.sildat drop      take the newest key record out of the log
    python3 tamper.py pqc_keys.sildat count     change the count in the newest commit's seal
    python3 tamper.py pqc_keys.sildat unseal    make the file the one v0.2 would have written: no commit has a seal

The file is the carrier's log (Silica spec §16.4.11; tools/forget_test_store.py): 4096-byte blocks, each a header
of first sequence number (8 bytes), state (4: 1 in use) and the CRC-32C of those 12 bytes, then records of length
(4), sequence number (8), CRC-32C over length, sequence number and payload (4), and the payload; all big-endian.
The records are read, changed, numbered again from the first, and written back, each block's one after the
other, so the carrier finds a log that is whole: every check of its own holds. What the store must find is that
the log is not the one it wrote (docs/key-store.md, "The seal").

A record's payload is the store's (docs/key-store.md, "The log"): a key record (version 1, kind 1 to 16), or a
commit (version 1, kind 17) of 142 bytes with its seal, which may carry a key record after it; a commit of v0.2
is its first 34 bytes.
"""
import sys
from pathlib import Path

BLOCK = 4096
COMMIT = 142


def crc32c(data):
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


def blocks_of(data):
    """The blocks in use, oldest first: (position in the file, the payloads of its records)."""
    found = []
    for start in range(0, len(data), BLOCK):
        header = data[start:start + 16]
        if int.from_bytes(header[8:12], "big") != 1 or crc32c(header[:12]) != int.from_bytes(header[12:], "big"):
            continue
        first, at, payloads = int.from_bytes(header[:8], "big"), start + 16, []
        while at + 16 <= start + BLOCK:
            length = int.from_bytes(data[at:at + 4], "big")
            if length == 0:
                # A sync fills the rest of its 512-byte write unit with zeros; records go on at the next one.
                at = start + ((at - start) // 512 + 1) * 512
                continue
            payload = data[at + 16:at + 16 + length]
            if at + 16 + length > start + BLOCK or crc32c(data[at:at + 12] + payload) != int.from_bytes(data[at + 12:at + 16], "big"):
                break
            payloads.append(payload)
            at += 16 + length
        if payloads:
            found.append((first, start, payloads))
    return [(start, payloads) for _, start, payloads in sorted(found)], min(first for first, _, _ in found)


def written(data, blocks, first):
    out, seq = bytearray(data), first
    for start, payloads in blocks:
        block = seq.to_bytes(8, "big") + (1).to_bytes(4, "big")
        block += crc32c(block).to_bytes(4, "big")
        for payload in payloads:
            head = len(payload).to_bytes(4, "big") + seq.to_bytes(8, "big")
            block += head + crc32c(head + payload).to_bytes(4, "big") + payload
            seq += 1
        assert len(block) <= BLOCK, "the changed records must fit in their block"
        out[start:start + BLOCK] = block + bytes(BLOCK - len(block))
    return bytes(out)


def is_commit(payload):
    return (len(payload) == 34 or len(payload) >= COMMIT) and payload[0] == 1 and payload[1] == 17


def is_key_record(payload):
    return len(payload) > 46 and payload[0] == 1 and 0 < payload[1] < 17


def newest(blocks, test):
    """Where the newest record that passes test is: (block, record)."""
    for b in range(len(blocks) - 1, -1, -1):
        for r in range(len(blocks[b][1]) - 1, -1, -1):
            if test(blocks[b][1][r]):
                return b, r
    sys.exit("tamper.py: the store holds no such record")


def main():
    path, what = Path(sys.argv[1]), sys.argv[2]
    data = path.read_bytes()
    blocks, first = blocks_of(data)
    if what == "drop":
        # The newest key record that stands alone: after a forget, one of the records its commit covers.
        b, r = newest(blocks, is_key_record)
        del blocks[b][1][r]
    elif what == "count":
        # The count is bytes 24 to 31 of the seal's 80, which begin after header (18), identifier (16) and nonce
        # (12). AES-GCM encrypts in counter mode, so the bit changed here is the bit changed in the count.
        b, r = newest(blocks, lambda p: is_commit(p) and len(p) >= COMMIT)
        payload = bytearray(blocks[b][1][r])
        payload[18 + 16 + 12 + 31] ^= 1
        blocks[b][1][r] = bytes(payload)
    elif what == "unseal":
        # v0.2: a commit is 34 bytes, and a kept record is a record of the log by itself.
        for _, payloads in blocks:
            old, payloads[:] = list(payloads), []
            for payload in old:
                if is_commit(payload) and len(payload) >= COMMIT:
                    payloads.append(payload[:34])
                    if len(payload) > COMMIT:
                        payloads.append(payload[COMMIT:])
                else:
                    payloads.append(payload)
    elif what != "rewrite":
        sys.exit(f"tamper.py: unknown change {what}")
    path.write_bytes(written(data, blocks, first))


if __name__ == "__main__":
    main()
