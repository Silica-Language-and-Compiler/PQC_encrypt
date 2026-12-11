#!/usr/bin/env python3
"""Remove a key store that a test made: its file, and on macOS its KEKs in the Keychain.

    python3 tools/forget_test_store.py tests/key_store_kat/pqc_keys.sildat

A test program is built afresh by every `make`, and a Keychain item belongs to the program that made it
(docs/key-store.md): a new build cannot open the store an older one left. So a test begins from no store. This
reads the store's identifier from its commit records, deletes every KEK of that store from the Keychain (one per
generation, "PQC_encrypt/<identifier>/<generation>"), and removes the file. Only this store's items are touched.

The file is the carrier's log (Silica spec §16.4.11): 4096-byte blocks, each a 16-byte header and then records of
length (4 bytes), sequence number (8), CRC-32C (4) and payload, all big-endian. A commit's payload is 34 bytes:
version 1, kind 17, the generation (8), handle 0 (8), the store's identifier (16).
"""
import subprocess
import sys
from pathlib import Path

BLOCK = 4096
SERVICE = "PQC_encrypt key store"


def commits(data):
    for start in range(0, len(data), BLOCK):
        at = start + 16
        while at + 16 <= start + BLOCK:
            length = int.from_bytes(data[at:at + 4], "big")
            if length == 0:
                # A sync fills the rest of its 512-byte write unit with zeros; records go on at the next one.
                at = start + ((at - start) // 512 + 1) * 512
                continue
            if at + 16 + length > start + BLOCK:
                break
            payload = data[at + 16:at + 16 + length]
            if length == 34 and payload[0] == 1 and payload[1] == 17:
                yield int.from_bytes(payload[2:10], "big"), payload[18:34]
            at += 16 + length


def main():
    path = Path(sys.argv[1])
    if not path.is_file():
        return
    found = list(commits(path.read_bytes()))
    if sys.platform == "darwin":
        for ident in {i for _, i in found}:
            top = max(g for g, i in found if i == ident)
            for gen in range(0, top + 2):
                subprocess.run(["security", "delete-generic-password", "-s", SERVICE, "-a", f"PQC_encrypt/{ident.hex()}/{gen}"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    path.unlink()


if __name__ == "__main__":
    main()
