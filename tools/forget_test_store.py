#!/usr/bin/env python3
"""Remove a key store that a test made: its file, and its KEKs: on macOS in the Keychain, on Linux in the TPM that
PQC_TPM_TCTI names (a test that runs against a fresh software TPM, as make runs them, leaves none behind).

    python3 tools/forget_test_store.py tests/key_store_kat/pqc_keys.sildat [more stores ...]

A test program is built afresh by every `make`, and a Keychain item belongs to the program that made it
(docs/key-store.md): a new build cannot open the store an older one left. So a test begins from no store. This
reads the store's identifier from its commit records, deletes every KEK of that store (one per generation,
"PQC_encrypt/<identifier>/<generation>"; on Linux with build/pqc_kek, which tools/build_app.sh builds), and removes
the file. Only this store's KEKs are touched.

The file is the carrier's log (Silica spec §16.4.11): 4096-byte blocks, each a 16-byte header and then records of
length (4 bytes), sequence number (8), CRC-32C (4) and payload, all big-endian. A commit's payload begins with
version 1, kind 17, the generation (8), handle 0 (8) and the store's identifier (16): 34 bytes in a store that
v0.2 wrote, and 142 or more with its seal (docs/key-store.md, "The log").
"""
import os
import subprocess
import sys
from pathlib import Path

BLOCK = 4096
SERVICE = "PQC_encrypt key store"
TOOL = Path(__file__).resolve().parent.parent / "build" / "pqc_kek"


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
            if (length == 34 or length >= 142) and payload[0] == 1 and payload[1] == 17:
                yield int.from_bytes(payload[2:10], "big"), payload[18:34]
            at += 16 + length


def main():
    for name in sys.argv[1:]:
        forget(Path(name))


def forget(path):
    if not path.is_file():
        return
    found = list(commits(path.read_bytes()))
    names = []
    for ident in {i for _, i in found}:
        top = max(g for g, i in found if i == ident)
        names += [f"PQC_encrypt/{ident.hex()}/{gen}" for gen in range(0, top + 2)]
    if sys.platform == "darwin":
        for name in names:
            subprocess.run(["security", "delete-generic-password", "-s", SERVICE, "-a", name],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    elif names and os.environ.get("PQC_TPM_TCTI") and TOOL.is_file():
        subprocess.run([str(TOOL), "destroy", *names], timeout=120)
    path.unlink()


if __name__ == "__main__":
    main()
