#!/usr/bin/env python3
"""Print the lines tests/actor_board_kat must print: those of tests/actor_kat, with a long message of 10,000 bytes.

WRITTEN by tests/actor_board_kat/make.py. Do not edit by hand.
"""
import importlib.util
import sys
from pathlib import Path

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("actor_kat_expected", Path(__file__).resolve().parent.parent / "actor_kat" / "expected.py")
reference = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reference)

if __name__ == "__main__":
    reference.main(10000)
