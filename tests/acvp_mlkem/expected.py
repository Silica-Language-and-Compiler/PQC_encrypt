#!/usr/bin/env python3
"""Print the lines tests/acvp_mlkem must print: see tests/acvp/expected.py."""
import runpy
import sys
from pathlib import Path

sys.dont_write_bytecode = True
acvp = Path(__file__).resolve().parent.parent / "acvp"
sys.path.insert(0, str(acvp))
sys.argv = [str(acvp / "expected.py"), Path(__file__).resolve().parent.name]
runpy.run_path(sys.argv[0], run_name="__main__")
