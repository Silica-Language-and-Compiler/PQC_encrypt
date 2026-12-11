#!/usr/bin/env python3
"""Write tests/actor_board_kat from tests/actor_kat: the same test of :pqc_hasher, with a long message of 10,000
bytes of 'a' in place of 1,000,000. A board cannot hold a message of a million bytes (the Nucleo has 89 KB of
heap), and nothing in SHA-384 or SHA-512 needs one: the million-'a' message is a test vector of FIPS 180-2,
not part of the standard. Every other request is the same.

Run it after changing tests/actor_kat:  python3 tests/actor_board_kat/make.py
"""
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "actor_kat"
LONG = 10_000


def replaced(text, old, new, name):
    if old not in text:
        raise SystemExit(f"make.py: {name} no longer has {old!r}")
    return text.replace(old, new)


def main():
    runner = (SOURCE / "actor_kat_runner.silica").read_text()
    runner = replaced(runner, "fn long_length() -> int64 {\n    1000000\n}", f"fn long_length() -> int64 {{\n    {LONG}\n}}", "the runner")
    runner = replaced(runner, "// The actor that runs the known-answer test of :pqc_hasher.",
                      "// WRITTEN by tests/actor_board_kat/make.py from tests/actor_kat/actor_kat_runner.silica, with a long message of\n"
                      f"// {LONG:,} bytes in place of 1,000,000. Do not edit by hand: change tests/actor_kat and run make.py again.\n//\n"
                      "// The actor that runs the known-answer test of :pqc_hasher.", "the runner")
    (HERE / "actor_board_kat_runner.silica").write_text(runner)

    runners = replaced((SOURCE / "PqcKatRunners.silica").read_text(), "actor_kat_runner", "actor_board_kat_runner", "PqcKatRunners")
    (HERE / "PqcKatRunners.silica").write_text(runners)
    (HERE / "main.silica").write_text((SOURCE / "main.silica").read_text())
    config = replaced((SOURCE / "silica.config").read_text(), "actor_kat_runner.silica", "actor_board_kat_runner.silica", "silica.config")
    (HERE / "silica.config").write_text(config)
    (HERE / "expected.py").write_text(f'''#!/usr/bin/env python3
"""Print the lines tests/actor_board_kat must print: those of tests/actor_kat, with a long message of {LONG:,} bytes.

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
    reference.main({LONG})
''')
    print("wrote", ", ".join(sorted(p.name for p in HERE.iterdir() if p.name != "make.py")))


if __name__ == "__main__":
    main()
