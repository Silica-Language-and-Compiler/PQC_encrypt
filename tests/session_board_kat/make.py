#!/usr/bin/env python3
"""Write tests/session_board_kat from tests/session_actor_kat: the same test of :pqc_session, as a board can hold it.

The NUCLEO-L476RG has 119 KB of memory for everything, and the test runs both parties of every handshake in one
program. Three things of the host's script do not fit there, and nothing in the protocol needs them on a board:

- A plaintext of 65,520 bytes, one more than Noise allows (request 20), and the longest message Noise allows,
  65,535 bytes, sealed and opened (requests 65 and 66). One such string is most of the board's memory. Here request
  20 opens 1,000 bytes that nobody sealed, which must be refused and leave the session as it was, and the long
  message is 2,000 bytes of plaintext.
- Three handshakes left unfinished at once (handles 12, 13 and 14), 8 KB each in the actor's table. Here the two
  that the script never uses again, 12 and 13, are forgotten as soon as they have been answered: two more requests,
  57 and 58, after which every later request has a number two higher than in tests/session_actor_kat.

Every other request is the same, and so is every answer.

Run it after changing tests/session_actor_kat:  python3 tests/session_board_kat/make.py
"""
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "session_actor_kat"
UNSEALED, LONG = 1_000, 2_000
# The requests put in after request 56 of the host's script: forget handle 12, forget handle 13.
ADDED_AFTER, ADDED = 56, ['"09 12 0 00000 0000 000 0 00000 0000 000 0"', '"09 13 0 00000 0000 000 0 00000 0000 000 0"']
LAST = 80


def replaced(text, old, new, name):
    if old not in text:
        raise SystemExit(f"make.py: {name} no longer has {old!r}")
    return text.replace(old, new)


def moved(number):
    """The number, on the board, of the host's request `number`."""
    return number + len(ADDED) if number > ADDED_AFTER else number


def renumbered(text, pattern, name):
    """The case arms `<number> -> <pattern>...` with the board's numbers. Each must be there."""
    found = re.findall(rf"^( +)(\d+) -> ({pattern})", text, flags=re.M)
    if not found:
        raise SystemExit(f"make.py: {name} has no arm like {pattern!r}")
    return re.sub(rf"^( +)(\d+) -> ({pattern})", lambda m: f"{m.group(1)}{moved(int(m.group(2)))} -> {m.group(3)}", text, flags=re.M)


def main():
    runner = (SOURCE / "session_actor_kat_runner.silica").read_text()
    # The script: the three long requests, then the two added ones and the numbers after them.
    runner = replaced(runner, '20 -> "05 04 2 65520 0001 000 0 00000 0000 000 0";', f'20 -> "06 05 2 {UNSEALED:05d} 0001 000 0 00000 0000 000 0";', "the runner")
    runner = replaced(runner, '65 -> "05 04 2 65519 0001 000 0 00000 0000 000 0";', f'65 -> "05 04 2 {LONG:05d} 0001 000 0 00000 0000 000 0";', "the runner")
    rows = re.findall(r'^        (\d+) -> ("[0-9 ]{41}");$', runner, flags=re.M)
    if [int(n) for n, _ in rows] != list(range(1, LAST + 1)):
        raise SystemExit("make.py: the runner's script is no longer requests 1 to 80, one a line")
    board = [row for _, row in rows[:ADDED_AFTER]] + ADDED + [row for _, row in rows[ADDED_AFTER:]]
    first, last = f'        1 -> {rows[0][1]};\n', f'        {LAST} -> {rows[-1][1]};\n'
    start, stop = runner.index(first), runner.index(last) + len(last)
    runner = runner[:start] + "".join(f"        {n} -> {row};\n" for n, row in enumerate(board, start=1)) + runner[stop:]
    runner = replaced(runner, f"case answer.id >= {LAST} of {{", f"case answer.id >= {len(board)} of {{", "the runner")
    # What the runner does at one request or another: the numbers after the added requests.
    runner = renumbered(runner, r"keep\(", "remembered")
    runner = renumbered(runner, r"show_check\(|show_two_checks\(", "show_checks")
    runner = replaced(runner, "// The actor that runs the test of :pqc_session:",
                      "// WRITTEN by tests/session_board_kat/make.py from tests/session_actor_kat/session_actor_kat_runner.silica, for a\n"
                      f"// board: request 20 opens {UNSEALED:,} bytes that nobody sealed, in place of sealing a plaintext one byte too long;\n"
                      f"// the long message of requests 65 and 66 (here 67 and 68) is {LONG:,} bytes of plaintext, not 65,519; and requests\n"
                      "// 57 and 58 are new: they forget the two unfinished handshakes that the script does not use again. Every request\n"
                      "// after them has a number two higher than the comments below say. Do not edit by hand: change\n"
                      "// tests/session_actor_kat and run make.py again.\n//\n"
                      "// The actor that runs the test of :pqc_session:", "the runner")
    (HERE / "session_board_kat_runner.silica").write_text(runner)

    runners = replaced((SOURCE / "PqcKatRunners.silica").read_text(), "session_actor_kat_runner", "session_board_kat_runner", "PqcKatRunners")
    (HERE / "PqcKatRunners.silica").write_text(runners)
    (HERE / "main.silica").write_text((SOURCE / "main.silica").read_text())
    config = replaced((SOURCE / "silica.config").read_text(), "session_actor_kat_runner.silica", "session_board_kat_runner.silica", "silica.config")
    (HERE / "silica.config").write_text(config)
    (HERE / "expected.py").write_text(f'''#!/usr/bin/env python3
"""Print the lines tests/session_board_kat must print: those of tests/session_actor_kat, with the three differences
of a board's script (tests/session_board_kat/make.py).

WRITTEN by tests/session_board_kat/make.py. Do not edit by hand.
"""
import importlib.util
import sys
from pathlib import Path

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("session_actor_kat_expected", Path(__file__).resolve().parent.parent / "session_actor_kat" / "expected.py")
reference = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reference)


def lines():
    host = list(reference.LINES)
    # Request 20: {UNSEALED:,} bytes that nobody sealed do not open.
    assert host[19] == reference.refused(reference.SEAL, "pqc_noise_message_too_long")
    host[19] = reference.refused(reference.OPEN, reference.MISMATCH)
    # The long message: {LONG:,} bytes of plaintext.
    assert host[64] == (reference.SEAL, "pqc_done", 4, reference.size(65535), 0, 0, "") and host[65] == (reference.OPEN, "pqc_done", 5, reference.size(65519), 0, 0, "")
    host[64] = (reference.SEAL, "pqc_done", 4, reference.size({LONG} + reference.TAG), 0, 0, "")
    host[65] = (reference.OPEN, "pqc_done", 5, reference.size({LONG}), 0, 0, "")
    # The two unfinished handshakes that are not used again, forgotten after request {ADDED_AFTER}.
    forgotten = [(reference.FORGET, "pqc_done", handle, reference.size(0), 0, 0, "") for handle in (12, 13)]
    return host[:{ADDED_AFTER}] + forgotten + host[{ADDED_AFTER}:]


def main():
    for number, (op, answer, handle, data, key, info, checks) in enumerate(lines(), start=1):
        print(f"{{number}} {{op}} from pqc_session: {{answer}} handle={{handle}} data={{data}} key={{reference.size(key)}} info={{reference.size(info)}}{{checks}}")


if __name__ == "__main__":
    main()
''')
    print("wrote", ", ".join(sorted(p.name for p in HERE.iterdir() if p.name != "make.py" and p.is_file())))


if __name__ == "__main__":
    main()
