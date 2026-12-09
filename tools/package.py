#!/usr/bin/env python3
"""Package the PQC_encrypt extension for one program: only the actors it asks for, in the form its target needs.

    python3 tools/package.py --list
    python3 tools/package.py --target hosted --actors hasher --out ../my_app/pqc
    python3 tools/package.py --target nucleo --actors hasher --functions pqc_aes256_gcm --out ../my_board_app/pqc

docs/packaging.md explains how to use the result. In short:

WHY A TOOL
  1. A program should carry only what it uses. The board has 1 MB of flash and 128 KB of RAM, so a program
     that only encrypts must not also carry the signature code. The extension's supervisor lists its actors
     in its source, so a supervisor for a chosen set of actors has to be written for that set.
  2. On every target but the Nucleo the buffer functions are private: a program reaches the extension only
     through its actors. Silica's one visibility rule is `export`, and a function called from another module
     has to be exported, so the hosted package must be ONE module with only the supervisor's entry point
     exported. The sources stay one module per algorithm, and this tool merges them.

WHAT IT WRITES
  hosted   <out>/PqcEncrypt.silica: the supervisor, the chosen actors and every function they need, merged
           into one module. A function F of source module M is M_F there, and `M@F` is rewritten to match.
  nucleo   <out>/PqcEncrypt.silica (the supervisor) and a copy of each module the chosen actors and
           functions need, unmerged, with the functions exported, plus <out>/silica.config.lines: the
           modules in dependency order, to paste into the program's silica.config.
           With --functions and no --actors there is no supervisor: the program calls the functions itself.

An actor module announces itself to this tool with two comment lines:
    // pqc-actor id=:pqc_hasher behavior=serve
    // pqc-actor-does SHA-256, SHA-384, ...
Its short name is its module name without the `pqc_` prefix.
"""
import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIB = ROOT / "lib"
SUPERVISOR = "PqcEncrypt"
TEMPLATE = LIB / "PqcEncrypt.silica.in"
EXTERNAL = {"Supervisor"}  # modules a program supplies itself

USE_LINE = re.compile(r"^use\s+([^;]+);\s*\n", re.M)
EXPORT_LINE = re.compile(r"^export\s+[^;]+;\s*\n", re.M)
LICENSE = re.compile(r"\A\{-.*?-\}\n+", re.S)
FN_DEF = re.compile(r"^(?:fn|inline_fn|con_time_fn)\s+([A-Za-z_][A-Za-z0-9_]*)\(", re.M)
ACTOR_LINE = re.compile(r"^// pqc-actor id=(:\w+) behavior=(\w+)\s*$", re.M)
ACTOR_DOES = re.compile(r"^// pqc-actor-does (.+)$", re.M)


def fail(message):
    sys.exit(f"package.py: {message}")


def find_modules():
    return {p.stem: p for p in LIB.rglob("*.silica")}


def find_actors(files):
    """Short name -> the actor's module, registered name, behavior and one-line description."""
    actors = {}
    for name, path in sorted(files.items()):
        text = path.read_text()
        declared = ACTOR_LINE.search(text)
        if declared:
            does = ACTOR_DOES.search(text)
            actors[name.removeprefix("pqc_")] = {
                "module": name,
                "id": declared.group(1),
                "behavior": declared.group(2),
                "does": does.group(1).strip() if does else "",
            }
    return actors


def uses_of(text):
    names = []
    for m in USE_LINE.finditer(text):
        names += [n.strip() for n in m.group(1).split(",")]
    return names


def closure(files, roots):
    """The given modules and everything they use, dependencies first."""
    order, seen = [], set()

    def visit(name):
        if name in seen or name in EXTERNAL:
            return
        if name not in files:
            fail(f"module {name} is used but is not under lib/")
        seen.add(name)
        for dep in uses_of(files[name].read_text()):
            visit(dep)
        order.append(name)

    for root in roots:
        visit(root)
    return order


def supervisor_text(chosen):
    """The supervisor for the chosen actors, from the template."""
    text = TEMPLATE.read_text()
    width = max(len(a["id"]) for a in chosen)
    doc = "\n".join(f"//   {a['id'].ljust(width)}   {a['does']} ({a['module']}.silica)" for a in chosen)
    uses = "\n".join(f"use {a['module']};" for a in chosen)
    rows = ",\n".join(
        "            {\n"
        f"                id: {a['id']},\n"
        "                agent_type: :worker,\n"
        "                initial_state: { next: 1, keys: no_keys },\n"
        f"                behavior: {a['module']}@{a['behavior']},\n"
        "                restart: :permanent,\n"
        "                shutdown: 0,\n"
        "                flavor: :plain,\n"
        "                state_policy: state_policy(:keep_state_area)\n"
        "            }"
        for a in chosen
    )
    for marker, value in (("//@CHILDREN_DOC@", doc), ("//@USES@", uses), ("//@CHILD_ROWS@", rows)):
        if marker not in text:
            fail(f"{TEMPLATE.name} has no {marker} marker")
        text = text.replace(marker, value)
    return text


def merged_body(name, text, merged):
    """One module's text, ready to sit in the merged hosted module."""
    license_match = LICENSE.match(text)
    body = text[license_match.end():] if license_match else text
    is_supervisor = name == SUPERVISOR
    body = USE_LINE.sub("", body)
    if is_supervisor:
        # The supervisor keeps `use` only for the modules a program supplies, and keeps its own export.
        kept = [n for n in uses_of(text) if n in EXTERNAL]
        body = "".join(f"use {n};\n" for n in kept) + "\n" + body.lstrip("\n")
    else:
        body = EXPORT_LINE.sub("", body)
        for fn in sorted(set(FN_DEF.findall(body)), key=len, reverse=True):
            body = re.sub(r"(?<![@\w])%s\(" % re.escape(fn), f"{name}_{fn}(", body)
    for other in merged:
        if other != SUPERVISOR:
            body = re.sub(r"\b%s@([A-Za-z_][A-Za-z0-9_]*)" % re.escape(other), other + r"_\1", body)
    return re.sub(r"\n{3,}", "\n\n", body).strip("\n") + "\n"


def write_hosted(out, files, chosen):
    supervisor = supervisor_text(chosen)
    order = closure(files, [a["module"] for a in chosen])
    merged = order + [SUPERVISOR]
    license_match = LICENSE.match(supervisor)
    rule = "// " + "=" * 100
    parts = [
        license_match.group(0) if license_match else "",
        "// PqcEncrypt, packaged for hosted targets: the supervisor, its actors and their functions as one module.\n"
        "//\n"
        "// GENERATED by tools/package.py from the modules under lib/. Do not edit by hand: change the sources and\n"
        "// run the tool again (docs/packaging.md).\n"
        "//\n"
        "// Only the supervisor's entry point is exported. Every other function is private to this module, so a\n"
        "// program reaches the extension through its actors and cannot call the buffer functions directly.\n"
        "// A function of source module M named F is M_F here.\n"
        "//\n"
        "// Actors: " + ", ".join(a["id"] for a in chosen) + ".\n"
        "// Merged, dependencies first: " + ", ".join(merged) + ".\n\n",
    ]
    supervisor_body = merged_body(SUPERVISOR, supervisor, merged)
    # Silica wants `use`, `export` and `impl` ahead of every function, so the supervisor's declarations lead.
    first_fn = FN_DEF.search(supervisor_body).start()
    parts.append(supervisor_body[:first_fn])
    for name in order:
        parts.append(f"{rule}\n// From lib/{files[name].relative_to(LIB)}\n{rule}\n\n")
        parts.append(merged_body(name, files[name].read_text(), merged) + "\n")
    parts.append(f"{rule}\n// The supervisor (lib/{TEMPLATE.name})\n{rule}\n\n")
    parts.append(supervisor_body[first_fn:])
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{SUPERVISOR}.silica").write_text("".join(parts))
    return [f"{SUPERVISOR}.silica"], merged


def write_nucleo(out, files, chosen, functions):
    roots = [a["module"] for a in chosen] + functions
    order = closure(files, roots)
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for name in order:
        (out / f"{name}.silica").write_text(files[name].read_text())
        written.append(f"{name}.silica")
    if chosen:
        (out / f"{SUPERVISOR}.silica").write_text(supervisor_text(chosen))
        written.append(f"{SUPERVISOR}.silica")
    (out / "silica.config.lines").write_text("".join(f"{w}\n" for w in written))
    return written, order + ([SUPERVISOR] if chosen else [])


def main():
    parser = argparse.ArgumentParser(description="Package the PQC_encrypt extension for one program.")
    parser.add_argument("--target", choices=["hosted", "nucleo"], default="hosted",
                        help="hosted: one module, functions private (macOS, Linux). nucleo: separate modules, functions public.")
    parser.add_argument("--actors", default="all", help="comma-separated short names, 'all' or 'none' (default: all)")
    parser.add_argument("--functions", default="", help="nucleo only: function modules the program calls directly")
    parser.add_argument("--out", help="output directory (default: dist/<target>)")
    parser.add_argument("--list", action="store_true", help="list the actors and function modules, then stop")
    args = parser.parse_args()

    files = find_modules()
    actors = find_actors(files)
    actor_modules = {a["module"] for a in actors.values()}
    function_modules = sorted(n for n in files if n not in actor_modules)

    if args.list:
        print("Actors (--actors):")
        for short, a in actors.items():
            print(f"  {short:14} {a['id']:18} {a['does']}")
        print("Function modules (--functions, nucleo only):")
        for name in function_modules:
            needs = [d for d in closure(files, [name]) if d != name]
            print(f"  {name:18} {'needs ' + ', '.join(needs) if needs else 'needs nothing else'}")
        return

    if args.actors == "all":
        chosen = list(actors.values())
    elif args.actors == "none":
        chosen = []
    else:
        unknown = [n for n in args.actors.split(",") if n not in actors]
        if unknown:
            fail(f"no such actor: {', '.join(unknown)} (see --list)")
        chosen = [actors[n] for n in args.actors.split(",")]
    functions = [n for n in args.functions.split(",") if n]
    unknown = [n for n in functions if n not in function_modules]
    if unknown:
        fail(f"no such function module: {', '.join(unknown)} (see --list)")

    out = Path(args.out) if args.out else ROOT / "dist" / args.target
    if args.target == "hosted":
        if functions:
            fail("--functions is for the nucleo target: on hosted targets the functions are private")
        if not chosen:
            fail("a hosted package needs at least one actor")
        written, modules = write_hosted(out, files, chosen)
    else:
        if not chosen and not functions:
            fail("nothing to package: give --actors, --functions or both")
        written, modules = write_nucleo(out, files, chosen, functions)

    shown = out.relative_to(ROOT) if out.is_relative_to(ROOT) else out
    print(f"{args.target} package in {shown}: {', '.join(written)}")
    print(f"  actors: {', '.join(a['id'] for a in chosen) if chosen else 'none'}")
    print(f"  modules, dependencies first: {', '.join(modules)}")


if __name__ == "__main__":
    main()
