#!/usr/bin/env python3
"""Package the PQC_encrypt extension for one program: only the actors it asks for, in the form its target needs.

    python3 tools/package.py --list
    python3 tools/package.py --target hosted --actors hasher --out ../my_app/pqc
    python3 tools/package.py --target nucleo --actors cipher --functions pqc_hkdf --out ../my_board_app/pqc

docs/packaging.md explains how to use the result. In short:

WHY A TOOL
  1. A program should carry only what it uses. The board has 1 MB of flash and 128 KB of RAM, so a program
     that only encrypts must not also carry the signature code. A supervisor names its children in its own
     source, so the supervisors for a chosen set of actors have to be written for that set.
  2. On every target but the Nucleo the buffer functions are private: a program reaches the extension only
     through its actors. Silica's one visibility rule is `export`, and a function called from another module
     has to be exported, so for hosted targets the actors and every function they need are merged into ONE
     module that exports only the actors' behaviors. The sources stay one module per algorithm.

THE SHAPE OF A PACKAGE
  PqcEncrypt             the extension's root supervisor (from lib/PqcEncrypt.silica.in)
    PqcDigests, ...      one supervisor per group that has a chosen actor (from lib/groups/<Group>.silica.in)
      the actors
  A group holds actors of one type. The root attaches the groups with add_child, from a helper its init starts,
  so they are attached again whenever the root is restarted.

WHAT IT WRITES, into <out>
  hosted   pqc_encrypt_actors.silica: the chosen actors and every function they need, merged. A function F
           of source module M is M_F there, and `M@F` is rewritten to match. Then the group supervisors and
           PqcEncrypt.silica.
  nucleo   a copy of each module the chosen actors and functions need, unmerged, with the functions exported,
           then the group supervisors and PqcEncrypt.silica.
           With --functions and no --actors there are no supervisors: the program calls the functions itself.
  both     silica.config.lines: the files in dependency order, to paste into the program's silica.config.

An actor module announces itself to this tool with two comment lines:
    // pqc-actor id=:pqc_hasher behavior=serve group=PqcDigests [needs=<short name>,...]
    // pqc-actor-does SHA-256, SHA-384, ...
Its short name is its module name without the `pqc_` prefix. `needs` names actors that must be in any package
that has this one; the tool adds them. A group template announces its registered name with
    // pqc-group id=:pqc_digests
"""
import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIB = ROOT / "lib"
SUPERVISOR = "PqcEncrypt"
ROOT_TEMPLATE = LIB / "PqcEncrypt.silica.in"
GROUPS_DIR = LIB / "groups"
MERGED = "pqc_encrypt_actors"
EXTERNAL = {"Supervisor"}  # modules a program supplies itself

USE_LINE = re.compile(r"^use\s+([^;]+);\s*\n", re.M)
EXPORT_LINE = re.compile(r"^export\s+[^;]+;\s*\n", re.M)
LICENSE = re.compile(r"\A\{-.*?-\}\n+", re.S)
FN_DEF = re.compile(r"^(?:fn|inline_fn|con_time_fn)\s+([A-Za-z_][A-Za-z0-9_]*)\(", re.M)
ACTOR_LINE = re.compile(r"^// pqc-actor id=(:\w+) behavior=(\w+) group=(\w+)(?: needs=([\w,]+))?\s*$", re.M)
ACTOR_DOES = re.compile(r"^// pqc-actor-does (.+)$", re.M)
GROUP_LINE = re.compile(r"^// pqc-group id=(:\w+)\s*$", re.M)
ROW_BLOCK = re.compile(r"//@ROW_BEGIN@\n(.*?)//@ROW_END@\n", re.S)


def fail(message):
    sys.exit(f"package.py: {message}")


# A board target's pack (docs/boards.md): boards/<board>/lib holds modules that replace the shared ones of the
# same name, and boards/<board>/package.conf holds the target's settings, as `name = value` lines. A hosted
# package uses lib/ alone and the defaults.
BOARDS = {"nucleo": ROOT / "boards" / "STM32-L476RG_raw", "esp32": ROOT / "boards" / "ESP32-S3_raw"}
PACKS = {target: board / "lib" for target, board in BOARDS.items()}
# actor_release: the release algorithm the extension's root supervisor is spawned with, which its actors take.
SETTINGS = {"actor_release": ":keep_last_message"}
RELEASE_ALGORITHMS = {":release_on_return", ":keep_last_message", ":track_recent_peak", ":release_when_idle", ":keep_high_water"}


def settings(target):
    values = dict(SETTINGS)
    conf = BOARDS[target] / "package.conf" if target in BOARDS else None
    if conf and conf.is_file():
        for n, line in enumerate(conf.read_text().splitlines(), 1):
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            name, eq, value = (x.strip() for x in line.partition("="))
            if not eq or name not in SETTINGS:
                fail(f"{conf}:{n}: expected one of {', '.join(SETTINGS)} = value")
            values[name] = value
    if values["actor_release"] not in RELEASE_ALGORITHMS:
        fail(f"actor_release {values['actor_release']} is not a release algorithm ({', '.join(sorted(RELEASE_ALGORITHMS))})")
    return values


def find_modules(target="hosted"):
    files = {p.stem: p for p in LIB.rglob("*.silica")}
    pack = PACKS.get(target)
    if pack and pack.is_dir():
        files.update({p.stem: p for p in pack.rglob("*.silica")})
    return files


def find_actors(files):
    """Short name -> the actor's module, registered name, behavior, group, needs and one-line description."""
    actors = {}
    for name, path in sorted(files.items()):
        text = path.read_text()
        declared = ACTOR_LINE.search(text)
        if declared:
            does = ACTOR_DOES.search(text)
            actors[name.removeprefix("pqc_")] = {
                "short": name.removeprefix("pqc_"),
                "module": name,
                "id": declared.group(1),
                "behavior": declared.group(2),
                "group": declared.group(3),
                "needs": declared.group(4).split(",") if declared.group(4) else [],
                "does": does.group(1).strip() if does else "",
                # An actor that passes secrets to another of its group starts with the group's hand-over token.
                "handover": "token_of(" in text,
            }
    return actors


def find_groups():
    """Group name -> its template text and registered name, in name order."""
    groups = {}
    for path in sorted(GROUPS_DIR.glob("*.silica.in")):
        text = path.read_text()
        declared = GROUP_LINE.search(text)
        if not declared:
            fail(f"{path.name} has no `// pqc-group id=...` line")
        groups[path.name.removesuffix(".silica.in")] = {"text": text, "id": declared.group(1), "path": path}
    return groups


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


def with_needed(actors, names):
    """The chosen actors plus the ones they need, each once, in the order first asked for."""
    chosen = []

    def add(short):
        if short not in actors:
            fail(f"no such actor: {short} (see --list)")
        if actors[short] not in chosen:
            chosen.append(actors[short])
            for needed in actors[short]["needs"]:
                add(needed)

    for name in names:
        add(name)
    return chosen


def fill(text, source, values):
    for marker, value in values.items():
        if marker not in text:
            fail(f"{source} has no {marker} marker")
        text = text.replace(marker, value)
    return text


def behavior_ref(actor, hosted):
    return f"{MERGED}@{actor['module']}_{actor['behavior']}" if hosted else f"{actor['module']}@{actor['behavior']}"


def group_text(name, group, members, hosted):
    """The supervisor of one group, with a row for each of its chosen actors."""
    text = group["text"]
    row = ROW_BLOCK.search(text)
    if not row:
        fail(f"{group['path'].name} has no //@ROW_BEGIN@ ... //@ROW_END@ block")
    rows = ",\n".join(
        row.group(1).rstrip("\n").replace("@ID@", a["id"]).replace("@BEHAVIOR@", behavior_ref(a, hosted))
        .replace("@KEYS@", "token_keys" if a["handover"] else "no_keys") for a in members
    )
    text = text[:row.start()] + rows + "\n" + text[row.end():]
    width = max(len(a["id"]) for a in members)
    doc = "\n".join(f"//   {a['id'].ljust(width)}   {a['does']} ({a['module']}.silica)" for a in members)
    uses = f"use {MERGED};" if hosted else "\n".join(f"use {a['module']};" for a in members)
    table = "List[{ id: int64, key: string }, mem(normal)]"
    tables = []
    if any(a["handover"] for a in members):
        tables.append(f"        token_keys: {table} <- [{{ id: 0, key: handover_token() }}];")
    if not all(a["handover"] for a in members):
        tables.append(f"        no_keys: {table} <- empty[{{ id: int64, key: string }}, mem(normal)]();")
    values = {"//@CHILDREN_DOC@": doc, "//@USES@": uses}
    if "//@KEY_TABLES@" in text:
        values["//@KEY_TABLES@"] = "\n".join(tables)
    return fill(text, group["path"].name, values)


def root_text(used_groups, release):
    """The root supervisor, with one add_child per group that has a chosen actor."""
    width = max(len(g["id"]) for _, g, _ in used_groups)
    doc = "\n".join(
        f"//   {g['id'].ljust(width)}   {name}: {', '.join(a['id'] for a in members)}" for name, g, members in used_groups
    )
    uses = "\n".join(f"use {name};" for name, _, _ in used_groups)
    reply = ("{ tag: :child_started | :ok | :children | :count | :child_info | :error, child: actor_ref, status: atom, "
             "children: List[{ id: atom, agent_type: :worker | :supervisor, child: actor_ref, restart: :permanent | :temporary | :transient }, mem(normal)], "
             "count: int64, child_info: { id: atom, agent_type: :worker | :supervisor, child: actor_ref, restart: :permanent | :temporary | :transient }, error: atom }")
    lines = []
    for i, (name, g, _) in enumerate(used_groups):
        lines.append(
            f"        added_{i}: {reply} <- call_supervisor(supervisor, {{ op: :add_child, child: {{ id: {g['id']}, agent_type: :supervisor, "
            f"initial_state: 0, behavior: {name}@{name}_child_start, restart: :permanent, shutdown: 0, flavor: :plain, "
            f"state_policy: state_policy(:keep_state_area) }} }} impl SupervisorMessage {{}});"
        )
    all_started = " and ".join(f"added_{i}.tag == :child_started" for i in range(len(used_groups)))
    lines.append(
        f"        _: atom <- case {all_started} of {{\n"
        "            true -> :pqc_done;\n"
        "            false -> fail_self(:pqc_group_not_attached)\n"
        "        }"
    )
    return fill(ROOT_TEMPLATE.read_text(), ROOT_TEMPLATE.name, {
        "//@GROUPS_DOC@": doc,
        "//@USES@": uses,
        "//@ATTACH@": "\n".join(lines),
        "//@GROUP_COUNT@": str(len(used_groups)),
        "@ACTOR_RELEASE@": release,
    })


def merged_body(name, text, merged):
    """One module's text, ready to sit in the merged hosted module."""
    license_match = LICENSE.match(text)
    body = text[license_match.end():] if license_match else text
    body = EXPORT_LINE.sub("", USE_LINE.sub("", body))
    for fn in sorted(set(FN_DEF.findall(body)), key=len, reverse=True):
        body = re.sub(r"(?<![@\w])%s\(" % re.escape(fn), f"{name}_{fn}(", body)
    for other in merged:
        body = re.sub(r"\b%s@([A-Za-z_][A-Za-z0-9_]*)" % re.escape(other), other + r"_\1", body)
    return re.sub(r"\n{3,}", "\n\n", body).strip("\n") + "\n"


def merged_module(files, chosen):
    order = closure(files, [a["module"] for a in chosen])
    license_match = LICENSE.match(files[order[0]].read_text())
    rule = "// " + "=" * 100
    exports = ", ".join(f"{a['module']}_{a['behavior']}/2" for a in chosen)
    parts = [
        license_match.group(0) if license_match else "",
        f"// {MERGED}: the actors of the PQC_encrypt extension and every function they need, as one module, for\n"
        "// hosted targets.\n"
        "//\n"
        "// GENERATED by tools/package.py from the modules under lib/. Do not edit by hand: change the sources and\n"
        "// run the tool again (docs/packaging.md).\n"
        "//\n"
        "// Only the actors' behaviors are exported, for the group supervisors to start. Every other function is\n"
        "// private to this module, so a program reaches the extension through its actors and cannot call the\n"
        "// buffer functions directly. A function of source module M named F is M_F here.\n"
        "//\n"
        "// Actors: " + ", ".join(a["id"] for a in chosen) + ".\n"
        "// Merged, dependencies first: " + ", ".join(order) + ".\n\n"
        f"export {exports};\n\n",
    ]
    for name in order:
        parts.append(f"{rule}\n// From lib/{files[name].relative_to(LIB)}\n{rule}\n\n")
        parts.append(merged_body(name, files[name].read_text(), order) + "\n")
    return "".join(parts).rstrip("\n") + "\n", order


def write_package(out, files, groups, chosen, functions, hosted, release):
    out.mkdir(parents=True, exist_ok=True)
    written, modules = [], []
    if hosted:
        text, modules = merged_module(files, chosen)
        (out / f"{MERGED}.silica").write_text(text)
        written.append(f"{MERGED}.silica")
    else:
        modules = closure(files, [a["module"] for a in chosen] + functions)
        for name in modules:
            (out / f"{name}.silica").write_text(files[name].read_text())
            written.append(f"{name}.silica")
    used_groups = []
    for name, group in groups.items():
        members = [a for a in chosen if a["group"] == name]
        if members:
            used_groups.append((name, group, members))
    for a in chosen:
        if a["group"] not in groups:
            fail(f"{a['module']} names group {a['group']}, which has no template under lib/groups/")
    for name, group, members in used_groups:
        (out / f"{name}.silica").write_text(group_text(name, group, members, hosted))
        written.append(f"{name}.silica")
    if used_groups:
        (out / f"{SUPERVISOR}.silica").write_text(root_text(used_groups, release))
        written.append(f"{SUPERVISOR}.silica")
    (out / "silica.config.lines").write_text("".join(f"{w}\n" for w in written))
    return written, modules, used_groups


def main():
    parser = argparse.ArgumentParser(description="Package the PQC_encrypt extension for one program.")
    parser.add_argument("--target", choices=["hosted", "nucleo", "esp32"], default="hosted",
                        help="hosted: functions private, merged with the actors (macOS, Linux). nucleo: separate modules, functions public, with the Nucleo pack's modules. esp32: separate modules, functions public, the shared modules.")
    parser.add_argument("--actors", default="all", help="comma-separated short names, 'all' or 'none' (default: all)")
    parser.add_argument("--functions", default="", help="board targets only: function modules the program calls directly")
    parser.add_argument("--out", help="output directory (default: dist/<target>)")
    parser.add_argument("--list", action="store_true", help="list the actors and function modules, then stop")
    args = parser.parse_args()

    files = find_modules(args.target)
    actors = find_actors(files)
    groups = find_groups()
    actor_modules = {a["module"] for a in actors.values()}
    function_modules = sorted(n for n in files if n not in actor_modules)

    if args.list:
        print("Actors (--actors):")
        for short, a in actors.items():
            needs = f" [brings {', '.join(a['needs'])}]" if a["needs"] else ""
            print(f"  {short:14} {a['id']:18} {a['group']:11} {a['does']}{needs}")
        print("Function modules (--functions, board targets only):")
        for name in function_modules:
            needs = [d for d in closure(files, [name]) if d != name]
            print(f"  {name:18} {'needs ' + ', '.join(needs) if needs else 'needs nothing else'}")
        return

    if args.actors == "all":
        chosen = with_needed(actors, list(actors))
    elif args.actors == "none":
        chosen = []
    else:
        chosen = with_needed(actors, args.actors.split(","))
    functions = [n for n in args.functions.split(",") if n]
    unknown = [n for n in functions if n not in function_modules]
    if unknown:
        fail(f"no such function module: {', '.join(unknown)} (see --list)")

    out = Path(args.out) if args.out else ROOT / "dist" / args.target
    hosted = args.target == "hosted"
    if hosted and functions:
        fail("--functions is for the board targets: on hosted targets the functions are private")
    if hosted and not chosen:
        fail("a hosted package needs at least one actor")
    if not chosen and not functions:
        fail("nothing to package: give --actors, --functions or both")
    written, modules, used_groups = write_package(out, files, groups, chosen, functions, hosted, settings(args.target)["actor_release"])

    shown = out.relative_to(ROOT) if out.is_relative_to(ROOT) else out
    print(f"{args.target} package in {shown}: {', '.join(written)}")
    print(f"  actors: {', '.join(a['id'] for a in chosen) if chosen else 'none'}")
    print(f"  groups: {', '.join(name for name, _, _ in used_groups) if used_groups else 'none'}")
    print(f"  modules, dependencies first: {', '.join(modules)}")
    from_pack = [m for m in modules if not files[m].is_relative_to(LIB)]
    if from_pack:
        print(f"  from the board pack: {', '.join(from_pack)}")


if __name__ == "__main__":
    main()
