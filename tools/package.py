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
READY_TEMPLATE = LIB / "PqcReady.silica.in"
READY = "PqcReady"
GROUPS_DIR = LIB / "groups"
MERGED = "pqc_encrypt_actors"
# Modules of Silica's standard library, which a program supplies itself: the supervisor trait, and on macOS the
# storage carrier that the key store keeps its file with (the (:backing) carrier, its log and its foreign wrappers).
EXTERNAL = {"Supervisor", "Carrier", "storelog", "dangerous_store", "dangerous_store_backing_carrier", "WireFormat", "wire_etf"}
STORE_LINE = re.compile(r"^// pqc-store id=(:\w+) behavior=(\w+) group=(\w+) owners=([\w:,]+)\s*$", re.M)
MODULE_LINE = re.compile(r"^module\s+\w+;\s*\n", re.M)
DANGEROUS = "dangerous_"

USE_LINE = re.compile(r"^use\s+([^;]+);\s*\n", re.M)
EXPORT_LINE = re.compile(r"^export\s+[^;]+;\s*\n", re.M)
LICENSE = re.compile(r"\A\{-.*?-\}\n+", re.S)
FN_DEF = re.compile(r"^(?:fn|inline_fn|con_time_fn)\s+([A-Za-z_][A-Za-z0-9_]*)\(", re.M)
ACTOR_LINE = re.compile(r"^// pqc-actor id=(:\w+) behavior=(\w+) group=(\w+)(?: needs=([\w,]+))?(?: state=(own))?(?: targets=(\w+))?\s*$", re.M)
ACTOR_DOES = re.compile(r"^// pqc-actor-does (.+)$", re.M)
GROUP_LINE = re.compile(r"^// pqc-group id=(:\w+)\s*$", re.M)
ROW_BLOCK = re.compile(r"//@ROW_BEGIN@\n(.*?)//@ROW_END@\n", re.S)


def fail(message):
    sys.exit(f"package.py: {message}")


# A board target's pack (docs/boards.md): boards/<board>/lib holds modules that replace the shared ones of the
# same name, and boards/<board>/package.conf holds the target's settings, as `name = value` lines. A hosted
# package uses lib/ alone and the defaults.
BOARDS = {"nucleo": ROOT / "boards" / "STM32-L476RG_raw", "esp32": ROOT / "boards" / "ESP32-S3_raw"}
# A host's pack (platforms/<platform>): platforms/<platform>/lib holds modules that replace the shared ones, as a
# board's does, and platforms/<platform>/dangerous_exposure_source the C behind its foreign functions. A hosted
# package is for one platform, the one this tool runs on unless --platform says otherwise.
# Linux on AArch64 and on x86-64 share one pack, platforms/linux: nothing in it depends on the processor.
PLATFORMS = {"macos-applesilicon": ROOT / "platforms" / "macos-applesilicon",
             "linux-aarch64": ROOT / "platforms" / "linux", "linux-x86_64": ROOT / "platforms" / "linux"}
PACKS = {target: board / "lib" for target, board in BOARDS.items()}
PACKS.update({platform: pack / "lib" for platform, pack in PLATFORMS.items()})


def this_platform():
    import platform
    if platform.system() == "Darwin":
        return "macos-applesilicon"
    return "linux-x86_64" if platform.machine() in ("x86_64", "AMD64") else "linux-aarch64"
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
        for p in pack.rglob("*.silica"):
            # A pack's module X takes the place of the shared X, and of the shared dangerous_X: a board does
            # without what makes the hosted one dangerous (the key store's (:backing) medium and FFI).
            files.pop(DANGEROUS + p.stem, None)
            files[p.stem] = p
    return files


def find_stores(files):
    """The stores for this target (the key store, and on hosts the partner store): for each its module, registered
    name, behavior, group, owners and the kinds each owner's records have."""
    stores = []
    for name, path in sorted(files.items()):
        declared = STORE_LINE.search(path.read_text())
        if declared:
            kinds = {}
            for owner, kind in (o.split(":") for o in declared.group(4).split(",")):
                kinds.setdefault(owner, []).append(kind)
            stores.append({"module": name, "id": declared.group(1), "behavior": declared.group(2), "group": declared.group(3),
                           "owners": list(kinds), "kinds": kinds, "dangerous": name.startswith(DANGEROUS)})
    return stores


def dangerous_name(name, dangerous):
    return DANGEROUS + name if dangerous else name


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
                # An actor whose state is its own, not a key table: the group's helper adds it with add_child and
                # the initial state its module's initial(token) makes.
                "own_state": declared.group(5) == "own",
                # An actor for some targets only (hosted: not the boards').
                "targets": declared.group(6) or "all",
                "does": does.group(1).strip() if does else "",
                # An actor that passes secrets to another of its group starts with the group's hand-over token.
                "handover": "token_of(" in text,
                # An actor that keeps its secrets in the key store where the package's store lists it as an owner.
                "store_client": ":pqc_key_store" in text,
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


def gets_token(actor, stores):
    """Whether an actor starts with the group's hand-over token. One that passes secrets to another of the group
    always does. One that keeps its secrets in the key store does only in a package whose store lists it as an
    owner; without the token it keeps its secrets itself."""
    if not actor["handover"]:
        return False
    if actor["store_client"]:
        return any(actor["short"] in st["owners"] for st in stores or [])
    return True


def group_text(name, group, members, hosted, stores=None):
    """The supervisor of one group, with a row for each of its chosen actors."""
    text = group["text"]
    row = ROW_BLOCK.search(text)
    if not row:
        fail(f"{group['path'].name} has no //@ROW_BEGIN@ ... //@ROW_END@ block")
    rows = ",\n".join(
        row.group(1).rstrip("\n").replace("@ID@", a["id"]).replace("@BEHAVIOR@", behavior_ref(a, hosted))
        .replace("@KEYS@", "token_keys" if gets_token(a, stores) else "no_keys") for a in members if not a["own_state"]
    )
    text = text[:row.start()] + rows + "\n" + text[row.end():]
    width = max(len(a["id"]) for a in members)
    doc = "\n".join(f"//   {a['id'].ljust(width)}   {a['does']} ({a['module']}.silica)" for a in members)
    uses = f"use {MERGED};" if hosted else "\n".join(f"use {a['module']};" for a in members)
    table = "List[{ id: int64, key: string }, mem(normal)]"
    tables = []
    if any(gets_token(a, stores) for a in members):
        tables.append(f"        token_keys: {table} <- [{{ id: 0, key: handover_token() }}];")
    if not all(gets_token(a, stores) for a in members):
        tables.append(f"        no_keys: {table} <- empty[{{ id: int64, key: string }}, mem(normal)]();")
    values = {"//@CHILDREN_DOC@": doc, "//@USES@": uses}
    if "//@KEY_TABLES@" in text:
        if stores:
            # With the key store, init lists no actor: a helper adds every actor with add_child and then the store.
            # Silica's runtime damages a supervisor's table, about two times in three, when a :dangerous child is
            # added with add_child to a supervisor that has children listed in init; with every child added
            # with add_child it does not (docs/needed-silica-changes.md, item 30).
            rows_at = text.index("] <- [\n", text.index("children: List["))
            rows_end = text.index("\n        ]\n", rows_at) + len("\n        ]")
            row_type = text[text.index("children: List[", text.index("fn init(")) + len("children: List["):rows_at].rsplit(",", 1)[0].strip()
            text = text[:rows_at] + f"] <- empty[{' '.join(row_type.split())}, mem(normal)]()" + text[rows_end:]
            tables = [f"        token: string <- handover_token();\n"
                      f"        me: actor_ref <- self();\n"
                      f"        attacher: actor_ref <- spawn(token, attach_children, stack_policy(0, :keep_last_message), state_policy(:keep_state_area));\n"
                      f"        _: boolean <- cast(attacher, me impl ActorMessage {{}});"]
            values["//@INIT_EFFECTS@"] = "mem(normal), concurrency"
            values["//@STORE_HELPER@"] = store_helper(stores, members, hosted)
            values["//@USES@"] = uses + "".join(f"\nuse {st['module']};" for st in stores)
        else:
            values["//@INIT_EFFECTS@"] = "mem(normal)"
            values["//@STORE_HELPER@"] = ""
        values["//@KEY_TABLES@"] = "\n".join(tables)
    text = fill(text, group["path"].name, values)
    if stores and any(st["dangerous"] for st in stores):
        text = rename_module(text, name, dangerous_name(name, True))
    return text


def rename_module(text, old, new):
    """The module renamed, and given its module line: a module that uses a dangerous_ one is dangerous_ itself
    (Silica's rule E4021)."""
    text = re.sub(r"(?<![\w@])%s(?![A-Za-z0-9])" % re.escape(old), new, text)
    license_match = LICENSE.match(text)
    at = license_match.end() if license_match else 0
    return text[:at] + f"module {new};\n\n" + text[at:]


def initial_ref(actor, hosted):
    return f"{MERGED}@{actor['module']}_initial" if hosted else f"{actor['module']}@initial"


def store_helper(stores, members, hosted):
    """The helper that adds the group's actors and then its stores, with the group's token, and asks each store to
    give the actors whose records it keeps their records back."""
    req = ("{ op: atom, id: int64, reply_to: atom, reply: actor_ref, answer: atom, data: string, key: string, info: string, "
           "nonce: string, length: int64, key_id: int64 }")
    tbl = "List[{ id: int64, key: string }, mem(normal)]"
    ref = "dangerous_actor_ref" if any(st["dangerous"] for st in stores) else "actor_ref"
    reply = ("{ tag: :child_started | :ok | :children | :count | :child_info | :error, child: actor_ref, status: atom, "
             "children: List[{ id: atom, agent_type: :worker | :supervisor, child: actor_ref, restart: :permanent | :temporary | :transient }, mem(normal)], "
             "count: int64, child_info: { id: atom, agent_type: :worker | :supervisor, child: actor_ref, restart: :permanent | :temporary | :transient }, error: atom }")
    lines = []
    for i, a in enumerate(members):
        if a["own_state"]:
            initial = f"{initial_ref(a, hosted)}(token)"
        else:
            initial = f"{{ next: 1, keys: {'token_keys' if gets_token(a, stores) else 'no_keys'} }}"
        lines.append(f"        added_{i}: {reply} <- call_supervisor(supervisor, {{ op: :add_child, child: {{ id: {a['id']}, agent_type: :worker, "
                     f"initial_state: {initial}, behavior: {behavior_ref(a, hosted)}, restart: :permanent, shutdown: 0, "
                     f"flavor: :plain, state_policy: state_policy(:keep_state_area) }} }} impl SupervisorMessage {{}});")
    for j, store in enumerate(stores):
        flavor = ":dangerous" if store["dangerous"] else ":plain"
        lines.append(f"        added_store_{j}: {reply} <- call_supervisor(supervisor, {{ op: :add_child, child: {{ id: {store['id']}, agent_type: :worker, "
                     f"initial_state: {{ token: token, id: \"\", phase: :closed, gen: 0, next_seq: 0, mark: 0, live: nothing, found: nothing, queue: waiting, car: carriers, keks: nothing, idle: idle }}, "
                     f"behavior: {store['module']}@{store['behavior']}, restart: :permanent, shutdown: 0, flavor: {flavor}, state_policy: state_policy(:keep_state_area) }} }} impl SupervisorMessage {{}});")
    started = " and ".join([f"added_{i}.tag == :child_started" for i in range(len(members))] +
                           [f"added_store_{j}.tag == :child_started" for j in range(len(stores))])
    lines.append(f"        _: atom <- case {started} of {{\n"
                 "            true -> :pqc_done;\n"
                 "            false -> fail_self(:pqc_group_not_attached)\n"
                 "        }")
    # Each store is asked to give each owner its records back, kind by kind, with a plain cast to the reference
    # add_child answered: a registered name of a :dangerous child may not be usable yet when add_child answers,
    # and a registered cast to a name nobody holds fails the actor that cast it. The store hands the records to
    # the owners by their names, which were added before it.
    for j, store in enumerate(stores):
        for a in members:
            for kind in store["kinds"].get(a["short"], []):
                lines.append(f"        _: boolean <- cast(added_store_{j}.child, (:pqc, {{ op: :pqc_store_restore, id: 0, reply_to: {a['id']}, reply: self(), answer: :none, data: \"\", key: \"\", info: \"\", nonce: token, length: {kind}, key_id: 0 }}) impl ActorMessage {{}})")
    store = {"id": " and ".join(st["id"] for st in stores), "module": ", ".join(f"{st['module']}.silica" for st in stores)}
    body = ";\n".join(lines)
    return f"""// The group's actors and its stores, {store['id']} ({store['module']}), which keep the long-term secrets
// of some of them and the partner protocol's records (docs/key-store.md). A store's state is not a key table, so it cannot be a row of init's list;
// and on a host it is a :dangerous child, which Silica's runtime cannot yet add to a supervisor that has children
// listed in init without damaging its table (docs/needed-silica-changes.md, item 30). So init lists none, and this
// helper, which init starts with the group's token, adds every actor and then the store with add_child, and then
// asks the store to give the actors whose secrets it keeps their secrets back. init runs at every
// start of this supervisor, so all of them are added again after a restart; a restart of one of them alone is
// the supervisor's, with the same token. PqcReady waits until every child is added.
fn attach_children(supervisor: actor_ref, token: string) -> (:no_reply, string) {{
    sequence proc[concurrency, mem(normal)]
        token_keys: {tbl} <- [{{ id: 0, key: token }}];
        no_keys: {tbl} <- empty[{{ id: int64, key: string }}, mem(normal)]();
        nothing: {tbl} <- empty[{{ id: int64, key: string }}, mem(normal)]();
        waiting: List[{req}, mem(normal)] <- empty[{req}, mem(normal)]();
        idle: {req} <- {{ op: :none, id: 0, reply_to: :none, reply: self(), answer: :none, data: "", key: "", info: "", nonce: "", length: 0, key_id: 0 }};
        carriers: List[{ref}, mem(normal)] <- empty[{ref}, mem(normal)]();
{body}
    produces
        pure (:no_reply, token)
    end
}}"""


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
    text = fill(ROOT_TEMPLATE.read_text(), ROOT_TEMPLATE.name, {
        "//@GROUPS_DOC@": doc,
        "//@USES@": uses,
        "//@ATTACH@": "\n".join(lines),
        "@ACTOR_RELEASE@": release,
    })
    if any(name.startswith(DANGEROUS) for name, _, _ in used_groups):
        text = rename_module(text, SUPERVISOR, dangerous_name(SUPERVISOR, True))
    return text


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


def external_uses(files, order):
    """The use line for the modules of Silica's standard library that the merged modules use, if any."""
    names = sorted({n for name in order for n in uses_of(files[name].read_text()) if n in EXTERNAL})
    return f"use {', '.join(names)};\n\n" if names else ""


def merged_module(files, chosen):
    order = closure(files, [a["module"] for a in chosen])
    license_match = LICENSE.match(files[order[0]].read_text())
    rule = "// " + "=" * 100
    exports = ", ".join([f"{a['module']}_{a['behavior']}/2" for a in chosen] +
                        [f"{a['module']}_initial/1" for a in chosen if a["own_state"]])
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
        + external_uses(files, order)
        + f"export {exports};\n\n",
    ]
    for name in order:
        parts.append(f"{rule}\n// From lib/{files[name].relative_to(LIB)}\n{rule}\n\n")
        parts.append(merged_body(name, files[name].read_text(), order) + "\n")
    return "".join(parts).rstrip("\n") + "\n", order


def members_ready(used_groups, stores):
    """PqcReady's waits for every group to have all its children: its actors, and the stores in its group."""
    def chain(fn, arg, lookup):
        body = ":pqc_done"
        for name, g, members in reversed(used_groups):
            want = len(members) + sum(1 for st in stores if g["path"].name == f"{st['group']}.silica.in")
            body = f"case {lookup}({arg}, {g['id']}) >= {want} of {{\n        true -> {indent(body)};\n        false -> {fn}({arg})\n    }}"
        return body
    root_type, child_type = "supervisor_ref", "actor_ref"
    return (f"fn members_ready(root: {root_type}) -> atom {{\n    {chain('members_ready', 'root', 'members_of')}\n}}\n\n"
            f"fn child_members_ready(extension: {child_type}) -> atom {{\n    {chain('child_members_ready', 'extension', 'child_members_of')}\n}}")


def indent(text):
    return text.replace("\n", "\n    ")


def merged_store(files, store):
    """The hosted key store and the functions it needs, as one module that exports only its behavior; its
    foreign bindings stay a module of their own."""
    order = [m for m in closure(files, [store["module"]]) if m != store["module"] and not m.startswith(DANGEROUS)]
    order.append(store["module"])
    foreign = [m for m in closure(files, [store["module"]]) if m.startswith(DANGEROUS) and m != store["module"]]
    license_match = LICENSE.match(files[store["module"]].read_text())
    rule = "// " + "=" * 100
    parts = [
        license_match.group(0) if license_match else "",
        f"// {store['module']}: the {'key' if store['id'] == ':pqc_key_store' else 'partner'} store of the PQC_encrypt extension and every function it needs, as one module.\n"
        "//\n"
        "// GENERATED by tools/package.py from the modules under lib/. Do not edit by hand: change the sources and\n"
        "// run the tool again (docs/packaging.md). Only the store's behavior is exported, for the group PqcKeys to\n"
        "// start. A function of source module M named F is M_F here.\n"
        "// Merged, dependencies first: " + ", ".join(order) + ".\n\n",
        f"module {store['module']};\n\n",
        "".join(f"use {u};\n" for u in [u for u in uses_of(files[store["module"]].read_text()) if u in EXTERNAL] + foreign) + "\n",
        f"export {store['module']}_{store['behavior']}/2;\n\n",
    ]
    for name in order:
        parts.append(f"{rule}\n// From {files[name].relative_to(ROOT)}\n{rule}\n\n")
        parts.append(MODULE_LINE.sub("", merged_body(name, files[name].read_text(), order)) + "\n")
    return "".join(parts).rstrip("\n") + "\n", foreign


def write_package(out, files, groups, chosen, functions, hosted, release):
    out.mkdir(parents=True, exist_ok=True)
    # The files an earlier package in this directory wrote, which this one may not write again (a package for
    # another platform names its group and root dangerous_ or not): only those its silica.config.lines names.
    earlier = (out / "silica.config.lines").read_text().split() if (out / "silica.config.lines").is_file() else []
    written, modules = [], []
    stores = [st for st in find_stores(files) if any(a["short"] in st["owners"] for a in chosen)]
    if hosted:
        text, modules = merged_module(files, chosen)
        (out / f"{MERGED}.silica").write_text(text)
        written.append(f"{MERGED}.silica")
        merged = []
        for store in stores:
            store_text, foreign = merged_store(files, store)
            for name in foreign:
                if f"{name}.silica" not in written:
                    (out / f"{name}.silica").write_text(files[name].read_text())
                    written.append(f"{name}.silica")
                    modules = modules + [name]
            (out / f"{store['module']}.silica").write_text(store_text)
            written.append(f"{store['module']}.silica")
            modules = modules + [store["module"]]
            merged.append(dict(store, behavior=f"{store['module']}_{store['behavior']}"))
        stores = merged
    else:
        modules = closure(files, [a["module"] for a in chosen] + functions + [st["module"] for st in stores])
        for name in modules:
            (out / f"{name}.silica").write_text(files[name].read_text())
            written.append(f"{name}.silica")
    used_groups = []
    for name, group in groups.items():
        members = [a for a in chosen if a["group"] == name]
        if members:
            group_stores = [st for st in stores if st["group"] == name]
            used_groups.append((dangerous_name(name, any(st["dangerous"] for st in group_stores)), group, members, group_stores, name))
    for a in chosen:
        if a["group"] not in groups:
            fail(f"{a['module']} names group {a['group']}, which has no template under lib/groups/")
    for name, group, members, group_stores, source_name in used_groups:
        text = group_text(source_name, group, members, hosted, group_stores)
        (out / f"{name}.silica").write_text(text)
        written.append(f"{name}.silica")
    used_groups = [(name, group, members) for name, group, members, _, _ in used_groups]
    if used_groups:
        root = dangerous_name(SUPERVISOR, any(name.startswith(DANGEROUS) for name, _, _ in used_groups))
        (out / f"{root}.silica").write_text(root_text(used_groups, release))
        written.append(f"{root}.silica")
        (out / f"{READY}.silica").write_text(fill(READY_TEMPLATE.read_text(), READY_TEMPLATE.name, {
            "//@GROUP_COUNT@": str(len(used_groups)), "@ACTOR_RELEASE@": release, "@ROOT@": root,
            "//@MEMBERS_READY@": members_ready(used_groups, stores)}))
        written.append(f"{READY}.silica")
    for name in earlier:
        if name not in written and "/" not in name and name.endswith(".silica") and (out / name).is_file():
            (out / name).unlink()
    (out / "silica.config.lines").write_text("".join(f"{w}\n" for w in written))
    # The modules of Silica's standard library this package needs besides Supervisor, in dependency order: the
    # program lists them in its silica.config before the package's (tools/build_app.sh copies them from Silica).
    medium = []
    if any(st["dangerous"] for st in stores):
        # The (:backing) carrier; the memory form of the store keeps its log in an actor of its own.
        medium = ["Carrier", "storelog", "dangerous_store", "dangerous_store_backing_carrier"]
    # The ETF wire format, which carries bytes between strings and buffers without a type conversion (pqc_strings,
    # the stores).
    if any("wire_etf" in uses_of(files[m].read_text()) for m in modules if m in files):
        medium = ["WireFormat", "wire_etf"] + medium
    (out / "stdlib.lines").write_text("".join(f"{m}.silica\n" for m in medium))
    return written, modules, used_groups


def main():
    parser = argparse.ArgumentParser(description="Package the PQC_encrypt extension for one program.")
    parser.add_argument("--target", choices=["hosted", "nucleo", "esp32"], default="hosted",
                        help="hosted: functions private, merged with the actors (macOS, Linux). nucleo: separate modules, functions public, with the Nucleo pack's modules. esp32: separate modules, functions public, the shared modules.")
    parser.add_argument("--actors", default="all", help="comma-separated short names, 'all' or 'none' (default: all)")
    parser.add_argument("--functions", default="", help="board targets only: function modules the program calls directly")
    parser.add_argument("--platform", choices=sorted(PLATFORMS), help="hosted only: the host the package is for (default: this one)")
    parser.add_argument("--out", help="output directory (default: dist/<target>)")
    parser.add_argument("--list", action="store_true", help="list the actors and function modules, then stop")
    args = parser.parse_args()

    platform = args.platform or this_platform()
    files = find_modules(platform if args.target == "hosted" else args.target)
    actors = find_actors(files)
    if args.target != "hosted":
        # Actors for the hosts only (the partner protocol, until it fits on the boards) are not offered here.
        actors = {k: a for k, a in actors.items() if a["targets"] in ("all", args.target)}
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
    print(f"{args.target} package{' for ' + platform if hosted else ''} in {shown}: {', '.join(written)}")
    print(f"  actors: {', '.join(a['id'] for a in chosen) if chosen else 'none'}")
    print(f"  groups: {', '.join(name for name, _, _ in used_groups) if used_groups else 'none'}")
    print(f"  modules, dependencies first: {', '.join(modules)}")
    from_pack = [m for m in modules if not files[m].is_relative_to(LIB)]
    if from_pack:
        print(f"  from the {'platform' if hosted else 'board'} pack: {', '.join(from_pack)}")


if __name__ == "__main__":
    main()
