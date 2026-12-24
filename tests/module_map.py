"""MODULES.md: the map of agent_sentinel's modules, written from their imports.

Run from the repository's top folder:

    python tests/module_map.py --write    write MODULES.md again
    python tests/module_map.py            print it

tests/test_module_map.py fails when MODULES.md differs from what this writes, so the map is always the code's.
Each module is put in one group by its name (GROUPS); an import counts at the top of a module (it runs when
the module loads) or inside a function (it runs when that function is called, the usual way to break a cycle).
Only `from ... import` statements are read: a module loaded by name at run time (importlib.import_module, as
__main__ loads the command it runs) is not an arrow of the map.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "agent_sentinel"
OUTPUT = ROOT / "MODULES.md"

# (group, what it is, how a module's name places it there). The first that matches wins.
GROUPS = (
    ("cli", "Command line: one module per command, and their shared helpers", lambda name: name.startswith("cli_")
     or name in ("__main__",)),
    ("hooks", "Hook adapters: each host's events read and answered in its own format",
     lambda name: name.endswith("_hooks") or name in ("hook_state", "tool_guard")),
    ("hosts", "Host configuration: finding, wrapping and installing into each host's files",
     lambda name: name.endswith("_config") or name in ("clients", "hosts", "wrapping", "bridge", "plugins",
                                                       "config_file", "doctor_baseline", "client_run",
                                                       "control_plane")),
    ("proxy", "MCP proxy: the protocol, the messages both ways, the server it starts",
     lambda name: name.startswith("mcp_") or name in ("elicitation", "proxy_report", "server_probe", "server_env",
                                                      "launch", "containment", "pins", "definition_change",
                                                      "schema_check",
                                                      "arguments_check", "stderr_lines", "demo_server",
                                                      "uri_template")),
    ("scan", "Repository and advisory checks", lambda name: name in ("repo_scan", "advisories", "sarif", "packs",
                                                                    "fix_hints", "templates", "wallets",
                                                                    "project_runs", "carried_files", "advisory_file",
                                                                    "skill_files", "cyclonedx", "dependency_names", "other_archives", "pdf_text")),
    ("engine", "Decision engine: policy, command reader, secret guard, injection scanner, session and flows",
     lambda name: name in ("firewall", "policy", "commands", "leaks", "detector", "session", "session_limits",
                           "matchers", "tail_scan", "approvers", "allow_once", "shortened_options",
                           "command_scripts", "staged_files", "withheld_results")),
    ("audit", "Audit log and its hash chain", lambda name: name in ("auditlog", "audit_chain")),
    ("base", "Shared foundations: text, JSON, files, folders, errors",
     lambda name: name in ("__init__", "digests", "errors", "filelock", "home", "jsonutil", "policy_errors",
                           "textutil")),
)

# Modules that must load without any module of the command line (a test checks it in a fresh interpreter).
NO_COMMAND_LINE = ("textutil", "jsonutil", "errors", "policy_errors", "digests", "filelock", "home", "config_file",
                   "doctor_baseline", "server_probe", "auditlog", "detector", "leaks", "commands", "policy", "session",
                   "firewall", "tool_guard", "hook_state", "mcp_proxy", "claude_hooks", "codex_hooks",
                   "copilot_hooks", "cursor_hooks", "gemini_hooks", "qwen_hooks")


def group_of(name: str) -> str | None:
    """The group a module is in; None for a module no group names (test_module_map refuses one)."""
    return next((group for group, _, matches in GROUPS if matches(name)), None)


def imports() -> dict[str, tuple[set[str], set[str]]]:
    """Each module: (the package modules it imports at its top, those it imports only inside functions)."""
    names = {path.stem for path in PACKAGE.glob("*.py")}
    found: dict[str, tuple[set[str], set[str]]] = {}
    for path in sorted(PACKAGE.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        top: set[str] = set()
        every: set[str] = set()
        for nodes, into in ((tree.body, top), (list(ast.walk(tree)), every)):
            for node in nodes:
                if not isinstance(node, ast.ImportFrom):
                    continue
                if node.level == 1:
                    if node.module:
                        into.add(node.module.split(".")[0])
                    else:
                        into.update(alias.name for alias in node.names if alias.name in names)
                elif node.level == 0 and node.module and node.module.split(".")[0] == "agent_sentinel":
                    parts = node.module.split(".")
                    if len(parts) > 1:
                        into.add(parts[1])
                    else:
                        into.update(alias.name for alias in node.names if alias.name in names)
        top.discard(path.stem)
        every.discard(path.stem)
        found[path.stem] = (top & names, (every - top) & names)
    return found


def text() -> str:
    graph = imports()
    groups = {name: group_of(name) for name in graph}
    lines = [
        "# agent-sentinel: module map",
        "",
        "Written by `python tests/module_map.py --write` from the imports of `agent_sentinel/`; do not edit it by "
        "hand. `tests/test_module_map.py` fails when it is out of date, and checks that the modules listed under "
        "\"Load without the command line\" do. [ARCHITECTURE.md](ARCHITECTURE.md) explains how the parts work "
        "together. A module loaded by name at run time (`__main__` loads the command it runs so) is not an arrow "
        "here.",
        "",
        f"{len(graph)} modules in {len(GROUPS)} groups. An arrow is a group that imports another when it loads; "
        "the number is how many such imports there are.",
        "",
        "```mermaid",
        "flowchart TD",
    ]
    for group, title, _ in GROUPS:
        count = sum(1 for name in graph if groups[name] == group)
        lines.append(f'    {group}["{group}: {count} modules"]')
    edges: dict[tuple[str, str], int] = {}
    for name, (top, _) in graph.items():
        for target in top:
            key = (groups[name], groups[target])
            if key[0] != key[1]:
                edges[key] = edges.get(key, 0) + 1
    for (source, target), count in sorted(edges.items()):
        lines.append(f"    {source} -->|{count}| {target}")
    lines += ["```", "", "## Groups", "", "| Group | What it is | Modules |", "|---|---|---|"]
    for group, title, _ in GROUPS:
        members = ", ".join(f"`{name}`" for name in sorted(graph) if groups[name] == group)
        lines.append(f"| {group} | {title} | {members} |")
    lines += ["", "## Load without the command line", "",
              "These modules, and everything they import when they load, use no `cli_*` module, so the library, the "
              "proxy and a host's hook adapter that need them do not drag in the command line's code. (The "
              "`agent-sentinel hook` command itself runs through `__main__` and `cli_hook`, so a hook call still "
              "loads those two and `cli_common`.)", "",
              ", ".join(f"`{name}`" for name in NO_COMMAND_LINE) + ".", "",
              "## Each module", "",
              "Imported at load / imported inside functions / imported by (how many modules import it at load).", "",
              "| Module | Group | Imports at load | Imports inside functions | Imported by |", "|---|---|---|---|---|"]
    importers = {name: 0 for name in graph}
    for top, _ in graph.values():
        for target in top:
            importers[target] += 1
    for name in sorted(graph):
        top, lazy = graph[name]
        shown_top = ", ".join(sorted(top)) or "-"
        shown_lazy = ", ".join(sorted(lazy)) or "-"
        lines.append(f"| `{name}` | {groups[name]} | {shown_top} | {shown_lazy} | {importers[name]} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    if argv[1:] == ["--write"]:
        OUTPUT.write_bytes(text().encode("utf-8"))
        print(f"Wrote {OUTPUT}")
        return 0
    sys.stdout.write(text())
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
