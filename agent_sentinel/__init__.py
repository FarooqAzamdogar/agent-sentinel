"""agent-sentinel: a permission and prompt-injection firewall for AI agent tool calls.

Module map:

  The core: what a program that runs tools uses
    detector.py       finds prompt injection in text            (no dependencies)
    leaks.py          recognises secrets in calls, results and logs  (uses textutil, wallets)
    wallets.py        seed phrases, wallet keys and payment numbers, by their checksums (BIP-39, Base58Check, Luhn)
    arguments_check.py  arguments two JSON readers may take differently (a key in two spellings, a large integer)
    policy.py         decides allow / ask / block for a call    (uses detector for severities)
    matchers.py       the ways a policy judges one argument's value (pattern, one_of, path, url, ...)
    commands.py       what a Bash or PowerShell command line does, in classes (network, install, ...)
    command_scripts.py  the shell scripts a command line runs, read with it (a command section's "scripts")
    staged_files.py   the credential files a `git add` of everything would stage (a command section's "staging")
    policy_errors.py  error messages that help fix a policy file
    packs.py          the policy packs of `init --pack`: tool rules for common MCP servers, with their sources
    session.py        what the agent has read this session, for flow rules (memory or file store)
    session_limits.py session limits, approval memory, and what an approval question shows
    tail_scan.py      reads the end of the last delivered result with the start of the next (DET-5)
    filelock.py       operating-system file locks (audit log, session files)
    digests.py        SHA-256, BLAKE2b, HMAC and random hex for what a hook call loads, without hashlib
    audit_chain.py    the audit log's hash chain: writing, rotation, checking (audit verify)
    firewall.py       combines the three and writes the audit log   (the public core)
    tool_guard.py     guard(): the firewall around a tool function
    textutil.py       helpers shared by the above
    errors.py         CommandError, the error a command's input raises (no imports of its own)
    jsonutil.py       strict JSON reading (no repeated keys, NaN or Infinity), for every file and event
    stderr_lines.py   writes a line to stderr: never to stdout instead, never failing, never waiting (proxy)

  The MCP proxy
    mcp_proxy.py      puts the firewall in front of an MCP server
    mcp_protocol.py   what the proxy knows about MCP message shapes and protocol revisions; the closed table
                      of each revision's methods, and the capabilities and extensions the proxy implements
    pins.py           what the proxy remembers of tools, prompts, templates and instructions (pins file v2)
    definition_change.py  what a changed definition changed, in words: wider, narrower, a claim (pins diff)
    elicitation.py    what an elicitation may ask the user
    server_env.py     the environment the server is started with
    containment.py    keeping the server's processes in check (--contain: job object, process group; --sandbox)
    schema_check.py   tool arguments and results against the server's schemas; references outside a schema
    approvers.py      how the proxy asks a person to approve a call (dialog, command, elicitation)
    proxy_report.py   what the proxy tells the operator on stderr
    client_run.py     which run of the MCP client a proxy belongs to (proxy --session-group)
    uri_template.py   whether a URI may come from a quarantined resource template (RFC 6570)

  Claude Code and the Claude Agent SDK
    claude_hooks.py   the answers to Claude Code's hook events (tool calls, skill shell commands, MCP prompts,
                      elicitations, settings changes); claude_sdk_hooks() for the Agent SDK
    hook_state.py     rate-limit counts per session, in a file (hook mode)
    allow_once.py     allow-once codes: a call nobody could be asked about, allowed once by a person (every host)
    withheld_results.py  a tool result the proxy withheld, kept for a person to read and release (release)

  The other hosts (agents that run hooks)
    hosts.py          the table of hosts, and what their hook adapters share: one judgement for all of them
    codex_hooks.py    Codex CLI's hook contract: its events read in, its answers written out
    codex_config.py   Codex CLI's hook files: what `hook install codex` writes and `doctor` reads
    copilot_hooks.py  GitHub Copilot's hook contract: its events read in, its answers written out
    copilot_config.py GitHub Copilot's hook files: what `hook install copilot` writes and `doctor` reads
    cursor_hooks.py   Cursor's hook contract (experimental): its events read in, its answers written out
    cursor_config.py  Cursor's hooks files: what `hook install cursor` writes and `doctor` reads
    gemini_hooks.py   Gemini CLI's hook contract (experimental): its events read in, its answers written out
    gemini_config.py  Gemini CLI's settings file: what `hook install gemini` writes and `doctor` reads
    qwen_hooks.py     Qwen Code's hook contract (experimental): its events read in, its answers written out
    qwen_config.py    Qwen Code's settings file: what `hook install qwen` writes and `doctor` reads

  The command line
    __main__.py       the `agent-sentinel` command line: the parser, then one module per command
    cli_<command>.py  each command (cli_check.py, cli_wrap.py, cli_pins.py, ...)
    cli_common.py     what the commands share: exit codes, reading input, printing
    shortened_options.py  the shortened options of 0.5.0 that later options made ambiguous, kept
    auditlog.py       reading audit logs (report, explain, suggest, replay)
    fix_hints.py      how to allow a call that a rule blocked, or why no setting does (explain, report)
    home.py           the agent-sentinel home folder (~/.agent-sentinel)
    templates.py      the policies of `init --template`; the Claude Code tools the hook templates are held to
    server_probe.py   start a server and list its tools through the proxy (inspect, init --)
    clients.py        the MCP clients and where their configurations are
    config_file.py    reading and editing a client's configuration file safely
    wrapping.py       putting the proxy in front of one server entry, and taking it out
    bridge.py         the stdio bridge (mcp-remote, pinned) wrap --bridge starts for a remote server, declared once
    launch.py         what a server's launch command runs, and what is risky about it (doctor, wrap, pins)
    advisories.py     known-bad MCP packages and popular names, as dated data (goes stale between releases)
    advisory_file.py  the person's own additions to that list, from a file in agent-sentinel's folder
    control_plane.py  whether the agent can reach agent-sentinel's own files, and what can switch the Claude
                      Code hooks off or get in before them: settings, managed sources, mods, versions (doctor)
    doctor_baseline.py  doctor --save-baseline / --baseline: what was added or changed since
    plugins.py        the plugins and extensions installed for this account, and the servers and hooks they start
    repo_scan.py      what a repository's agent files hold: instructions, skills, hooks, MCP files (scan-repo)
    project_runs.py   what a project's build files run at install, make and git commit (trust)
    dependency_names.py  a project's dependencies named one letter away from another package (scan-repo)
    carried_files.py  what an archive, an Office file or a PDF holds that a skill carries (scan-repo)
    other_archives.py  what a 7z or a rar archive holds, read from its bytes (carried_files)
    pdf_text.py       the text a PDF draws, and which of it a reader does not see (carried_files)
    skill_files.py    what a skill's header and files hold beyond their text: its name, claims, hidden and
                      disguised files, encoded text, the hosts its scripts call (scan-repo)
    sarif.py          findings as a SARIF 2.1.0 log, for code scanning (--format sarif)
    cyclonedx.py      a folder's agent files, packages and remote servers as a CycloneDX 1.6 bill of materials
    demo_server.py    the deliberately poisoned server of `agent-sentinel demo`
"""

# Set before the imports below, so that a module can read it while the package is being imported.
__version__ = "0.72.0"

# The public names and the module each lives in. None of them is loaded until it is asked for (PEP 562,
# __getattr__ below): `agent-sentinel hook claude-code` starts anew for every event, and a start that
# loaded the whole core for a name nobody read would pay for it on every tool call.
_PUBLIC = {
    "BlockedError": "firewall", "CheckedResult": "firewall", "Decision": "firewall", "Firewall": "firewall",
    "FileSessionStore": "session", "MemorySessionStore": "session", "SessionStateError": "session",
    "Finding": "detector", "scan": "detector",
    "Policy": "policy", "PolicyError": "policy",
    "claude_sdk_hooks": "claude_hooks", "guard": "tool_guard", "printable": "textutil",
}

# The modules that `import agent_sentinel` alone made attributes of the package before 0.7.0, when it
# loaded them all: `agent_sentinel.firewall.Firewall` after a plain import still works.
_MODULES = frozenset({
    "audit_chain", "auditlog", "claude_hooks", "commands", "detector", "elicitation", "filelock", "firewall",
    "hook_state", "jsonutil", "leaks", "matchers", "mcp_protocol", "policy", "policy_errors", "session",
    "session_limits", "stderr_lines", "tail_scan", "templates", "textutil", "tool_guard",
})

__all__ = [
    "BlockedError", "CheckedResult", "Decision", "FileSessionStore", "Finding", "Firewall", "MemorySessionStore",
    "Policy", "PolicyError", "SessionStateError", "claude_sdk_hooks", "guard", "printable", "scan",
]


def _module(name: str):
    """The module of the package with this name, loaded if it was not."""
    import sys

    full_name = f"{__name__}.{name}"
    __import__(full_name)  # the import statement's own way in, so that `python -X importtime` times it
    return sys.modules[full_name]


def __getattr__(name: str):
    """Load a public name, or one of the modules above, the first time it is read; it is then kept."""
    if name in _PUBLIC:
        value = getattr(_module(_PUBLIC[name]), name)
    elif name in _MODULES:
        value = _module(name)
    else:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    """What the package has, whether loaded yet or not: its public names and the modules above with the rest."""
    return sorted({*globals(), *__all__, *_MODULES})
