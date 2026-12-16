# agent-sentinel: system flow and software requirements

This document shows how agent-sentinel works from end to end, and states what it must do (a software
requirements specification, SRS). The diagrams are written in Mermaid, which GitHub draws in place.
[GUIDE.md](GUIDE.md) is the reference for every option, and GUIDE.md the short version; this document is the map.

Contents

1. [Purpose and scope](#1-purpose-and-scope)
2. [The system in one picture](#2-the-system-in-one-picture)
3. [End-to-end flow: from install to audit](#3-end-to-end-flow-from-install-to-audit)
4. [One tool call through the MCP proxy](#4-one-tool-call-through-the-mcp-proxy)
5. [One tool call through a hook](#5-one-tool-call-through-a-hook)
6. [The life of a tool definition (pins and rug pulls)](#6-the-life-of-a-tool-definition-pins-and-rug-pulls)
7. [Components](#7-components)
8. [Users and use cases](#8-users-and-use-cases)
9. [Functional requirements](#9-functional-requirements)
10. [Non-functional requirements](#10-non-functional-requirements)
11. [Data the system keeps](#11-data-the-system-keeps)
12. [Constraints and things it does not do](#12-constraints-and-things-it-does-not-do)

## 1. Purpose and scope

AI coding agents (Claude Code, Codex CLI, GitHub Copilot, Cursor, Gemini CLI, Qwen Code) run shell
commands, edit files and call tools on MCP servers. A tool's description or result can carry
instructions written by someone else (prompt injection); a server can change its tools after you
approved them (a rug pull); and an agent can delete work or send a secret out by mistake.

agent-sentinel sits between the agent and what it acts on, and decides each action against a policy
file you control: **allow**, **ask a person**, or **block**. It does this in three ways:

| Way in | Where it sits | What it sees |
|---|---|---|
| MCP proxy (`agent-sentinel proxy`) | between an MCP client and one MCP server, over stdio | every JSON-RPC message both ways |
| Hooks (`agent-sentinel hook HOST`) | called by the agent before and after each tool call | the agent's own tools: shell, file edits, web fetches, MCP calls |
| Library (`Firewall`, `guard()`) | inside your own Python agent | each tool call your code makes |

Around these sit the checks you run yourself: `scan-repo` (risky agent files in a repository),
`doctor` and `clients` (is everything protected), `report`, `explain`, `replay` and `audit verify` (what
happened, and can the log be trusted).

Out of scope: it is not a sandbox, an antivirus or a model-based classifier, and it makes no compliance
claims. See [section 12](#12-constraints-and-things-it-does-not-do).

## 2. The system in one picture

```mermaid
flowchart LR
    user([Developer])
    admin([Admin / security team])
    subgraph host["AI coding agent (Claude Code, Codex, Copilot, Cursor, Gemini CLI, Qwen Code)"]
        model[Model]
        tools[Built-in tools: shell, edit, fetch]
        mcpclient[MCP client]
    end
    subgraph sentinel["agent-sentinel (local, offline, standard-library Python)"]
        hooks[Hook adapters]
        proxy[MCP proxy]
        engine["Decision engine: policy, command reader, secret guard, injection scanner, flow rules"]
        state[("~/.agent-sentinel: pins, hook state, grants, stop switch")]
        audit[("Audit log: JSONL, hash chain, optional HMAC")]
    end
    server[MCP server]
    world[(Files, network, cloud)]

    user -- prompt --> model
    model --> tools
    model --> mcpclient
    tools -- "before / after each call" --> hooks
    mcpclient -- "JSON-RPC over stdio" --> proxy
    proxy -- "checked messages" --> server
    hooks --> engine
    proxy --> engine
    engine <--> state
    engine --> audit
    tools -- "allowed actions only" --> world
    server --> world
    admin -- "policy.json, managed settings" --> engine
    user -- "approve / allow-once / stop / resume" --> engine
```

## 3. End-to-end flow: from install to audit

```mermaid
flowchart TD
    A[Install: pipx or uv tool install agent-sentinel-mcp] --> B[agent-sentinel init: write a policy from a template]
    B --> C{How does your agent use tools?}
    C -- MCP servers --> D[agent-sentinel wrap --client NAME: shows a diff, --apply writes it after a backup]
    C -- built-in tools --> E[agent-sentinel hook install HOST: shows the change, --apply writes it]
    D --> F[agent-sentinel doctor / clients: is every server and hook in place?]
    E --> F
    F --> G[Restart the agent]
    G --> H[Agent works; every tool call is decided: allow, ask or block]
    H --> I[(Audit log)]
    I --> J[report / explain: what was blocked and how to fix a false alarm]
    J --> K{Change the policy?}
    K -- yes --> L[check, test, replay: try the new policy on past calls]
    L --> M[validate, then deploy the policy]
    M --> H
    K -- no --> H
    I --> N[audit verify: the hash chain is intact]
    subgraph ci[In CI]
        O[scan-repo --format sarif] --> P[GitHub code scanning]
        Q[agent-sentinel test: policy test cases] --> R[Pass / fail]
    end
    M -.-> Q
```

Emergency controls work at any point: `agent-sentinel stop` refuses every tool call in every hook and
proxy until a person runs `resume` in a terminal; `allow-once` lets one refused call through by the code
its refusal gave.

## 4. One tool call through the MCP proxy

The proxy checks a `tools/call` in a fixed order. Each refusal writes one audit record and tells the
agent a neutral sentence with a reference (so the agent cannot learn the rule to get around it).

```mermaid
sequenceDiagram
    autonumber
    participant C as MCP client (agent)
    participant P as agent-sentinel proxy
    participant H as Person (approval)
    participant S as MCP server
    participant L as Audit log

    C->>P: tools/call {name, arguments}
    P->>P: 1 Quarantine: tool removed, changed or never listed?
    P->>P: 2 Schema: arguments against the tool's inputSchema
    P->>P: 3 Arguments readable as JSON?
    P->>P: 4 Secret guard: does the call carry a key or token?
    P->>P: 5 Policy: deny rules, command rules, allow rules, flow rules
    P->>P: 6 Approval memory, 7 rate and session limits
    alt verdict is block
        P->>L: record (rule, reason, reference)
        P-->>C: error with a neutral sentence and the reference
    else verdict is ask
        P->>H: approval question (terminal, desktop dialog or MCP elicitation)
        H-->>P: yes / no (no answer = no)
    end
    P->>S: tools/call (only if allowed)
    S-->>P: result
    P->>P: 10 Output schema, injection scan, secrets in results, cleaning, flow marks
    P->>L: record
    P-->>C: checked result (or withheld, with the reason)
```

Every other MCP message has a row in GUIDE.md's table
([What the proxy does with each MCP message](GUIDE.md#what-the-proxy-does-with-each-mcp-message)):
tool, prompt and resource lists are scanned and pinned; requests from the server (sampling, elicitation,
roots) are checked against `server_requests`; methods outside the known protocol revisions are refused.

## 5. One tool call through a hook

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent (Claude Code, Codex, ...)
    participant K as agent-sentinel hook HOST
    participant E as Decision engine
    participant L as Audit log

    A->>K: PreToolUse event (JSON on stdin): tool name, input, session, cwd
    K->>K: stop switch on? -> deny
    K->>E: decide(tool, input)
    E->>E: shell commands: read the command line (bash, PowerShell, cmd) into what it does: delete, send out, read secrets, write agent config, install, obfuscate
    E->>E: file paths: protected agent folders, credentials, outside the project
    E->>E: secret guard, policy rules, flow marks of the session
    E-->>K: allow / ask / block, with a reason
    K->>L: record
    K-->>A: the host's own answer format (permissionDecision, exit code, ...)
    Note over A,K: After the call, PostToolUse sends the result: it is scanned for injection and secrets, and the session is marked (for example "has read untrusted text"), so a later call that sends data out can be asked about.
```

If the hook cannot run or cannot read the event, it fails closed where the host allows it; GUIDE.md
section of each host says how that host behaves.

## 6. The life of a tool definition (pins and rug pulls)

```mermaid
stateDiagram-v2
    [*] --> Listed: server lists a tool
    Listed --> Scanned: injection scanner reads name, description, schema
    Scanned --> Removed: scanner finds what the policy blocks
    Scanned --> Pinned: first time seen (hash kept, in --pins FILE across restarts)
    Pinned --> Pinned: listed again, same definition
    Pinned --> Quarantined: definition or server instructions changed (rug pull)
    Quarantined --> Pinned: a person runs "pins accept" on a terminal
    Pinned --> Old: --pin-max-age passed
    Old --> Pinned: pins renew
    Removed --> [*]
```

A call to a quarantined tool, or to a tool no list of this session showed, is refused whatever the policy
allows.

## 7. Components

```mermaid
flowchart TB
    subgraph entry[Entry points]
        cli[cli_*.py: init, wrap, doctor, scan-repo, report, replay, ...]
        hookmods[claude_hooks, codex_hooks, copilot_hooks, cursor_hooks, gemini_hooks, qwen_hooks]
        proxymods[mcp_proxy, mcp_protocol, bridge]
        lib[firewall: Firewall, guard]
    end
    subgraph decide[Decision engine]
        policy[policy, templates, packs, matchers]
        commands[commands: shell command reader]
        leaks[leaks, wallets: secret guard]
        detector[detector, textutil: injection scanner]
        session[session, hook_state: flow marks and limits]
        approvers[approvers, elicitation, allow_once]
    end
    subgraph keep[What it keeps]
        pins[pins, digests]
        auditlog[auditlog, audit_chain]
        home[home, filelock, config_file]
    end
    subgraph checks[Checks you run]
        reposcan[repo_scan, sarif]
        doctor[cli_doctor, clients, launch, advisories]
    end
    hookmods --> decide
    proxymods --> decide
    lib --> decide
    cli --> decide
    cli --> checks
    decide --> keep
```

## 8. Users and use cases

| Actor | Goals |
|---|---|
| Developer | Let the agent work without prompts for safe actions; be asked before risky ones; never lose files or leak keys; see why something was blocked. |
| Team lead / admin | Give every developer the same policy (managed settings), keep a log that can be checked, test policy changes in CI. |
| Security reviewer | Check a repository's agent files before an agent reads them; read SARIF results in code scanning; verify audit logs. |
| MCP server author | See how a proxy reads their server (`inspect`), and keep tool definitions stable. |
| The agent itself | An untrusted actor: everything it sends is checked, and nothing it writes can weaken its own guard. |

```mermaid
flowchart LR
    dev([Developer]) --> uc1((Protect an agent))
    dev --> uc2((Approve or refuse a call))
    dev --> uc3((Understand a block))
    dev --> uc4((Stop everything now))
    admin([Admin]) --> uc5((Roll out a managed policy))
    admin --> uc6((Test policy changes in CI))
    admin --> uc7((Verify the audit log))
    rev([Security reviewer]) --> uc8((Scan a repository's agent files))
    rev --> uc7
    author([Server author]) --> uc9((Inspect a server through the proxy))
```

## 9. Functional requirements

Each requirement names where it is tested. "Shall" is a requirement; GUIDE.md gives the details.

### 9.1 Deciding tool calls

| ID | Requirement | Tests |
|---|---|---|
| FR-1 | The system shall decide each tool call as allow, ask or block from a JSON policy file, with deny rules taking precedence over allow rules. | `test_policy`, `test_firewall` |
| FR-2 | When the answer is "ask" and no person can be asked, the system shall block. | `test_approvers`, `test_claude_hooks` |
| FR-3 | The system shall read shell command lines (bash and sh, PowerShell, cmd), including quoting, substitutions, wrappers (`env`, `xargs`, `eval`, `sudo`) and inline code, into what they do: delete, send data out, read credentials, write agent configuration, install, persist, obfuscate. | `test_commands`, `test_shell_forms`, `test_inline_code`, `test_sending_programs`, `test_reader_small_forms` |
| FR-4 | A command line the reader cannot read with confidence shall be asked about, never silently allowed. | `test_commands` |
| FR-5 | The system shall block writes to the agents' own configuration and hook files, and to its own files, from the agent. | `test_policy_hardening`, `test_own_commands` |
| FR-6 | The system shall find API keys, tokens and private keys in tool arguments and results, also when encoded (base64, hex, URL encoding, written-out escapes) or split across calls, and shall block them in calls and redact them in results. | `test_leaks`, `test_secret_disguises`, `test_secret_parts`, `test_token_formats` |
| FR-7 | The system shall scan tool descriptions, results, prompts and resources for prompt injection and hidden text (control characters, Unicode tags, bidi controls, terminal escapes) and clean what it passes on. | `test_detector`, `test_integration` |
| FR-8 | Flow rules shall mark a session that has read untrusted or secret data, so that a later call that sends data out can be asked about or blocked. | `test_flows`, `test_session` |
| FR-9 | Rate limits and session limits (calls, time) shall be enforced outside the agent. | `test_session` |

### 9.2 MCP proxy

| ID | Requirement | Tests |
|---|---|---|
| FR-10 | The proxy shall support MCP revisions 2024-11-05 to 2025-11-25 and 2026-07-28, and refuse methods outside the known table unless named with `--allow-method`. | `test_protocol` |
| FR-11 | The proxy shall pin tool, prompt and template definitions and server instructions, and quarantine any that change (rug pull) until a person accepts the change. | `test_proxy_pins`, `test_server_pins` |
| FR-12 | A call to a tool that no list of the session showed and no pin holds shall be refused. | `test_protocol` |
| FR-13 | Server-to-client requests (sampling, elicitation, roots) shall be checked against `server_requests`; sampling that asks for conversation context shall be refused. | `test_protocol`, `test_protocol_elicitation` |
| FR-14 | The proxy shall check how a server is launched and refuse a package on the known-bad list. | `test_launch`, `test_host_advisories` |

### 9.3 Hooks

| ID | Requirement | Tests |
|---|---|---|
| FR-15 | The system shall answer the hook events of Claude Code, Codex CLI, GitHub Copilot, Cursor, Gemini CLI and Qwen Code in each host's own format. | `test_claude_hooks`, `test_codex_hooks`, `test_copilot_hooks`, `test_cursor_hooks`, `test_gemini_hooks`, `test_qwen_hooks`, `test_hook_events` |
| FR-16 | `hook install` shall show the change before writing it, back up the file first, and keep every entry that is not its own. | `test_cli_hook` |
| FR-17 | `stop` shall make every hook and proxy that uses the same folder refuse every call until `resume` is typed in a terminal. | `test_stop` |

### 9.4 Checks, reports and audit

| ID | Requirement | Tests |
|---|---|---|
| FR-18 | Every decision that refuses or asks shall write one audit record, linked into a SHA-256 hash chain (and an HMAC with a key file), so that editing, removing or reordering records is found by `audit verify`. | `test_audit_chain` |
| FR-19 | `report`, `explain` and `replay` shall summarise a log, explain a block by its reference, and re-decide a log under another policy without running anything. | `test_cli_report`, `test_proxy_report`, `test_cli_replay` |
| FR-20 | `scan-repo` shall report risky agent files in a repository (instructions, skills, hooks, MCP configurations, compiled code), as text, JSON or SARIF. | `test_repo_scan`, `test_cli_scan_repo` |
| FR-21 | `doctor` and `clients` shall report, without changing anything, which servers and hooks are protected. | `test_cli_doctor`, `test_doctor_checks`, `test_clients` |
| FR-22 | `check`, `test` and `validate` shall let a policy be tried and tested in CI with exit codes. | `test_cli_check`, `test_policy` |

## 10. Non-functional requirements

| ID | Requirement |
|---|---|
| NFR-1 Offline | No network access at run time. Nothing is sent anywhere; no telemetry. |
| NFR-2 No dependencies | Python 3.10 or later, standard library only. Nothing to audit beyond this repository. |
| NFR-3 Deterministic | The same input and policy always give the same verdict. No model judges the agent. |
| NFR-4 Fail closed | An error, an unreadable command or event, or a timeout ends in "ask" or "block", not "allow", wherever the host allows it. |
| NFR-5 Speed | A hook decision on ordinary input takes milliseconds. Hostile input (megabytes of repeated starts) is bounded by tests to seconds, never more. |
| NFR-6 Few false alarms | Everyday developer commands (`git status`, `npm test`, `pytest`, builds) are allowed by the templates; each new rule comes with tests of ordinary look-alikes that must pass. |
| NFR-7 Tamper evidence | The agent cannot weaken its own guard: policy, pins, grants and the stop switch live in files the hooks protect; the audit log is hash-chained. |
| NFR-8 Platforms | Windows and POSIX systems. CI runs the full suite on Linux, Windows and macOS with Python 3.10 to 3.14. |
| NFR-9 Explainable | Every block has a reference, a rule id and a fix hint (`explain`); the agent is told only a neutral sentence. |
| NFR-10 Safe writes | Changes to client configuration are shown as a diff first, written atomically after a backup, and can be undone (`unwrap`, `hook uninstall`). |

## 11. Data the system keeps

| Data | Where | Written by | Protected how |
|---|---|---|---|
| Policy | a JSON file you name (`--policy`) | you (`init`, an editor) | validated on load; the hooks refuse agent writes to it |
| Pins | `--pins FILE` (default under `~/.agent-sentinel/pins/`) | the proxy | changes need `pins accept` in a terminal |
| Hook state and session marks | `~/.agent-sentinel/` | the hooks | file locks; written atomically |
| Allow-once grants, stop switch | `~/.agent-sentinel/` | `allow-once`, `stop`, `resume` (terminal only) | need a person at a terminal |
| Audit log | `--audit FILE` (JSON Lines) | proxy, hooks, library | hash chain, optional HMAC key, rotation that continues the chain |
| Backups of client configuration | beside each file | `wrap`, `hook install` | made before every write |

## 12. Constraints and things it does not do

- **Not a sandbox.** It decides what the agent asks to do; it does not isolate a process. Use it with a
  container or VM when the agent runs untrusted code (`proxy --contain` and `--sandbox` add some
  isolation for MCP servers).
- **Only what it is shown.** A hook sees what the host sends at the events it supports (see GUIDE.md's
  table of events per host). An action the host does not report is not seen.
- **Rules, not a model.** Detection is by rules and parsing, chosen so that verdicts are repeatable and
  the tool can run offline. A rule can miss a new trick; report one through SECURITY.md.
- **No compliance claims.** GUIDE.md maps checks to OWASP and MITRE ATLAS entries for orientation only.
- **No hosted service.** There is no dashboard or web server; reports are files and command output.
