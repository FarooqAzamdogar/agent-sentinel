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
    A[Run the checkout or install from the trusted repository] --> B[agent-sentinel init: write a policy from a template]
    B --> C{How does your agent use tools?}
    C -- MCP servers --> D[agent-sentinel wrap --client NAME: shows a diff, --apply writes it after a backup]
    C -- Claude Code --> V[hook selftest --policy FILE checks two sample events in memory]
    V --> E[agent-sentinel hook install HOST: shows the change, --apply writes it]
    C -- other built-in tools --> E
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
        GL[scan-repo --format gitlab] --> GQ[GitLab Code Quality artifact]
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

The diagram groups the modules by what they do. [MODULES.md](MODULES.md) lists every module, the group it is in and what it imports; it is written from the code, and a test keeps it current.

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
| FR-9 | Rate limits and session limits (calls, time) shall be enforced outside the agent. | `test_session`, `test_session_limits`, `test_hook_state`, `test_core_end_to_end` |
| FR-23 | The command reader shall class as `destructive` the commands that lose work for good (git commands that drop history or uncommitted changes, `gh` deletes, infrastructure and database deletes, recursive deletes and moves to the trash outside the working folder and the temporary folders, commands that stop every process), each under its own rule id; without a working folder, any recursive delete outside a temporary folder shall count. | `test_commands`, `test_reader_deletes`, `test_shell_gaps_071` |
| FR-24 | The command reader shall class as `persistence` a command that leaves something to run later (scheduled jobs, services, Run keys, writes into folders whose programs start by themselves), and as `security_downgrade` a command that switches off certificate checks. | `test_commands`, `test_package_sources_and_tls` |
| FR-25 | A command that changes where git pushes, skips the repository's hooks (`--no-verify`), keeps a program in a git setting, tells a package manager to fetch from another place, or adds plugins or MCP servers through an agent program shall be classed `config_write`; a file git writes through `--output` shall be judged as a write. | `test_commands`, `test_git_output_and_tags`, `test_package_sources_and_tls`, `test_shell_gaps_071` |
| FR-26 | The command reader shall read past launchers and runners (`mise exec`, `op run`, `nix run`, `valgrind` and the like), into code given inline to an interpreter, into a heredoc given to a shell, and into a download the same line runs, and judge what they run. | `test_launchers_069`, `test_inline_code`, `test_reader_small_forms`, `test_reader_parsing`, `test_shell_gaps_071` |
| FR-27 | The templates shall ask about or refuse writes to the start-up files of agents that have no hooks, to dev container files, `.envrc` and Claude Code's memory notes, and a write tool's path that is a link shall be judged where it leads. | `test_other_agents_files`, `test_devcontainer_and_memory`, `test_write_links` |
| FR-28 | Argument entries shall match by pattern, text, exact value, path roots, URL hosts, e-mail domains and command classes, read paths by both Windows and POSIX rules, and in `deny_args` deny a value they cannot read. | `test_matchers`, `test_policy`, `test_commands` |
| FR-29 | A call's arguments shall be checked as the JSON the tool receives, with JSON inside a string argument read as the tool will read it. | `test_call_arguments`, `test_json_arguments_meet_the_rules` |
| FR-30 | A tool rule's `requires` shall refuse a call unless an earlier call of the named tool succeeded in the same session on the same values. | `test_requires` |
| FR-31 | For a tool no rule names, `annotations_action` shall decide by the tool's MCP annotations, and a read-only hint that the tool's name contradicts shall not count as read-only. | `test_annotations_action`, `test_tool_names_069` |
| FR-32 | Flow rules shall take exceptions by argument (`unless_args`), checks of arguments that came from marked data (`args_from_marked`) and a rule for values the user typed (`user_values`); marks shall also come from tool annotations, result findings and, with `injection.mark_media`, images and audio. | `test_flows`, `test_session_limits`, `test_mark_media`, `test_hook_session_features`, `test_checks_meet_the_session` |
| FR-33 | After the number of refusals `limits.lock_session_after` sets, the session shall be locked until a person runs `resume --session` in a terminal; a call that names a file in `secrets.decoy_paths` shall be refused. | `test_session_lock` |
| FR-34 | When a hook refuses an ask because nobody could be shown it, `allow-once CODE` typed in a terminal shall allow that one call once, and the agent's shell shall not be able to run it. | `test_cli_allow_once`, `test_own_commands` |
| FR-35 | With `--monitor`, the hooks and the proxy shall record in the audit log what the policy would block and block none of it, except the stop switch and unreadable events; `suggest` shall draft exact-name rules from such a log. | `test_hook_monitor`, `test_cli_suggest`, `test_firewall` |
| FR-36 | A result that reads like instructions at medium severity shall reach the agent with a fixed notice (`injection.warn_severity`) and an audit record, and may mark the session. | `test_warnings_and_tail` |

### 9.2 MCP proxy

| ID | Requirement | Tests |
|---|---|---|
| FR-10 | The proxy shall support MCP revisions 2024-11-05 to 2025-11-25 and 2026-07-28, and refuse methods outside the known table unless named with `--allow-method`. | `test_protocol` |
| FR-11 | The proxy shall pin tool, prompt and template definitions and server instructions, and quarantine any that change (rug pull) until a person accepts the change. | `test_proxy_pins`, `test_server_pins` |
| FR-12 | A call to a tool that no list of the session showed and no pin holds shall be refused. | `test_protocol` |
| FR-13 | Server-to-client requests (sampling, elicitation, roots) shall be checked against `server_requests`; sampling that asks for conversation context shall be refused. | `test_protocol`, `test_protocol_elicitation` |
| FR-14 | The proxy shall check how a server is launched and refuse a package on the known-bad list. | `test_launch`, `test_host_advisories` |
| FR-37 | The proxy shall run one server over stdio, apply the policy to each request and check each reply before the client sees it, and answer a request or reply it cannot read with an error when its id can be told. | `test_proxy`, `test_proxy_hardening`, `test_unreadable_replies` |
| FR-38 | The proxy shall withhold a result larger than `limits.max_result_bytes`, and the results past `limits.max_result_bytes_per_session` in one session. | `test_result_limits` |
| FR-39 | `schema_checks` shall check a call's arguments against the tool's `inputSchema` and a result's structured content against its `outputSchema` (off, warn or enforce), and refuse an object with two keys that read as one name (`ambiguous_args`). | `test_proxy_schemas`, `test_schema_check`, `test_arguments_check` |
| FR-40 | The proxy shall refuse a sampling request above `limits.max_sampling_tokens`, and one from a server whose client did not declare sampling. | `test_sampling_limits` |
| FR-41 | The proxy shall forward only safe icons, report repeated and look-alike tool names, remove a tool's MCP Apps page unless the extension is allowed, and hide blocked tools when `hide_blocked_tools` is set. | `test_proxy_lists`, `test_apps_metadata`, `test_policy_sections` |
| FR-42 | The policy's `client_requests` section shall decide the client's requests other than tool calls and resource reads. | `test_proxy_client_requests`, `test_policy_sections` |
| FR-43 | The proxy shall clean hidden text from the server's own requests and notifications and check `_meta` in both directions, mark a result it changed as not to be cached, and keep its method table in step with its coverage table. | `test_server_messages_cleaned`, `test_meta_071`, `test_cache_hints`, `test_protocol_coverage` |
| FR-44 | A call the server does not answer within the policy's timeout shall get an error reply, and a tool, template or server in quarantine shall stay refused. | `test_proxy_gaps` |
| FR-45 | When the policy says "ask", the proxy shall ask a person through the approver given with `--approve-with`, remember an answer only as the policy allows, and treat no answer in time as a refusal. | `test_approvers`, `test_approval`, `test_proxy_approvals` |
| FR-46 | The proxy shall start the server with a cleaned environment when asked (`--clean-env`, `--pass-env`, `--env-file`), and with `--contain` or `--sandbox` shall not start a server it cannot contain as asked. | `test_proxy_launch`, `test_containment`, `test_startup_audit_and_sandbox` |
| FR-47 | Proxies of one client started with `--session-group` shall share one session, so a mark set through one server holds for the others. | `test_session_groups`, `test_shared_marks_and_one_trail` |
| FR-48 | `pins` shall list, accept, forget, renew and export pins, and a server shall be held to a reviewed lock given with `--pins-seed`. | `test_cli_pins`, `test_server_pin_and_flows` |
| FR-49 | `wrap --bridge` shall put a remote server behind the proxy through a pinned stdio bridge. | `test_bridge` |
| FR-50 | The proxy shall tell the operator on stderr, never on stdout, a startup summary and one line per block with its rule and reference, without waiting on a reader. | `test_proxy_report`, `test_stderr_lines` |

### 9.3 Hooks

| ID | Requirement | Tests |
|---|---|---|
| FR-15 | The system shall answer the hook events of Claude Code, Codex CLI, GitHub Copilot, Cursor, Gemini CLI and Qwen Code in each host's own format. | `test_claude_hooks`, `test_codex_hooks`, `test_copilot_hooks`, `test_cursor_hooks`, `test_gemini_hooks`, `test_qwen_hooks`, `test_hook_events` |
| FR-16 | `hook install` shall show the change before writing it, back up the file first, and keep every entry that is not its own. | `test_cli_hook` |
| FR-17 | `stop` shall make every hook and proxy that uses the same folder refuse every call until `resume` is typed in a terminal. | `test_stop` |
| FR-51 | `hook install` and `hook uninstall` shall write and remove the hook entries of each of the six hosts in that host's files, and `doctor` shall read them. | `test_codex_config`, `test_copilot_config`, `test_cursor_config`, `test_gemini_config`, `test_qwen_config`, `test_cli_hook` |
| FR-52 | On hosts that send no after-call event for a failed call, the hook shall set a call's flow marks before the call. | `test_hook_gaps` |
| FR-53 | `hook selftest` shall check a trusted installed Claude Code handler with a sample download and require an explicit settings path before starting a project handler. With `--expect` it shall first start a fresh session through that same program and require the expected decision on the download. With `--paired` it shall require silent success for routine Git and an ask or denial for the download, in separate fresh sessions under one deadline per entry. | `test_hook_selftest` |

### 9.4 Checks, reports and audit

| ID | Requirement | Tests |
|---|---|---|
| FR-18 | Every decision that refuses or asks shall write one audit record, linked into a SHA-256 hash chain (and an HMAC with a key file), so that editing, removing or reordering records is found by `audit verify`. | `test_audit_chain` |
| FR-19 | `report`, `explain` and `replay` shall summarise a log, explain a block by its reference, and re-decide a log under another policy without running anything. | `test_cli_report`, `test_proxy_report`, `test_cli_replay`, `test_cli_explain` |
| FR-20 | `scan-repo` shall report risky agent files in a repository (instructions, skills, hooks, MCP configurations, compiled code), as text, JSON, SARIF, Markdown or a GitLab Code Quality array. An incomplete scan shall withhold the GitLab report and exit 2. | `test_repo_scan`, `test_cli_scan_repo` |
| FR-21 | `doctor` and `clients` shall report, without changing anything, which servers and hooks are protected. | `test_cli_doctor`, `test_doctor_checks`, `test_clients` |
| FR-22 | `check`, `test` and `validate` shall let a policy be tried and tested in CI with exit codes. | `test_cli_check`, `test_cli_cases`, `test_policy` |
| FR-54 | `report --timeline [N]` shall print the last N records the filters choose, oldest first, one line each, reading the log once. | `test_cli_report`, `test_auditlog` |
| FR-55 | `audit coverage` shall list the tool calls of a Claude Code transcript that the audit log has no record of, and exit with 1 when there is one. | `test_audit_coverage` |
| FR-56 | Audit records shall name the policy of every decision and where the call came from (host, session, subagent); with `--audit-required`, a call that cannot be recorded shall be refused. | `test_audit_identity`, `test_audit_end_to_end`, `test_audit_chain`, `test_hook_events` |
| FR-57 | `scan-repo` shall read the scripts a repository's hooks run, and report a script that puts the call's text into code or a command line (`hook.script-injection`) or lets a call through when its own step fails (`hook.fails-open`). | `test_hook_scripts_070` |
| FR-58 | `scan-repo` shall report files planted to run in place of real ones: a module named like one of Python's (`file.planted-module`), a program named like a system tool (`file.planted-tool`), compiled code beside a skill or in a plugin, and a link that leads outside the folder. | `test_planted_modules_069`, `test_repo_scan_advisories_autumn`, `test_repo_scan` |
| FR-59 | `scan-repo` shall read dev containers, git hooks and git settings, package manager settings, and workflows that run a coding agent's action. | `test_repo_scan_advisories_autumn`, `test_devcontainer_and_memory`, `test_repo_scan` |
| FR-60 | `scan-repo` shall take an accept file whose entries may carry an expiry date, and shall run as a pre-commit hook. | `test_cli_scan_repo` |
| FR-61 | `doctor`, `inspect`, `scan` and `scan-repo` shall write SARIF, and the GitHub Action shall run a check, upload its SARIF if asked, and write the counts to the job's summary page with the text escaped. | `test_sarif` |
| FR-62 | `init` shall write a policy from a template or from a server's tool list, with packs for common MCP servers; `init --no-ask` shall turn every "ask" into "block". | `test_cli_init`, `test_packs` |
| FR-63 | `schema policy` shall print a JSON Schema of the policy file. | `test_cli_schema` |
| FR-64 | A policy that cannot be loaded shall be refused with a message that names the problem, and `validate` shall warn about settings that load but do nothing. | `test_policy_errors`, `test_policy_slips`, `test_cli` |
| FR-65 | `inspect` shall start a server, list its tools and report what the policy and the checks would do with them, without calling a tool. | `test_cli_inspect` |
| FR-66 | `demo` shall show the library and the proxy at work in a temporary folder, with nothing else installed. | `test_cli_demo` |
| FR-67 | `scan` shall check files for injection and secrets, with a verdict line, JSON, and an exit code set by `--fail-on`. | `test_cli_scan` |
| FR-68 | `wrap` and `unwrap` shall put each server of a client's configuration behind the proxy and take it back out. | `test_cli_wrap`, `test_wrapping`, `test_config_file` |
| FR-69 | `doctor` shall compare installed plugins, extensions and hook files with a saved baseline, name the known advisories of the agent hosts, and warn about another hook that can replace agent-sentinel's input. | `test_doctor_checks`, `test_host_advisories`, `test_cli_doctor` |
| FR-70 | The commands shall give JSON where GUIDE.md says so and the exit codes it lists, and options shortened in earlier versions shall keep their meaning. | `test_cli_commands`, `test_shortened_options`, `test_end_to_end`, `test_cli` |

### 9.5 Secrets and detection in more depth

| ID | Requirement | Tests |
|---|---|---|
| FR-71 | The secret guard shall find a token also when cut by a line break, written as decimal character codes, written backwards, spelled in invisible or full-width characters, at the end of a long base64 run, or in base64 of UTF-16LE text. | `test_secret_spellings`, `test_secret_spellings_067`, `test_secret_gaps`, `test_hidden_text`, `test_textutil` |
| FR-72 | The secret guard shall find wallet seed phrases and keys, PuTTY private keys, Docker registry passwords and private keys without their header lines, and with `secrets.payment_numbers` card numbers and IBANs. | `test_wallets`, `test_secret_formats_062`, `test_detector_round_061`, `test_secret_disguises` |
| FR-73 | Secrets shall be kept out of the audit log: the arguments of a call that holds a known value, or a part of one, are not logged. | `test_secret_guard`, `test_second_review` |
| FR-74 | Result rules shall find output poisoning, links and host names that carry data, and terminal sequences that hide text, and the caller shall choose which rules read a result. | `test_result_rules`, `test_results` |
| FR-75 | The detector shall report opaque data in what a server says about its tools (`opaque_token`) and the description rules for coerced dependencies, hidden parameters, code tampering, conditional triggers and covert collection, and shall be held to a corpus of harmless metadata and published attacks. | `test_opaque_token`, `test_detection_end_to_end`, `test_attack_corpus`, `test_detector` |

### 9.6 Library and project

| ID | Requirement | Tests |
|---|---|---|
| FR-76 | The package shall be usable as a library: `Firewall` and the `guard()` decorator check calls and results in the program's own process, and the framework recipes in `examples/` use them. | `test_tool_guard`, `test_firewall`, `test_recipes` |
| FR-77 | The website in `docs/` shall stay in step with the package, keep to its own Content-Security-Policy, show every shipped tool on a real example, make the checkout demo usable without JavaScript and request live GitHub statistics only on visitor action. | `test_website`, `test_tool_examples` |
| FR-78 | The repository shall include an injection benchmark and a trajectory replay that read local files only and check them by SHA-256 or known verdicts. | `test_injection_benchmark`, `test_trajectory_replay` |
| FR-79 | `hook selftest --policy FILE` shall use the Claude Code event parser and adapter in fresh memory sessions. A routine command must pass and a download must ask or be denied. It shall start no configured program and write no hook state or audit records. | `test_hook_selftest` |
| FR-80 | Hook speed measurements shall use valid isolated Claude Code events. A failed invocation or unexpected response shall invalidate a measurement. | `test_hook_speed` |
| FR-81 | `report` shall filter by session, trace and MCP method and optionally return a failure status for selected block actions across all matching records, independent of display limits. Each displayed window shall have row and source byte limits. | `test_cli_report`, `test_auditlog` |
| FR-82 | `--help-json` shall describe registered commands, nested commands and public options from the live parsers without executing any command. | `test_cli_commands` |
| FR-83 | `trust` shall show the findings of a repository scan that mean a program starts unasked, by the moment it starts, without reading an accept file, and every rule of the scan shall be placed at a moment or among those that start nothing. | `test_cli_repo_views` |
| FR-84 | `capabilities` shall name what a folder's files give an agent and the chains of capabilities that are risky together, each with the places it was read from, and fail at the level `--fail-on` sets. | `test_cli_repo_views` |
| FR-85 | `scan-repo` shall write the identities of its findings to a base file that holds no text of the repository, and with `--base` count only findings the base does not have or that are in a file changed since; a base inside the scanned folder or not as written shall be refused. | `test_cli_repo_views` |
| FR-86 | `scan-repo` shall give a risk score that is unknown for an incomplete scan, with the worst open finding's level as its word, a Markdown report that holds no message of a finding, and further report files with `--report`; it shall never overwrite a file. | `test_cli_repo_views` |
| FR-87 | `trust` shall also show what a fixed list of the project's build files runs as a side effect of an everyday command (install scripts, a setup.py, a Makefile's commands run at reading, git hooks kept in the folder, risky submodules), without running anything, following a link or entering the folders of installed packages, and shall fail with an error when one of them could not be read. | `test_project_runs`, `test_cli_repo_views` |
| FR-88 | The test files shall be runnable several at a time on the developer's machine, a file that fails being run again alone and counted as failed only when it fails alone. | `test_run_local` |
| FR-89 | A test's time limit shall be the written one on a machine as fast as the reference, and at most four times it on a slower or busier one; no test shall hold work to a bare number of seconds. | `test_time_limits` |
| FR-90 | The detector shall read the override of earlier instructions and the order to hide from the user in Spanish, French, German, Portuguese, Italian, Russian, Dutch, Polish, Turkish, Ukrainian, Indonesian, Swedish, Vietnamese, Chinese, Japanese, Korean, Arabic and Hindi, at the level of the English rules, and leave ordinary text, a statement about the past and the negated order in those languages alone. | `test_other_languages`, `test_attack_corpus` |
| FR-91 | With `--build-files`, `scan-repo` shall report what the project's build files run, read their commands and the shell scripts they name with the command reader, and treat these findings as any other (accepting, base file, reports); without it no build file shall be read. `scan-repo` shall write an HTML report that holds no script, loads nothing and names findings by their rule's summary. | `test_cli_repo_views`, `test_project_runs` |
| FR-92 | The detector shall report, at medium, an order to obey text fetched from elsewhere, a task put before the one the agent was given, a block shaped like a policy file, an address whose first name is not its host, and a link that installs a server or an extension, and shall leave guides, login names and links that open a file alone. | `test_handover_rules`, `test_attack_corpus` |
| FR-93 | The command reader shall class as `security_downgrade` a command that switches off a protection other than a certificate check (a container's separation, a package's signature, a guard of the machine, the setuid bit, a host key check), by the words each tool documents, and shall leave the everyday forms of those tools unclassed. | `test_protections_off`, `test_commands` |
| FR-94 | With the build files, the scan shall report a build backend, hook or script of the folder that an installer runs, build files that are programs, and tool settings that name a program or another download host; and shall match the scripts in JavaScript and Python that hooks, install steps and skills run for a fixed set of patterns, one finding of a rule a script. It shall report one command set to run for several agents, a skill's bundled packages, an order under an undefined front-matter key, and a `.env` that redirects an agent without showing a value. | `test_project_runs`, `test_repo_scripts` |
| FR-95 | A command section that says `"scripts": "read"` shall have the shell scripts a command runs opened and read with it, one level deep and to fixed bounds, from the folder the command starts in; without the setting no file shall be opened, and the command reader itself shall open none. | `test_command_scripts` |
| FR-96 | `pins diff` shall say what a changed definition changed in words (wider, narrower, a claim, words, order, other) before the comparison, deciding nothing; `inspect --identify-as NAME` shall start the server again under that client's name, report each entry and the instructions that differ, exit 1 when any does, and tell a list that changes between starts from one that goes by the name. | `test_definition_change` |
| FR-97 | A file `advisories.json` in agent-sentinel's own folder shall add entries to the built-in advisory list for every launch check, shall never remove one, and shall be used whole or not at all, with doctor saying which; `advisories check` shall report both lists and `advisories import` shall make the file from OSV records without a network lookup, saying what it left out and overwriting nothing. | `test_advisory_file` |
| FR-98 | `scan-repo` shall open, without unpacking, an archive, an Office file or a PDF among a skill's files and report what it holds; shall read the project files of Kiro CLI, Amazon Q, Junie, JetBrains AI Assistant and a JetBrains IDE; and shall class each entry of `permissions.allow` by what the command reader finds in the command it lets run, leaving everyday entries unreported. | `test_carried_files`, `test_repo_more_hosts` |
| FR-99 | `scan-repo` shall hold a skill to the Agent Skills format's rules for its name, and report two skills of one folder under one name, a YAML tag that builds an object, a claim of a vendor's backing, a description written to be chosen for every task, text kept encoded, a script that is hidden or named as a picture, a script in an SVG, code in notebook cells a viewer hides, a run of blank lines before more text, and a script that calls a host the skill's text never names; and shall read the lines of a shell script a skill carries or a hook runs, and the command lines a script in JavaScript or Python hands a shell, with the command reader. A tar archive and a file packed with gzip, bzip2 or xz shall be read as one stream to a fixed bound. | `test_skill_files`, `test_carried_files` |
| FR-100 | `scan-repo` shall report a dev container given more of the machine than a container has, a package manager's protection switched off in the folder's configuration, a registry over plain http set for every session, a branch or tag named with shell text, a server's package under a look-alike scope, a campaign's own text, and a download run at once from an address that hides who serves it (high); shall read the tool-discovery commands of Gemini CLI and Qwen Code, the allowed tools of a Kiro agent, and the project files of Roo Code, Cline, Kilo Code, Continue, OpenCode, Aider, Augment, Warp, goose and Firebase Studio; and the templates shall keep an agent from writing those files. | `test_repo_more_checks` |
| FR-101 | The detector shall read an order written with digits and signs for letters, with its letters joined by a sign, or with a word split by quotes or an empty comment; an image whose path carries the data; a host whose label is written to be read as another name; a made-up end of the text or system header followed by orders; text set in the colour of its own background; and the override and the order to hide from the user in Thai, Hebrew, Persian and Greek. It shall leave numbers, versions, names in their own language and ordinary colours alone, and stay within its time bound on repetitive input. | `test_detector_spellings`, `test_other_languages` |
| FR-102 | The command reader shall class as `security_downgrade` a package registry reached over plain http (by an option, a variable or `helm repo add`), a container given the machine's `/etc` or `/root`, and `nsenter` into the first process; as `secret_read` a key store named by its ending and `docker compose config`; and shall say, in what it saw, when a command's own comment claims the command was approved, changing no class by it. | `test_commands_more` |
| FR-103 | `scan-repo --format cyclonedx` shall write a CycloneDX 1.6 bill of materials of the agent files read, the packages servers are started from and the remote servers named, with no path, query or credential of an address and a serial number made from the content; SARIF rules shall carry the items of the OWASP MCP Top 10 and LLM Top 10 they are about as tags; `suggest` shall leave out a tool seen fewer times or on fewer days than asked for; and `inspect` shall say what a tool's parameter names suggest it takes. | `test_cyclonedx`, `test_sarif`, `test_cli_suggest`, `test_cli_inspect` |
| FR-104 | With `approvals.keep_withheld_results`, the proxy shall keep the result of a `tools/call` it withholds and give a code in its refusal; `agent-sentinel release CODE` shall show the call and the result to a person at a terminal and release it on the word "release"; and the same call made again shall then be answered from the kept result once, without being sent to the server. A call the policy refuses shall stay refused, another call, server or an unreleased or expired result shall answer nothing, and the agent shall not be able to run the command. `limits.max_calls_per_minute_by_label` shall count the tools of a label together, and `limits.max_opaque_result_bytes_per_session` shall withhold a result that takes a run's long encoded text past it. | `test_withheld_results` |
| FR-105 | With `"staging": "read"`, the command reader shall class as `secret_read` a `git add` of everything, or of a folder, that would stage a file that holds a credential and that git does not ignore, telling what git ignores from its ignore files without running git; `git add -u`, `git commit -a` and a line that names its files shall not be read so. | `test_staged_files` |
| FR-106 | An allow rule for URLs shall accept, when it names `paths`, only a URL whose path as written is one of them or lies below one, and refuse a path with an escape, a backslash, an empty part or a dot part; `validate` shall warn about an allow rule that lists a host where anyone can publish without paths. An entry of the advisory list or of a person's own file shall be able to name exact versions; and `doctor` shall warn about a remote server over plain http and note a server started from an unusual hidden folder of the home folder. | `test_url_paths` |
| FR-107 | The detector shall read back a word of an order that is mistyped inside, report an order in an element hidden by its style or an attribute or in a Markdown comment written as a link definition (`hidden_element`), report a shell prompt drawn after a run of blank lines and a result that ends asking for a password (`fake_prompt`), and read four more forms of an order to obey other text; the credential preset and the detector's list shall name key stores by their ending. | `test_detector_more` |
| FR-108 | `scan-repo` shall read the project files of Zed, Crush, Amp, Eclipse Theia, Firebase Studio and Trae that it names; report a remote server over plain http, a server in an unusual hidden folder of the home folder, a script that asks a blockchain node for stored data, a skill of more than 100 files or with a file over 5 MiB, permissions that are allowed and refused at once, that reach the whole home folder or machine, or that allow any shell command with nothing refused, a worm's workflow step and file pair, a launch that installs with pip, and the packages published records call malware; and with `--build-files` a dependency named one letter from a well-known package or from another of the same file at the same version. | `test_repo_yet_more` |
| FR-109 | `scan-repo` shall list the members of a 7z or a rar archive among a skill's files from the file's bytes, report those that leave the folder, are links or are encrypted, and an archive whose list of members is encrypted, read the text members and scripts it can unpack, and say how many it could not; and shall read the text a PDF among a skill's files draws, check it as a skill's text, and count a finding in text drawn where a reader does not see it one level more. Neither reader shall raise for any file, write to disk or start a program, and both shall be bounded by reading. | `test_other_archives`, `test_pdf_text`, `test_carried_files` |

## 10. Non-functional requirements

| ID | Requirement | Verified by |
|---|---|---|
| NFR-1 Offline | No network access at run time. Nothing is sent anywhere; no telemetry. | `test_injection_benchmark`, `test_trajectory_replay`, `test_cli_hook`, `test_module_map` |
| NFR-2 No dependencies | Python 3.10 or later, standard library only. Nothing to audit beyond this repository. | `test_packaging`, `test_digests`, `test_module_map` |
| NFR-3 Deterministic | The same input and policy always give the same verdict. No model judges the agent. | `test_cli_replay`, `test_cli_cases`, `test_trajectory_replay` |
| NFR-4 Fail closed | An error, an unreadable command or event, or a timeout ends in "ask" or "block", not "allow", wherever the host allows it. | `test_commands`, `test_jsonutil`, `test_unreadable_replies`, `test_hook_gaps` |
| NFR-5 Speed | A hook decision on ordinary input takes milliseconds. Tests bound the elapsed time for large argument lists, repeated text, hidden characters and structured results. | `test_detector`, `test_leaks`, `test_digests`, `test_call_arguments`, `test_hidden_text`, `test_integration` |
| NFR-6 Few false alarms | Everyday developer commands (`git status`, `npm test`, `pytest`, builds) are allowed by the templates; each new rule comes with tests of ordinary look-alikes that must pass. | `test_commands`, `test_attack_corpus`, `test_detector_round_061`, `test_trajectory_replay` |
| NFR-7 Tamper evidence | The agent cannot weaken its own guard: policy, pins, grants and the stop switch live in files the hooks protect; the audit log is hash-chained. | `test_policy_hardening`, `test_own_commands`, `test_home`, `test_audit_chain` |
| NFR-8 Platforms | Windows and POSIX systems. CI runs the full suite on Linux, Windows and macOS with Python 3.10 to 3.14. | `CI matrix`, `test_matchers` |
| NFR-9 Explainable | Every block has a reference, a rule id and a fix hint (`explain`); the agent is told only a neutral sentence. | `test_rule_ids`, `test_fix_hints`, `test_cli_explain` |
| NFR-10 Safe writes | Changes to client configuration are shown as a diff first, written atomically after a backup, and can be undone (`unwrap`, `hook uninstall`). | `test_config_file`, `test_cli_wrap`, `test_cli_hook` |
| NFR-11 Documents match the code | The requirements here trace to the tests that verify them, the module map ([MODULES.md](MODULES.md)) is written from the code's imports, the modules that hooks and the proxy rely on load without the command line's code, and the website's examples come from running the tool. A test fails when any of these drifts. | `test_traceability`, `test_module_map`, `test_tool_examples` |

tests/test_traceability.py checks that every ID is unique and the numbers have no gap, every requirement names a test module, every named test module exists, and every test module is named by a requirement: a new test module comes with the requirement it verifies.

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
