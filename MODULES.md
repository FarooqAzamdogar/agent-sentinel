# agent-sentinel: module map

Written by `python tests/module_map.py --write` from the imports of `agent_sentinel/`; do not edit it by hand. `tests/test_module_map.py` fails when it is out of date, and checks that the modules listed under "Load without the command line" do. [ARCHITECTURE.md](ARCHITECTURE.md) explains how the parts work together. A module loaded by name at run time (`__main__` loads the command it runs so) is not an arrow here.

108 modules in 8 groups. An arrow is a group that imports another when it loads; the number is how many such imports there are.

```mermaid
flowchart TD
    cli["cli: 31 modules"]
    hooks["hooks: 8 modules"]
    hosts["hosts: 14 modules"]
    proxy["proxy: 15 modules"]
    scan["scan: 15 modules"]
    engine["engine: 15 modules"]
    audit["audit: 2 modules"]
    base["base: 8 modules"]
    audit -->|8| base
    audit -->|1| engine
    cli -->|11| audit
    cli -->|50| base
    cli -->|49| engine
    cli -->|2| hooks
    cli -->|24| hosts
    cli -->|30| proxy
    cli -->|15| scan
    engine -->|1| audit
    engine -->|26| base
    engine -->|3| proxy
    engine -->|3| scan
    hooks -->|2| audit
    hooks -->|15| base
    hooks -->|22| engine
    hooks -->|5| hosts
    hooks -->|1| scan
    hosts -->|2| audit
    hosts -->|26| base
    hosts -->|6| cli
    hosts -->|8| engine
    hosts -->|7| hooks
    hosts -->|3| proxy
    proxy -->|2| audit
    proxy -->|17| base
    proxy -->|19| engine
    proxy -->|1| hosts
    proxy -->|4| scan
    scan -->|14| base
    scan -->|1| cli
    scan -->|8| engine
    scan -->|5| hosts
    scan -->|5| proxy
```

## Groups

| Group | What it is | Modules |
|---|---|---|
| cli | Command line: one module per command, and their shared helpers | `__main__`, `cli_advisories`, `cli_allow_once`, `cli_audit`, `cli_audit_coverage`, `cli_capabilities`, `cli_check`, `cli_clients`, `cli_common`, `cli_demo`, `cli_doctor`, `cli_explain`, `cli_hook`, `cli_hook_selftest`, `cli_init`, `cli_inspect`, `cli_pins`, `cli_release`, `cli_replay`, `cli_report`, `cli_resume`, `cli_scan`, `cli_scan_repo`, `cli_schema`, `cli_stop`, `cli_suggest`, `cli_test`, `cli_trust`, `cli_unwrap`, `cli_validate`, `cli_wrap` |
| hooks | Hook adapters: each host's events read and answered in its own format | `claude_hooks`, `codex_hooks`, `copilot_hooks`, `cursor_hooks`, `gemini_hooks`, `hook_state`, `qwen_hooks`, `tool_guard` |
| hosts | Host configuration: finding, wrapping and installing into each host's files | `bridge`, `client_run`, `clients`, `codex_config`, `config_file`, `control_plane`, `copilot_config`, `cursor_config`, `doctor_baseline`, `gemini_config`, `hosts`, `plugins`, `qwen_config`, `wrapping` |
| proxy | MCP proxy: the protocol, the messages both ways, the server it starts | `arguments_check`, `containment`, `definition_change`, `demo_server`, `elicitation`, `launch`, `mcp_protocol`, `mcp_proxy`, `pins`, `proxy_report`, `schema_check`, `server_env`, `server_probe`, `stderr_lines`, `uri_template` |
| scan | Repository and advisory checks | `advisories`, `advisory_file`, `carried_files`, `cyclonedx`, `dependency_names`, `fix_hints`, `other_archives`, `packs`, `pdf_text`, `project_runs`, `repo_scan`, `sarif`, `skill_files`, `templates`, `wallets` |
| engine | Decision engine: policy, command reader, secret guard, injection scanner, session and flows | `allow_once`, `approvers`, `command_scripts`, `commands`, `detector`, `firewall`, `leaks`, `matchers`, `policy`, `session`, `session_limits`, `shortened_options`, `staged_files`, `tail_scan`, `withheld_results` |
| audit | Audit log and its hash chain | `audit_chain`, `auditlog` |
| base | Shared foundations: text, JSON, files, folders, errors | `__init__`, `digests`, `errors`, `filelock`, `home`, `jsonutil`, `policy_errors`, `textutil` |

## Load without the command line

These modules, and everything they import when they load, use no `cli_*` module, so the library, the proxy and a host's hook adapter that need them do not drag in the command line's code. (The `agent-sentinel hook` command itself runs through `__main__` and `cli_hook`, so a hook call still loads those two and `cli_common`.)

`textutil`, `jsonutil`, `errors`, `policy_errors`, `digests`, `filelock`, `home`, `config_file`, `doctor_baseline`, `server_probe`, `auditlog`, `detector`, `leaks`, `commands`, `policy`, `session`, `firewall`, `tool_guard`, `hook_state`, `mcp_proxy`, `claude_hooks`, `codex_hooks`, `copilot_hooks`, `cursor_hooks`, `gemini_hooks`, `qwen_hooks`.

## Each module

Imported at load / imported inside functions / imported by (how many modules import it at load).

| Module | Group | Imports at load | Imports inside functions | Imported by |
|---|---|---|---|---|
| `__init__` | base | - | - | 0 |
| `__main__` | cli | shortened_options, stderr_lines | cli_common, cli_hook, mcp_proxy, textutil | 0 |
| `advisories` | scan | - | - | 4 |
| `advisory_file` | scan | advisories, home, jsonutil, textutil | - | 3 |
| `allow_once` | engine | digests, filelock, jsonutil | session_limits | 2 |
| `approvers` | engine | textutil | - | 4 |
| `arguments_check` | proxy | - | - | 3 |
| `audit_chain` | audit | auditlog, digests, filelock, jsonutil, textutil | - | 9 |
| `auditlog` | audit | filelock, jsonutil, policy, policy_errors, textutil | - | 10 |
| `bridge` | hosts | launch, leaks, server_env, textutil, wrapping | - | 4 |
| `carried_files` | scan | other_archives, pdf_text | - | 1 |
| `claude_hooks` | hooks | audit_chain, auditlog, commands, filelock, firewall, home, hook_state, jsonutil, policy, policy_errors, session, templates, textutil | allow_once, elicitation, mcp_protocol, session_limits | 5 |
| `cli_advisories` | cli | advisories, advisory_file, cli_common, jsonutil, stderr_lines, textutil | - | 0 |
| `cli_allow_once` | cli | allow_once, cli_common, home, textutil | approvers, session_limits | 0 |
| `cli_audit` | cli | audit_chain, cli_audit_coverage, cli_common, textutil | - | 0 |
| `cli_audit_coverage` | cli | auditlog, cli_common, firewall, textutil | - | 1 |
| `cli_capabilities` | cli | cli_common, detector, repo_scan, textutil | - | 0 |
| `cli_check` | cli | cli_common, firewall, fix_hints, policy, policy_errors, session, session_limits, textutil | - | 2 |
| `cli_clients` | cli | bridge, cli_common, cli_doctor, clients, config_file, textutil, wrapping | - | 0 |
| `cli_common` | cli | errors, jsonutil, leaks, policy, policy_errors, stderr_lines, textutil | proxy_report | 36 |
| `cli_demo` | cli | auditlog, cli_common, cli_explain, cli_report, demo_server, firewall, policy, textutil | - | 0 |
| `cli_doctor` | cli | advisories, advisory_file, approvers, bridge, cli_common, clients, commands, config_file, containment, control_plane, doctor_baseline, elicitation, firewall, home, launch, leaks, mcp_protocol, mcp_proxy, pins, plugins, policy, policy_errors, server_env, session, templates, textutil, wrapping | codex_config, copilot_config, cursor_config, gemini_config, qwen_config, repo_scan, sarif | 3 |
| `cli_explain` | cli | audit_chain, auditlog, cli_common, cli_report, cli_suggest, firewall, fix_hints, policy, policy_errors, textutil | - | 1 |
| `cli_hook` | cli | audit_chain, claude_hooks, cli_common, firewall, home, leaks, policy, shortened_options, stderr_lines, templates, textutil | cli_hook_selftest, cli_wrap, clients, config_file, control_plane, hosts, launch, wrapping | 0 |
| `cli_hook_selftest` | cli | cli_common, config_file, control_plane, jsonutil, textutil | claude_hooks, cli_hook, firewall, launch | 0 |
| `cli_init` | cli | cli_common, cli_inspect, home, packs, policy, server_probe, templates, textutil | - | 0 |
| `cli_inspect` | cli | cli_common, cli_doctor, definition_change, launch, pins, policy, server_probe, session, stderr_lines, textutil | sarif | 1 |
| `cli_pins` | cli | cli_common, definition_change, firewall, launch, pins, policy, stderr_lines, textutil | - | 0 |
| `cli_release` | cli | cli_common, home, textutil, withheld_results | - | 0 |
| `cli_replay` | cli | audit_chain, auditlog, cli_check, cli_common, cli_report, cursor_hooks, detector, elicitation, firewall, hosts, mcp_protocol, mcp_proxy, policy, session, textutil | - | 0 |
| `cli_report` | cli | approvers, audit_chain, auditlog, cli_common, fix_hints, textutil | - | 3 |
| `cli_resume` | cli | cli_common, filelock, home, session, textutil | - | 0 |
| `cli_scan` | cli | cli_common, detector, firewall, policy, stderr_lines, textutil | sarif | 0 |
| `cli_scan_repo` | cli | cli_common, clients, detector, jsonutil, repo_scan, stderr_lines, textutil | cyclonedx, leaks, sarif | 0 |
| `cli_schema` | cli | cli_common | - | 0 |
| `cli_stop` | cli | cli_common, filelock, home, textutil | - | 0 |
| `cli_suggest` | cli | auditlog, cli_common, fix_hints, policy, policy_errors, textutil | - | 1 |
| `cli_test` | cli | cli_check, cli_common, firewall, policy, policy_errors, session, textutil | - | 0 |
| `cli_trust` | cli | cli_common, detector, repo_scan, textutil | - | 0 |
| `cli_unwrap` | cli | bridge, cli_common, cli_wrap, clients, config_file, launch, textutil, wrapping | - | 0 |
| `cli_validate` | cli | cli_common, policy, textutil | - | 0 |
| `cli_wrap` | cli | approvers, bridge, cli_common, cli_doctor, clients, config_file, control_plane, home, launch, leaks, mcp_proxy, policy, textutil, wrapping | - | 1 |
| `client_run` | hosts | - | - | 1 |
| `clients` | hosts | cli_common, home, textutil | copilot_config | 7 |
| `codex_config` | hosts | cli_common, codex_hooks, hosts, textutil | audit_chain, cli_hook, clients, config_file, control_plane, home, launch, leaks, wrapping | 1 |
| `codex_hooks` | hooks | commands, firewall, hosts, policy, textutil | - | 1 |
| `command_scripts` | engine | commands | - | 0 |
| `commands` | engine | templates, textutil | command_scripts, repo_scan, staged_files | 13 |
| `config_file` | hosts | errors, filelock, home, jsonutil, textutil | - | 6 |
| `containment` | proxy | - | home, textutil | 2 |
| `control_plane` | hosts | clients, commands, config_file, home, jsonutil, launch, matchers, policy, textutil | advisories, cli_hook, cli_hook_selftest | 4 |
| `copilot_config` | hosts | cli_common, copilot_hooks, hosts, textutil | audit_chain, cli_hook, clients, config_file, control_plane, home, launch, leaks, wrapping | 0 |
| `copilot_hooks` | hooks | firewall, hosts, jsonutil, policy, textutil | - | 1 |
| `cursor_config` | hosts | cli_common, cursor_hooks, hosts, textutil | audit_chain, cli_hook, clients, config_file, control_plane, copilot_config, home, launch, leaks, wrapping | 0 |
| `cursor_hooks` | hooks | claude_hooks, commands, firewall, hosts, jsonutil, policy, session, textutil | - | 2 |
| `cyclonedx` | scan | textutil | - | 0 |
| `definition_change` | proxy | textutil | - | 2 |
| `demo_server` | proxy | - | - | 1 |
| `dependency_names` | scan | jsonutil | - | 1 |
| `detector` | engine | textutil | elicitation | 10 |
| `digests` | base | - | - | 8 |
| `doctor_baseline` | hosts | errors, filelock, jsonutil, textutil | - | 2 |
| `elicitation` | proxy | matchers, mcp_protocol, textutil | - | 4 |
| `errors` | base | - | - | 6 |
| `filelock` | base | - | - | 14 |
| `firewall` | engine | arguments_check, audit_chain, detector, digests, leaks, policy, policy_errors, server_env, session, session_limits, stderr_lines, tail_scan, textutil | - | 23 |
| `fix_hints` | scan | arguments_check, commands, elicitation, matchers, mcp_protocol, packs, policy, templates, textutil | - | 4 |
| `gemini_config` | hosts | cli_common, gemini_hooks, hosts, textutil | audit_chain, cli_hook, clients, config_file, control_plane, copilot_config, home, launch, leaks, wrapping | 0 |
| `gemini_hooks` | hooks | claude_hooks, firewall, hosts, policy, textutil | - | 1 |
| `home` | base | errors, filelock | - | 18 |
| `hook_state` | hooks | digests, filelock, firewall, jsonutil, policy, session | - | 2 |
| `hosts` | hosts | audit_chain, auditlog, claude_hooks, commands, firewall, hook_state, jsonutil, policy, session, textutil | wrapping | 11 |
| `jsonutil` | base | errors, policy_errors, textutil | - | 25 |
| `launch` | proxy | advisories, advisory_file, commands, home, leaks, templates, textutil | server_env | 9 |
| `leaks` | engine | textutil, wallets | - | 11 |
| `matchers` | engine | commands, policy_errors, templates, textutil | - | 6 |
| `mcp_protocol` | proxy | matchers, templates, textutil | - | 6 |
| `mcp_proxy` | proxy | approvers, arguments_check, audit_chain, client_run, containment, detector, elicitation, firewall, home, jsonutil, launch, leaks, mcp_protocol, pins, policy, policy_errors, proxy_report, schema_check, server_env, session, session_limits, stderr_lines, textutil, uri_template, withheld_results | - | 4 |
| `other_archives` | scan | - | - | 1 |
| `packs` | scan | templates, textutil | - | 2 |
| `pdf_text` | scan | - | - | 1 |
| `pins` | proxy | filelock, jsonutil, textutil | - | 5 |
| `plugins` | hosts | home, jsonutil | cli_common, cli_doctor, codex_config, copilot_config, repo_scan, wrapping | 1 |
| `policy` | engine | commands, detector, digests, jsonutil, matchers, policy_errors, session, textutil | cli_hook, mcp_protocol, templates | 32 |
| `policy_errors` | base | textutil | - | 13 |
| `project_runs` | scan | dependency_names, jsonutil, repo_scan, textutil | - | 0 |
| `proxy_report` | proxy | firewall, leaks, policy, textutil | home | 1 |
| `qwen_config` | hosts | cli_common, hosts, qwen_hooks, textutil | audit_chain, cli_hook, clients, config_file, control_plane, copilot_config, home, launch, leaks, wrapping | 0 |
| `qwen_hooks` | hooks | claude_hooks, firewall, hosts, policy, session, textutil | - | 1 |
| `repo_scan` | scan | carried_files, cli_common, clients, codex_config, commands, control_plane, detector, doctor_baseline, filelock, firewall, home, jsonutil, launch, leaks, server_env, skill_files, templates, textutil, wrapping | cli_doctor, project_runs | 4 |
| `sarif` | scan | leaks, textutil | - | 0 |
| `schema_check` | proxy | textutil | - | 1 |
| `server_env` | proxy | - | - | 5 |
| `server_probe` | proxy | auditlog, errors, firewall, mcp_protocol, mcp_proxy, pins, policy, session, textutil | - | 2 |
| `session` | engine | digests, filelock, jsonutil, textutil | detector | 17 |
| `session_limits` | engine | digests, matchers, policy, session, textutil | - | 3 |
| `shortened_options` | engine | - | - | 2 |
| `skill_files` | scan | - | - | 1 |
| `staged_files` | engine | commands | - | 0 |
| `stderr_lines` | proxy | - | - | 10 |
| `tail_scan` | engine | detector, session, textutil | - | 1 |
| `templates` | scan | - | - | 11 |
| `textutil` | base | - | - | 78 |
| `tool_guard` | hooks | firewall | - | 0 |
| `uri_template` | proxy | policy, textutil | - | 1 |
| `wallets` | scan | - | - | 1 |
| `withheld_results` | engine | allow_once, digests, filelock, jsonutil | - | 2 |
| `wrapping` | hosts | home, textutil | bridge, mcp_protocol | 6 |
