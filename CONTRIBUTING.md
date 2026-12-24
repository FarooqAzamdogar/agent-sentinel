# Contributing to agent-sentinel

The rules every change must keep, for people and coding agents alike, are in [ENGINEERING.md](ENGINEERING.md); this file is the how-to.

Thanks for helping. This page explains how the code is organized, how a message flows through it, how to add the most common things, and the rules a change must keep.

## Set up

There is nothing to install. You need Python 3.10 or newer. The package uses only the standard library.

```bash
python -m unittest discover tests -v     # run all tests (about ten minutes)
python -m agent_sentinel demo            # see the library and the proxy at work
```

The code must run on Python 3.10: no `except*`, `ExceptionGroup`, `add_note`, `tomllib` or typing features newer than 3.10. CI runs the tests on Linux, Windows and macOS with Python 3.10 to 3.14. Its test and build jobs are given 45 minutes each, so that a slow hosted runner is not cancelled with every test passing.

Run the tests with `AGENT_SENTINEL_HOME` unset, or set to a folder named `.agent-sentinel` (see "The tests").

## The files

All code is in `agent_sentinel/`. The module map at the top of `agent_sentinel/__init__.py` lists the same modules; a test checks that it names every one.

### The core: what a program that runs tools uses

| File | What it does | Depends on |
|---|---|---|
| `detector.py` | Finds prompt injection in text. Two profiles: `result` and `metadata` (tool descriptions, list entries, instructions). Pure functions, no state. Also says which views of a text it matches in (`VIEW_KINDS`), for the tail scan. | textutil |
| `leaks.py` | Recognises secrets (built-in formats, custom formats, known values, canaries) in calls, results and logs, and redacts them. | textutil, wallets |
| `wallets.py` | Secrets recognised by a checksum: BIP-39 seed phrases (the English word list is bundled), Bitcoin WIF and extended private keys (Base58Check), and the opt-in payment numbers (Luhn card numbers, mod-97 IBANs). Pure functions. | (none) |
| `arguments_check.py` | Finds arguments two JSON readers may take differently: keys that are one name after normalization, integers above 2^53 - 1, and JSON with a repeated key inside a string; and decodes such strings for the secret guard. | (none) |
| `policy.py` | Loads a policy and answers allow / ask / block for a call, including command sections and flow rules. Holds the rule ids. | commands, detector, matchers, policy_errors, session, jsonutil, textutil |
| `matchers.py` | The ways a policy judges one argument's value: pattern, contains, one_of, starts_with, ends_with, no_options, and the path, url, email and command types. | commands, policy_errors, textutil |
| `commands.py` | Reads a Bash or PowerShell command line and sorts what it does into classes (`network`, `install`, `secret_read`, `config_write`, `obfuscation`, `encoded_host`, `destructive`), or says it is unreadable. `destructive` is judged against the working folder the hook gives (`run_as`). | templates, textutil |
| `policy_errors.py` | Error messages that help fix a policy file (did-you-mean, line and caret, the doubled-backslash hint). Home of `PolicyError`. | textutil |
| `session.py` | What the agent has read this session (flow marks), the end of the last delivered result, the session's counts and the keyed hashes of the values of the user's prompts: a memory store, a locked file store (hook mode) and the store that the proxies of a session group share. | filelock, jsonutil, textutil |
| `session_limits.py` | Session budgets (`max_calls_per_session`, `max_distinct` ...), approval memory, and where a call sends data and the digest of the call, for the approval question. | matchers, policy, session, textutil |
| `tail_scan.py` | Reads the end of the last delivered result together with the start of the next, so that an injection split over two results is seen. | detector, session, textutil |
| `filelock.py` | Operating-system file locks, replacing a file in one step, and making an owner-only folder. | nothing |
| `digests.py` | SHA-256, keyed BLAKE2b, HMAC-SHA-256 and random hex from CPython's built-in hash modules, without `hashlib`, whose OpenSSL takes 10 to 20 ms to load. A module that a hook call loads uses these, never `hashlib`, `hmac` or `secrets` (`TheCommandClaudeCodeRuns` holds that); `tests/test_digests.py` holds them equal to the standard library's. | nothing |
| `audit_chain.py` | The audit log's hash chain: appending a record, signing it with a key, rotating the log, and checking a log (`audit verify`). | auditlog, filelock, jsonutil, textutil |
| `firewall.py` | Combines policy, secret guard, rate limits, session budgets, approval memory, flow marks and detector, and writes the audit log. The public core: `Firewall`, `Decision`, `BlockedError`. | audit_chain, detector, leaks, policy, server_env, session, session_limits, stderr_lines, tail_scan, textutil |
| `tool_guard.py` | `guard()`: the firewall around a tool function. | firewall |
| `textutil.py` | Collecting text from nested data (`texts_in`, `text_views`), the JSON copy of a call's arguments (`normalised_arguments`), `printable` (and `printable_ends`, which keeps the end of long text in sight), the forwarding cleaner, the base64/hex decoder, hidden text in invisible characters. | nothing |
| `errors.py` | `CommandError`, the error a command's input raises; kept apart so that the modules raising it need not load the command line's helpers. | nothing |
| `jsonutil.py` | Strict JSON reading (no repeated keys, NaN or Infinity), used by every reader of a file or event; `strict_json` turns its errors into a `CommandError`. | errors, policy_errors, textutil |
| `stderr_lines.py` | Writing a line to stderr: never to stdout instead when there is no stderr, never raising when it cannot be written, and in the proxy from a thread of its own with a bounded queue, so that a stderr nobody reads holds up nothing. Every line the package says on stderr goes through it. | nothing |

### The MCP proxy

| File | What it does | Depends on |
|---|---|---|
| `mcp_proxy.py` | Puts the firewall between an MCP client and server: parses, checks, rebuilds and forwards each message; the `proxy` command's options and its order at startup. | firewall, stderr_lines, the modules below, and launch and home |
| `mcp_protocol.py` | What the proxy knows about MCP message shapes and protocol revisions; the protocol coverage table (`COVERAGE`). Pure functions. | matchers, templates, textutil |
| `pins.py` | What the proxy remembers of tools, prompts, templates and instructions, and of the server itself (`--pin-server`): the pins file (version 2) and its `.pending` file, the reviewed lock (`pins export`, `--pins-seed`, `inspect --lock`), pin ages and the catalog of names. | filelock, jsonutil, textutil |
| `elicitation.py` | What an elicitation may ask the user (URLs, form fields, links in its message and labels). Pure functions. Also used by the Claude Code hook. | matchers, mcp_protocol, textutil |
| `server_env.py` | The environment the server is started with (`--clean-env`, `--pass-env`, `--env-file`), and which names look secret. | nothing |
| `containment.py` | Keeping the server's processes in check: `--contain` (a job object on Windows, a process group elsewhere), the limits, and the words for the `bwrap` and `sandbox-exec` sandboxes. | home |
| `schema_check.py` | A bounded JSON Schema validator for a call's arguments and a result's `structuredContent`; references that lead outside a schema; the store of checked schemas. | textutil |
| `approvers.py` | How the proxy asks a person to approve a call: dialog, command, elicitation; what the person is shown; where the dialog program may come from. | textutil |
| `proxy_report.py` | What the proxy tells the operator on stderr: the startup summary, one line per block, the line budget. | firewall, home, leaks, policy, textutil |
| `client_run.py` | Which run of the MCP client a proxy belongs to (the client's process and when it started), for `--session-group`. One reader per operating system. | nothing |
| `uri_template.py` | Whether a URI may come from a quarantined resource template (a bounded, broad RFC 6570 match). | policy, textutil |

### Claude Code and the Claude Agent SDK

| File | What it does | Depends on |
|---|---|---|
| `claude_hooks.py` | The answers to Claude Code's hook events (tool calls and results, shell commands a skill runs while it loads, MCP prompts run as commands, the prompts the user submits, elicitations, settings changes, the start of a session); `claude_sdk_hooks()` for the Agent SDK. `nobody_is_asked`: the refusal of an ask nobody can be shown, with its allow-once code, for every host. | allow_once, audit_chain, auditlog, commands, elicitation, firewall, hook_state, home, jsonutil, mcp_protocol, policy, policy_errors, session, session_limits, textutil |
| `allow_once.py` | Allow-once codes: the offer a hook keeps for an ask it refused because nobody could be asked, the single-use grant `agent-sentinel allow-once` writes, and using one up under the folder's lock. | digests, filelock, jsonutil |
| `hook_state.py` | Rate-limit counts per session, the snapshot of Claude Code's settings, and the policy file a session began with, each in a file (every hook run is a new process). Also the owner-only state folder and the pruning of old sessions' files. | filelock, firewall, jsonutil, session |

### The other hosts

| File | What it does | Depends on |
|---|---|---|
| `hosts.py` | The table of hosts, and what their hook adapters share: the order an event is answered in, the judgement of a call and of a result (Claude Code's, called from here), the refusals, the command line of a hook. Names each host's modules and loads them only for that host. | audit_chain, auditlog, claude_hooks, commands, firewall, hook_state, jsonutil, policy, session, textutil, wrapping |
| `codex_hooks.py` | Codex CLI's hook contract: its events read in (a patch read into the files it writes), its answers written out. | commands, firewall, hosts, policy, textutil |
| `codex_config.py` | Codex CLI's hook files: what `hook install codex` writes and `hook uninstall` takes out, the strict TOML reader, and what `doctor` reads about approval and switches. | audit_chain, cli_common, cli_hook, clients, codex_hooks, config_file, control_plane, home, hosts, launch, leaks, textutil |
| `copilot_hooks.py` | GitHub Copilot's hook contract: the one of its two payloads it reads (and the event its entry names), a shell call's one recorded shape, its answers written out. | firewall, hosts, jsonutil, policy, textutil |
| `copilot_config.py` | GitHub Copilot's hook files: what `hook install copilot` writes (a line for bash and one for PowerShell) and `hook uninstall` takes out, and what `doctor` reads about the switches that turn hooks off. | audit_chain, cli_common, cli_hook, clients, config_file, control_plane, copilot_hooks, home, hosts, launch, leaks, textutil |
| `cursor_hooks.py` | Cursor's hook contract (experimental): its six events read in, the Terminal UI's payload refused, an MCP call judged by the strictest verdict any server's name could get, a second sighting of a call that counts nothing, its answers written out. | claude_hooks, commands, firewall, hosts, jsonutil, policy, session, textutil |
| `cursor_config.py` | Cursor's hooks files: what `hook install cursor` writes (`failClosed` and a timeout on every entry, a PowerShell line on Windows) and `hook uninstall` takes out, and what `doctor` reads in the user's, the project's and the enterprise file. | audit_chain, cli_common, cli_hook, clients, config_file, control_plane, copilot_config, cursor_hooks, home, hosts, launch, leaks, textutil, wrapping |
| `gemini_hooks.py` | Gemini CLI's hook contract (experimental): its three events read in, an MCP call judged under the server `mcp_context` names, a shell call's documented shape and folder, its answers written out (nothing for a call let through, the deny with exit code 2 for one refused). | claude_hooks, firewall, hosts, policy, textutil |
| `gemini_config.py` | Gemini CLI's settings files: what `hook install gemini` writes into `hooks` (a named handler with a timeout, a PowerShell line on Windows) and `hook uninstall` takes out, and what `doctor` reads in the user's and the project's file, the switches in `hooksConfig` among it. | audit_chain, cli_common, cli_hook, clients, config_file, control_plane, copilot_config, gemini_hooks, home, hosts, launch, leaks, textutil, wrapping |
| `qwen_hooks.py` | Qwen Code's hook contract (experimental): its three events read in, a shell call's schema and folder, an MCP name Qwen Code may have shortened judged under the strictest verdict, its answers written out (nothing for a call let through; exit code 2 with the reason on stderr for one refused; a block with `continue: false` for a result). | claude_hooks, firewall, hosts, policy, session, textutil |
| `qwen_config.py` | Qwen Code's settings files: what `hook install qwen` writes into `hooks` (exec form, `onFailure: "block"`, a timeout in seconds) and `hook uninstall` takes out, and what `doctor` reads in the user's and the project's file, `disableAllHooks` among it. | audit_chain, cli_common, cli_hook, clients, config_file, control_plane, copilot_config, home, hosts, launch, leaks, qwen_hooks, textutil, wrapping |

### The command line

| File | What it does |
|---|---|
| `__main__.py` | The `agent-sentinel` command: builds the parser and hands each command to its module. `proxy` goes straight to `mcp_proxy.main`. |
| `cli_<command>.py` | One module per command: `cli_init`, `cli_inspect`, `cli_clients`, `cli_wrap`, `cli_unwrap`, `cli_doctor`, `cli_hook`, `cli_allow_once`, `cli_release`, `cli_pins`, `cli_check`, `cli_test`, `cli_validate`, `cli_scan`, `cli_scan_repo`, `cli_trust`, `cli_capabilities`, `cli_report`, `cli_explain`, `cli_suggest`, `cli_replay`, `cli_audit`, `cli_schema`, `cli_demo`. |
| `cli_common.py` | What the commands share: exit codes (GUIDE.md's table "Exit codes"), loading a policy, reading input, strict JSON, `--format json` and its `format_version` (`json_document`), printing a command line. |
| `shortened_options.py` | The shortened options that 0.5.0 read as one option and a newer option made ambiguous (`hook claude-code --au`, `wrap --con`, `check --s`): the table and the function that registers them on a parser. |
| `auditlog.py` | Reading audit logs with bounded lines; times and filters; which records describe the log and the session and not a call (`META_EVENTS`). |
| `fix_hints.py` | How to allow a call that a rule blocked, one hint per kind of rule (explain, report, check), and which kinds `suggest` never loosens. Where a rule is written in the policy file, and the exception `explain --draft` drafts for one blocked call, or the reason it drafts none. |
| `home.py` | The agent-sentinel home folder (`~/.agent-sentinel`, or `AGENT_SENTINEL_HOME`). |
| `templates.py` | The policies of `init --template`, the baseline every drafted policy starts from, and the patterns for credential files, agent configuration, control settings and agent-sentinel's own installed code. |
| `packs.py` | The policy packs of `init --pack`: tool rules for common MCP servers, each written from the server's own tool list for one version, which is recorded beside it in `tests/pack_tool_lists/`. | templates, textutil |
| `server_probe.py` | Start a server, list its tools (and for `inspect --lock` its prompts and templates) through a real `Proxy`, stop it (inspect, init --). |
| `clients.py` | The MCP clients and where their configurations are; snippets for the others. |
| `config_file.py` | Reading a client's configuration strictly, and changing entries in it without disturbing the rest (backup, atomic write). |
| `wrapping.py` | One server entry: its kind, wrapping and unwrapping it, reading a wrapped command line. Lists every option of the proxy (`VALUE_OPTIONS`, `FLAG_OPTIONS`). |
| `bridge.py` | The stdio-to-HTTP bridge `wrap --bridge` puts behind the proxy for a remote server: the package (`mcp-remote`), its exact version and its command line, declared once; turning a remote entry into the bridge's stdio entry and back, exactly; what doctor and clients say of a bridged entry. A new version is pinned here only, and `tests/test_bridge.py` holds it against `advisories.py`. The pin is the newest release that is at least seven days old on the day it is set and that no advisory counts, so that a bad or hijacked release has time to be noticed before it is pinned; update GUIDE.md and SECURITY.md, which name the version, with it. |
| `launch.py` | What a server's launch command runs, behind wrappers too: its packages, what is risky about it (doctor, clients, wrap, inspect), and what a server pin records. |
| `advisories.py` | Known-bad MCP packages and well-known package names. Data only, with a date. |
| `control_plane.py` | Whether the agent or a server can reach agent-sentinel's own files and the installation it runs from (doctor's "Control plane" section; the warnings of wrap and hook install). Also what can switch Claude Code's hooks off or decide a call before them: the managed settings sources, `disableAllHooks`, the mod folders (doctor's "Claude Code hooks" section; the places `hook install --managed` never writes to). |
| `doctor_baseline.py` | `doctor --save-baseline` and `--baseline`: what was added, changed or removed since. |
| `plugins.py` | The plugins and extensions installed for this account (Claude Code's `installed_plugins.json` and each install it records, Gemini CLI's and Qwen Code's extensions, GitHub Copilot's installed plugins, Codex's plugin cache), and the MCP servers and hooks each starts, with its variables put in: doctor's "Plugins and extensions" section, which `cli_doctor.plugin_lines` judges. Read-only and bounded; what it cannot read with certainty is "not checked". |
| `repo_scan.py` | What a repository's agent files hold (`scan-repo`): the one table of agent files (`AGENT_FILES`), the rule ids (`RULES`), the checks of instruction files, skills, hook and settings files and MCP configurations, the limits, and the accept file. Findings are plain records in one list (`RepoScan.findings`). |
| `project_runs.py` | What a project's own build files run as a side effect of an everyday command, for `trust`: the install scripts of a `package.json`, a `composer.json` and pdm, a `setup.py`, a build backend, hook or script of the folder in `pyproject.toml` or `hatch.toml`, Cargo's build script, procedural macros and `.cargo/config.toml`, the Gradle and Maven wrappers, build files that are programs (`settings.gradle`, a `Gemfile`), a Makefile's `$(shell ...)` and `!=`, husky's scripts, a pre-commit configuration, a lefthook file and risky `.gitmodules` entries. It names commands (`Runs.command`) and files that are run (`Runs.program`) and reads no script; `repo_scan.py` makes findings of them only when asked (`scan_repository(..., build_files=True)`: `trust` and `scan-repo --build-files`), reads the commands and the shell scripts they name with the command reader, and matches scripts in JavaScript and Python for the `script.*` patterns (`_add_build_files`, `_check_script_patterns`). TOML is matched line by line with `repo_scan.toml_keys`, because Python 3.10 has no TOML reader. A new kind of build file gets a `project.*` row in `repo_scan.RULES`, a place in `cli_trust.MOMENTS`, a row in GUIDE.md's table and a test in `tests/test_project_runs.py`. |
| `carried_files.py` | What an archive, an Office file or a PDF holds that a skill carries, for `scan-repo`: opened with `zipfile` and never unpacked, a PDF searched as bytes. It returns findings and the members to read; `repo_scan._check_carried_file` makes the scan's findings of them. A new kind of carried file gets its magic bytes in `form_of`, a reader, and a test in `tests/test_carried_files.py`. |
| `other_archives.py` | What a 7z or a rar archive holds, read from the file's bytes with the standard library (which opens neither): the list of members of 7z (plain or packed headers), RAR 5 and RAR 1.5 to 4, and the contents of the members that can be unpacked (7z: Copy, LZMA, LZMA2, Deflate, BZip2, x86 filter; rar: stored). Bounded by reading, never raises, writes nothing. Its tests carry 29 small archives made with bsdtar and RAR or written by hand. `carried_files.py` makes the findings. |
| `pdf_text.py` | The text a PDF draws, best effort, from its bytes: `shown` (what a reader sees) and `unseen` (rendering mode 3 or 7, a font size under 1, white or near-transparent paint). Reads the objects without the cross-reference table, the usual stream filters, the page tree and forms, `ToUnicode` maps and the simple encodings. Pure and bounded. `carried_files.py` hands the two texts to the scan as members. |
| `advisory_file.py` | A person's own additions to `advisories.py`, read from `advisories.json` in agent-sentinel's folder: strict parsing, `malicious()` and `vulnerable()` (the built-in rows and the file's, which `launch.py` matches), and `from_osv`. The file can only add; a file that is not the shape is used not at all. `cli_advisories.py` is its command. |
| `definition_change.py` | What a changed tool, prompt or template definition changed, in words (`changes`, `verdict`), for `pins diff` and `inspect --identify-as`. It names and classes; it decides nothing. |
| `skill_files.py` | What a skill's header and files hold beyond their text, for `scan-repo`: the rules of the Agent Skills format for a name, a YAML tag that builds an object, a claim of a vendor's backing, a description written to be chosen for everything, text kept encoded, a run of blank lines, a hidden or disguised file, a script in an SVG, hidden notebook cells, the hosts a script calls and the command lines it hands a shell. Each function answers one question about text or bytes it is given; it opens no file and adds no finding (`repo_scan` does, under the `skill.*`, `script.*` and `file.blank-run` rules). |
| `cyclonedx.py` | A scan's files, packages and remote servers as a CycloneDX 1.6 bill of materials (`scan-repo --format cyclonedx`): an inventory, with the findings only as counts. The serial number is made from the content, so the same state gives the same number. |
| `command_scripts.py` | The shell scripts a command line runs, opened and read with it when a command section says `"scripts": "read"`. The one part of a reading that opens files: `commands.py` itself opens none, and reaches this module only through `read_command(..., scripts=True)`. |
| `staged_files.py` | The credential files a `git add` of everything would stage, for a command section's `"staging": "read"`: which lines are read (`git add -A`, `.`, a folder; not `-u`, not `commit -a`), which files count (by name, then by what they hold), and which git ignores (`IgnoreRules`, the patterns of gitignore(5) without running git; a test compares it with `git add --dry-run` where git is installed). The other part of a reading that opens files. |
| `withheld_results.py` | A tool result the proxy withheld, kept in agent-sentinel's own folder under `approvals.keep_withheld_results`: `keep` (the proxy), `read` and `release` (`agent-sentinel release`, a person at a terminal), `take` (the proxy again: the same call answered from the kept result, once, without the server). Modelled on `allow_once.py`: a private folder, one lock, bounded files. |
| `dependency_names.py` | The dependencies of `package.json`, `pyproject.toml` and pip's requirements files that are named one edit from a well-known package (`POPULAR`, a list written from memory that goes stale) or from another dependency of the same file at the same version. Pure: `read(name, text)` and `lookalikes(found)`; `project_runs.py` makes the findings. |
| `sarif.py` | Findings as a SARIF 2.1.0 log for GitHub's code scanning (`--format sarif` of doctor, inspect, scan and scan-repo). It takes findings as plain data (rule id, level, message, file, line), cleans and bounds their text, and holds GitHub's documented limits. The repository's `action.yml` runs a command with it and uploads the log; `tests/test_sarif.py` holds both. |
| `demo_server.py` | The deliberately poisoned server of `agent-sentinel demo`. |

Other folders: `benchmarks/` (`hook_speed.py`, which measures one hook call: see "Keeping a hook call fast" below; `injection_benchmark.py` and `trajectory_replay.py`: see "The injection benchmark"), `examples/` (the library demo, the fake MCP server the tests use, and the Claude Agent SDK and LangChain recipes), `docs/` (the website, served by GitHub Pages: plain HTML, CSS and one script, no build step), `.github/workflows/` (the tests, the release to PyPI on a version tag, and on every push the release's build checks and the GitHub Action: see "The workflows" below), and beside it in `.github/` Dependabot's settings (`dependabot.yml`, see "The workflows"), the issue forms and the pull request template (see "Pull requests").

`MANIFEST.in` says what the source archive (the sdist) holds besides the package: every other file git tracks, so that the tests run from an unpacked archive. A file of a new kind, or in a new folder, needs a rule there, and `tests/test_packaging.py` fails until it has one. The release workflow builds the archive, checks that it holds the tracked files and no other, and runs the tests from it. Its header says what else it checks before anything is published.

The distribution is named `agent-sentinel-mcp` (`name` in `pyproject.toml`, and `wrapping.DISTRIBUTION`; a test holds the two together), because `agent-sentinel` on PyPI is another project's. The command is still `agent-sentinel` and the import package `agent_sentinel`: only the name on PyPI, the two built files (`agent_sentinel_mcp-VERSION.tar.gz` and `-py3-none-any.whl`) and the metadata folder (`agent_sentinel_mcp-VERSION.dist-info`) carry the new name. A package runner that fetches the name `agent-sentinel` is broken in `doctor` and `clients` for good (`wrapping.runner_problem`).

`wrapping.PUBLISHED_ON_PYPI` says whether the project has published on PyPI. It has not, so `doctor` and `clients` also call an entry that starts the proxy with `uvx --from agent-sentinel-mcp ... agent-sentinel` or `pipx run --spec agent-sentinel-mcp ... agent-sentinel` broken. The release after the first upload sets it to `True`, together with the Install sections of README.md and GUIDE.md and `cli_common.INSTALL_COMMAND`; a test holds them together.

### The workflows

| Workflow | Started by | What it does |
|---|---|---|
| `tests.yml` | every push and pull request, and by hand | For a pull request, or started by hand ("Run workflow" on the Actions tab): the whole test suite on Linux, Windows and macOS, Python 3.10 to 3.14 (fifteen runs), then installs the package and starts it. For a plain push: one run on Linux with Python 3.12, the test files several at a time (`tests/run_local.py`), then the same install. Start the full run by hand before a release or when a change is about one system; `release.yml` runs the full matrix itself before it publishes. |
| `release-build.yml` | every push | The checks of `release.yml`'s build job but those of the tag: the two files built with the pinned tools at the time of the pushed commit, named for the distribution at the package's version; the source archive written again, compared with the files git tracks, and the tests run from it; the wheel installed with no index and started from an empty folder. Each of its named steps but its first and its last is a copy of the step of that name in `release.yml`, and `test_integration.py` holds the two `run` texts equal: change them together. |
| `action-runs.yml` | every push; its `upload` job only by hand | The repository's GitHub Action, from the checkout (`uses: ./`), on Linux and Windows, for `scan-repo`, `doctor` and `scan`, on the two folders of `tests/action_fixtures/`: `clean` has nothing to find, `planted` a finding of each kind. Each run copies its folder to the top of the checkout and runs the action there with `upload: false`. `scan-repo` checks the whole checkout, so no other file of the repository may be an agent file (`AGENTS.md`, `.mcp.json`, `.claude/`...; `test_sarif.py` holds that); `tests/action_check.py` then checks the outputs, the SARIF log, the rule id and file of every result, and whether the action's step failed as its inputs say. That file holds what each run must give, and `test_sarif.py` makes the same runs and holds them to the same table. |
| `release.yml` | a pushed `v*` tag, and nothing else | The release: see below. |

None of them gets a token that can write on a push. A failed job shows only "exit code 1" on the run's summary page, and its log can be downloaded only by someone with admin rights to the repository, so each says what failed in an error annotation, which anyone can read on that page: `tests.yml` one for each failed test; `release-build.yml` the id of the check that failed; `action-runs.yml` one for each thing a run gave that was not expected, titled "the action's COMMAND on the FIXTURE fixture" (the action's own errors are titled "agent-sentinel"). In `action-runs.yml` the action's step may fail without failing the job (`continue-on-error`), because a finding fails it when `fail-on-findings` is `"true"`: the step after it says whether that was expected. A run's `doctor` always has one result without a file, `doctor.control-plane`: the action runs agent-sentinel from its own checkout, not from an installed package, and `doctor` says so. GitHub does not show a result without a place in the repository.

**A pull request from Dependabot.** `.github/dependabot.yml` has Dependabot look once a week for new versions of the actions that the workflows and `action.yml` pin, and propose every one of them in a single pull request, and only a version that has been out for seven days (that wait does not hold up a security update). It is the only schedule in the repository: no workflow runs on one. The pull request runs `tests.yml`, `release-build.yml` and `action-runs.yml` like any other push, with no token that can write. Before you merge it:

1. See that the tests passed, among them the three that hold the pins together: `test_every_action_is_pinned_to_a_commit_with_its_version_beside_it` and `test_the_workflows_pin_the_same_commit_of_an_action_they_share` in `test_integration.py`, and `test_every_action_it_uses_is_pinned_to_the_commit_the_workflows_pin` in `test_sarif.py` for `action.yml`.
2. Move GUIDE.md's own pins by hand. The examples under "In CI: SARIF and a GitHub Action" pin `actions/checkout`, and Dependabot does not read GUIDE.md, so `test_it_says_where_it_runs_on_github_and_so_does_the_readme` in `test_sarif.py` fails until they name the new commit and version. Push that change to the pull request's branch.
3. Check each new pin by hand: on the action's own repository, the tag of the version in the comment must point to the commit id in the pin, and the release notes must not ask for a new permission, a token or a secret. Read the notes of `actions/upload-artifact`, `actions/download-artifact` and `pypa/gh-action-pypi-publish` with most care: only `release.yml` uses them, which runs on a version tag alone, so no push tries a new version of them and it runs for the first time at the next release.

**The upload, by hand.** No push uploads anything. To try the upload to code scanning, open the repository's Actions tab, choose the workflow "action" and press "Run workflow" (GitHub offers the button only for a workflow on the default branch; run it on `main`). Its `upload` job, the only one with `security-events: write`, runs `scan-repo` on the `clean` folder with `upload: true`. Look for three things: the job passed; the log of its action step ends with "uploaded the SARIF log to code scanning (HTTP 202)"; and in the Security tab, under Code scanning, the tool "agent-sentinel" is listed with an analysis of `main` from that run and no alert (the folder has nothing to find; Tool status shows what GitHub made of the log). A refusal is an error annotation that gives GitHub's answer and what it means, such as 403 when code scanning is not enabled for the repository.

### Releasing to PyPI

A release that is not uploaded (0.72.0 ships through GitHub) needs none of this. The header of `.github/workflows/release.yml` says what the workflow checks. Two things it cannot check are done by hand, by the required reviewer of the `pypi` environment, before approving a run:

1. The run's commit is on `main`. A pushed tag runs the `release.yml` of the tagged commit, so a tag on a commit that is not on `main` can carry a workflow without the checks. `git branch -r --contains COMMIT` must name `origin/main`.
2. The tests passed for that very commit, on every system and Python. Since 0.8.0 the release runs them itself: its `test` job has the matrix of `tests.yml` (a test holds the two equal), and the publish job needs it as well as the build job, which tests the source archive on Ubuntu with Python 3.13. That job has not run on GitHub yet, so at the first release that has it, look at the run and see that all eight test jobs are there and passed before you approve.

Give the repository a tag ruleset (Settings, Rules, Rulesets; target: tags named `v*`) that limits who may create, move or delete such a tag.

**Before the first upload**, on PyPI: check that the name `agent-sentinel-mcp` is still free (https://pypi.org/project/agent-sentinel-mcp/ answers 404; it did on 2026-12-03), then add a pending trusted publisher in your PyPI account (Publishing, "Add a new pending publisher", GitHub) with exactly these fields:

| Field | Value |
| --- | --- |
| PyPI project name | `agent-sentinel-mcp` |
| Owner | `FarooqAzamdogar` |
| Repository name | `agent-sentinel` |
| Workflow name | `release.yml` |
| Environment name | `pypi` |

Never `agent-sentinel` as the project name: that project is someone else's. A pending publisher does not reserve the name: until the first upload, someone else can still register it, and the publisher then stops working. The `pypi` environment must exist in the repository's settings, with required reviewers.

**Before the first upload**, in the commit that is tagged for it:

- Reword the README's Install section so that it is true on the page PyPI shows. `pyproject.toml` makes the README the project's description on PyPI, and the description of an uploaded release cannot be changed afterwards. Today the section says "**not on PyPI yet**", says that the package there will be `agent-sentinel-mcp`, and warns that the name `agent-sentinel` belongs to another project (that warning stays true after the upload: keep it), and `tests/test_wrapping.py` (`test_nothing_is_published_yet_and_the_readme_and_the_install_command_say_so`) holds it to those words: change that test with the section. The page of the first uploaded release must not say that the project is not on PyPI.
- `PUBLISHED_ON_PYPI` stays `False` in that release: it is set to `True` in the release after the upload, never before, because until the upload the name `agent-sentinel-mcp` is not the project's. So say in the Install section and in CHANGELOG.md that the `doctor` and `clients` of the first uploaded release still call an entry that starts the proxy with `uvx`, `uv tool run` or `pipx run` broken, and that `wrap` skips it, until the release after. The install command to give then is `python -m pip install agent-sentinel-mcp`, and the runner forms are `uvx --from agent-sentinel-mcp==VERSION agent-sentinel` and `pipx run --spec agent-sentinel-mcp==VERSION agent-sentinel`; never a form that names `agent-sentinel` as the package.

## The tests

Tests are in `tests/`, one file (or a few) per module. From the project folder, run all of them with `python -m unittest discover tests -v`, or one file with `python -m unittest discover tests -p test_policy.py`. (`python -m unittest tests.test_policy` does not work: the test modules import their helpers by name, from the `tests` folder.) `python tests/run_local.py` runs the files several at a time, each in a process of its own (`-j N`; words after it choose files by a part of their name, `--list` names them). A file that fails is run once more alone, because the tests that hold work to a time limit can fail on a busy machine, and the last lines say which files passed only alone and which failed alone too. Its exit status is 1 only for a file that failed alone.

| Area | Test files |
|---|---|
| Detector and text | `test_detector.py`, `test_textutil.py`, `test_hidden_text.py` (decoders, invisible text, words broken up), `test_result_rules.py` (poisoned output, links and hosts, terminal escapes), `test_attack_corpus.py` (with `attack_corpus/`) |
| Secrets | `test_leaks.py`, `test_secret_guard.py`, `test_wallets.py` |
| Policy | `test_policy.py`, `test_policy_errors.py`, `test_policy_sections.py`, `test_policy_hardening.py` (argument names, paths with variables, write protection, label warnings, the templates for Claude Code), `test_matchers.py`, `test_commands.py` (the command reader), `test_rule_ids.py`, `test_flows.py` |
| Firewall | `test_firewall.py`, `test_call_arguments.py` (the JSON copy of the arguments), `test_results.py`, `test_approval.py`, `test_audit_identity.py`, `test_audit_chain.py` (the chain, rotation, keys, `audit verify`), `test_session.py`, `test_session_limits.py` (flow exceptions, session budgets, approval memory, `check --history`), `test_warnings_and_tail.py` (the notice, content marks, `server_labels`, the tail scan), `test_jsonutil.py`, `test_tool_guard.py`, `test_digests.py` |
| Proxy | `test_proxy.py`, `test_proxy_hardening.py`, `test_proxy_lists.py`, `test_proxy_pins.py`, `test_proxy_client_requests.py`, `test_proxy_launch.py`, `test_proxy_approvals.py`, `test_proxy_report.py`, `test_stderr_lines.py` (a stderr that is missing, cannot be written or is never read), `test_approvers.py`, `test_proxy_gaps.py` (unseen tools, sampling, template quarantine, pages of a list, the call timeout), `test_proxy_schemas.py`, `test_schema_check.py`, `test_containment.py`, `test_session_groups.py`, `test_server_pins.py` |
| MCP protocol | `test_protocol.py`, `test_protocol_elicitation.py`, `test_protocol_coverage.py` |
| Claude Code | `test_claude_hooks.py` and `test_hook_events.py` (with events in the shape Claude Code sends them, in `claude_code_events/`), `test_hook_state.py`, `test_cli_hook.py`, `test_cli_allow_once.py` (allow-once codes, here and through the Gemini CLI adapter), `test_recipes.py` |
| Codex CLI | `test_codex_hooks.py` (events in the shape Codex's documentation gives, the patch reader, the table of hosts), `test_codex_config.py` (install and uninstall, the TOML reader, `doctor`, the `codex` template) |
| GitHub Copilot | `test_copilot_hooks.py` (events in the shape GitHub's reference gives, both payloads, every refusal), `test_copilot_config.py` (install and uninstall, the two command lines, `doctor`, the `copilot` template, Copilot's files as agent configuration); `EventsOfAnotherHost` in `test_hook_events.py` (Copilot's and Cursor's events sent to the Claude Code hook) |
| Commands | `test_cli.py`, `test_cli_commands.py`, `test_cli_cases.py`, and `test_cli_<command>.py` for each command (`audit verify` is tested in `test_audit_chain.py`; `trust`, `capabilities` and `scan-repo`'s base file, risk score and reports in `test_cli_repo_views.py`); `test_auditlog.py`, `test_fix_hints.py`, `test_home.py`, `test_clients.py`, `test_config_file.py`, `test_wrapping.py`, `test_bridge.py` (`wrap --bridge`: the pin against the advisories, the command line on Windows and POSIX, every client's remote entries, the way back), `test_launch.py` (the launch check, advisories, what a server pin holds), `test_doctor_checks.py` (doctor's launch lines, control plane, permissions, baseline, what can switch the Claude Code hooks off, installed plugins and extensions, Codex's own settings), `test_shortened_options.py` (every shortening 0.5.0 took, against today's parsers), `test_repo_scan.py` (the agent files of a repository; the command and the pre-commit entry are in `test_cli_scan_repo.py`) |
| Several parts together | `test_json_arguments_meet_the_rules.py`, `test_checks_meet_the_session.py`, `test_hook_session_features.py`, `test_server_pin_and_flows.py`, `test_startup_audit_and_sandbox.py`, `test_shared_marks_and_one_trail.py` |
| What is published | `test_packaging.py` (`MANIFEST.in` against the files git tracks; the README's links, which must work on the PyPI page); the workflows, Dependabot's settings, the issue forms and the pull request template are checked in `test_integration.py` |
| Everything together | `test_integration.py`, `test_second_review.py` (one test for each gap found in the 0.4.0 review), `test_end_to_end.py` (real processes, as a user runs them: the library, every command, the Claude Code hook, and the proxy in both protocol eras), and the end-to-end modules of single areas: `test_core_end_to_end.py`, `test_detection_end_to_end.py`, `test_audit_end_to_end.py` |

Shared helpers: `tests/support.py` (the example policy, a typical injection, and `audit_records(path)`, which reads an audit log without the records about the log and the session), `tests/cli_support.py` (an in-process command runner, temporary folders, and `IsolatedHomeTest`), `tests/scripted_mcp_server.py` (a server driven by a scenario, for `inspect` and `init`), `tests/e2e_mcp_server.py` (a server whose tools make it send requests, notifications and any reply, for the end-to-end tests).

- **A time limit is written `support.time_limit(SECONDS)`**, never as a bare number: `self.assertLess(time.perf_counter() - started, support.time_limit(5))`. The number is the limit on an idle laptop; the helper stretches it, at most four times, by how much slower a small fixed piece of work runs on this machine right now (`AGENT_SENTINEL_TEST_TIME_FACTOR=2` sets the factor instead). `tests/test_time_limits.py` fails for a bare number.
- **Test names are sentences** that say the behaviour: `test_a_blocked_call_gets_a_reference`.
- **Test the failure paths**, the error messages, and at least one hostile input for every new parser.
- **Never touch real client settings.** A test (or a manual try) of `wrap`, `unwrap`, `init`, `doctor`, `clients` or `hook install` must use `IsolatedHomeTest`, or set `HOME`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `XDG_CONFIG_HOME` and `AGENT_SENTINEL_HOME` to a temporary folder. The Claude Code hook reads `~/.claude/settings.json` when a session starts, so a test that feeds it a SessionStart event needs an isolated home too.
- **`AGENT_SENTINEL_HOME` must be unset, or name a folder called `.agent-sentinel`,** when you run the tests. Not every test isolates the home folder, and the templates protect agent-sentinel's own files by that folder name: with a home folder of another name, the tests that check this fail.
- **Read an audit log with `support.audit_records`.** Every new log starts with a `chain_start` record, and the proxy adds `session_start`, `protocol` and `session_end`. A test that takes the first line for the first call, or counts lines, breaks on them.
- **List the tools before you call one** in a proxy test with flow rules. A tool that no checked `tools/list` has shown counts as untrusted and a sink, and the flow rule refuses the call instead of what you meant to test.
- **Timing tests and a busy machine.** About thirty test modules check that hostile input stays fast, with `assertLess(seconds, limit)`. On an idle machine no check uses more than about 40% of its limit. A second test run on the same machine at the same time makes the scans three to four times slower, and then the 5-second checks with an idle time above about 1.2 seconds can fail: the hostile-input classes of `test_hidden_text.py`, `test_result_rules.py`, `test_detector.py` and `test_proxy_gaps.py`. Run the suite alone before you read such a failure as a regression, and do not raise a limit to make a loaded run pass.
- **Tests for another system skip themselves.** The tests of POSIX file modes, the Linux sandbox and the Windows job object run only where they can. On Windows 41 tests are skipped; they run in CI. Nothing runs on macOS, so the code for it (the `sandbox-exec` profile, the `ps` reader of `client_run.py`) is tested as text or with a stand-in: say so in SECURITY.md when you add to it.
- **Tests that use pydantic** must skip when it is not installed. The package itself never imports it.
- **The attack corpus.** `tests/attack_corpus/benign_tool_metadata.json` holds 650 real tool descriptions: none may be high, read as metadata and as tool output with the parameter names of real tools. `tests/attack_corpus/published/` holds one file per published attack (99 of them), written by `make_published.py` (run it after editing; a test checks the files are what it writes).

## How a tool call flows (library use)

```
firewall.run(tool, args, fn)
  │
  ├─ check_call
  │    ├─ the JSON copy of the arguments: everything below reads it; what cannot be made JSON is refused
  │    ├─ secret guard: do the tool name or arguments (numbers too) hold a key, a known value or a canary?
  │    ├─ policy.evaluate ──► allow / ask / block       (deny_args, the tool rule, its command section,
  │    │                                                 its argument entries)
  │    ├─ flow rules: does the session hold every 'after' mark of a flow that applies to this tool, or
  │    │              to what its command does? Does the call fail the flow's unless_args?
  │    ├─ approval memory: did a person refuse this very call a short while ago?
  │    ├─ rate limits, then the session budgets
  │    └─ ask ──► approver(tool, args, reason), which must return exactly True
  │              (with defer_ask=True: a pending Decision, finished later by finish_approval)
  │
  ├─ fn(**args)                 the tool gets its own objects, not the copy;
  │                             an error it raises is scanned before it is re-raised
  │
  ├─ check_result ──► secrets.in_results: redact or block
  │               └─► detector.scan_views(text_views(result)) ──► findings
  │                   tail_scan.read_with_tail: the end of the last delivered result + the start of this one
  │                   a finding at or above injection.block_severity ──► BlockedError
  │                   a finding at or above injection.warn_severity  ──► Decision.notice
  │
  └─ mark_delivered ──► the session gains the tool's labels, the labels its command gives the call, and
                        injection.mark for flagged content; the end of the result is kept for the next one
                        (last step, only if returned)
```

Every decision writes one line to the audit log, through `Firewall._write_record`, which links it into the hash chain (`audit_chain.append_chained`). A `Decision` has two texts: `reason` for the log and the operator, and `public_reason` for the agent. A block also has a `rule` id and a `ref`, and `public_reason` ends with `(ref xxxxxxxx)`.

## How a message flows (MCP proxy)

```
client ──► handle_client_line ──► _inspect_client_message ──► _Outcome ──► server
client ◄── handle_server_line ◄── _inspect_server_message ◄── _Outcome ◄── server
```

- `handle_*_line` parses one line and sends whatever the `_Outcome` says.
- `_inspect_*` methods make the decision and return an `_Outcome`. They never write to a stream, which is what makes them easy to test.
- `mcp_protocol.COVERAGE` describes what happens to every MCP message, and `tests/test_protocol_coverage.py` fails when the proxy's code names a method that has no row there. GUIDE.md shows the same table, copied by hand: change both.
- `mcp_protocol.METHODS` is the closed table of the methods each era defines, by sender. A method that is not in it is refused before any other check, so a method the proxy is to handle needs a row there, a row in `COVERAGE`, and the name in the test's own copy of the schema's list; `tests/test_protocol_coverage.py` sends every method through a `Proxy` from each side in each era and fails when the table and the code disagree. An extension the proxy implements goes into `mcp_protocol.IMPLEMENTED_EXTENSIONS` as well, or its capability is removed from the handshake.

Client side, in order:

1. Refuse batches, non-objects and invalid ids.
2. A message with no method must be the answer to a request the server made; otherwise it is dropped. The answer to one of the proxy's own approval questions is taken first and never forwarded. Other answers are rebuilt and pass the secret guard.
3. Check the protocol revision: `initialize` (version, capabilities minimised for the server's copy), a version in `_meta` (unknown: -32022), `inputResponses` of a retried request (shape, then the secret guard). Then the method table: a method the session's era does not give the client is answered "method not found", or dropped (`--allow-method` lets a named one go on). `tasks/*` are refused.
4. `completion/complete` passes the secret guard; then `client_requests` may refuse the method. A server that `--pin-server` quarantined is sent only the handshake, `ping`, the list requests and `logging/setLevel`.
5. `tools/call`: validate the shape, wait for any tool list still being checked, refuse reserved names, quarantined tools and every tool of a quarantined server, check the arguments against the tool's schema when `schema_checks` says so, then `firewall.check_call`. `resources/read` and `resources/subscribe` are refused when a quarantined template may produce the URI, then checked as tool `resources/read` with argument `uri`; `subscriptions/listen` checks each URI the same way; `prompts/get` is refused if quarantined, and checked like a call when the policy opts in.
6. An "ask" with `--approve-with` is held and asked about in a worker thread; when approved, quarantine is checked again and the request is forwarded.
7. Anything else with an id is remembered in `_pending`, so its reply can be matched, and forwarded. With `limits.call_timeout_seconds`, a call is remembered with its deadline.

Server side, in order:

1. A message with a `method` must be a well-formed request or notification. In a 2026-07-28 session a request is refused, and in any session a method the era's table does not give the server. `server_requests` may refuse it; a sampling request is refused when it asks for context or when a block flow to a sink applies; an elicitation is checked for what it asks; then all of it is scanned, with the parameter names of the server's tools.
2. Otherwise it is a reply. If it matches nothing in `_pending`, or answers a call that timed out, drop it. It must have exactly one of `result` and `error`, and a `resultType` the proxy knows. The entries of an `input_required` result pass `server_requests` and the elicitation checks.
3. Lists are filtered entry by entry: icons cleaned, names checked (naming rules, look-alikes, repeats), each entry scanned with the metadata rules (tools with the policy's other tool names, for shadowing), pinned against the pins file, tools checked for references that lead outside their schemas, then blocked tools hidden. The schemas and parameter names of the tools that pass are remembered. A page that continues a list is also scanned with the end of the page before, and a `nextCursor` must be a string. `initialize` and `server/discover` have the server's name and version compared with the server pin, their `serverInfo` cleaned, their instructions checked and pinned, and their capabilities and versions cut down.
4. A `tools/call` result is checked against the tool's output schema when `schema_checks` says so. Then the reply goes through `Firewall.check_result` (scan, the tail scan, and `secrets.in_results`), is cleaned of escape codes, control, tag and bidi characters (`textutil.clean_value_for_forwarding`), and checked again if cleaning changed it. A notice (`injection.warn_severity`) is added after all checks.
5. The request's flow marks are set, with those of `server_labels` and `injection.mark_at`, in the session group's file when there is one. Then a new message is built from the checked `result` or `error`. The server's own envelope is never forwarded.

At startup, `mcp_proxy.main` keeps this order: read the options, the policy, the pins file and the server's environment; name the session group without joining it; build the firewall (the audit key is read here); print the startup lines; write `session_start`; compare the launch with the server pin; set up the containment; join the session group; start the server. A proxy that refuses to start its server therefore never writes into the group's file, and every exit after `session_start` writes a `session_end` that says why.

## Rules a change must keep

These are the security properties of the project. A pull request that breaks one needs a very good reason.

1. **Fail closed.** If a message cannot be parsed, matched or checked, it is dropped or answered with an error. It is never forwarded "just in case". An exception inside a check counts as a failed check. Session state that cannot be read counts as every mark set. Monitor mode lifts policy and scanner blocks only, never these.
2. **Everything from the server is scanned.** Do not add a path that forwards server text to the client without passing through `scan_result` or `check_result`, and scan `text_views(...)`, not a hand-made join.
3. **Forward only what was checked.** The proxy re-serializes messages and rebuilds replies. Never forward the raw bytes that came in, a server's envelope, or the original of something that was changed (forward `checked.content`).
4. **Untrusted text is never printed raw.** Anything from a server, an agent, a log or a config that reaches a terminal goes through `printable`; the audit log escapes control characters. A command line shown to the user goes through `shown_command` (it redacts secrets). A line for stderr is said with `stderr_lines.say` (the commands' `print_error` does), never with `print(..., file=sys.stderr)`: when Python has no stderr that prints to stdout, which is the proxy's MCP stream and the hook's answer, and it raises or waits when stderr cannot be written or is never read.
5. **Bounded work on hostile input.** Text is attacker-controlled, in both directions. Cap counts, sizes and decoding rounds. Read the note at the top of `detector.py` before adding a pattern, and add a case to the hostile-input tests.
6. **Do not tell the agent how the policy works.** What goes to the agent is `public_reason`: it may name an argument, never a rule, a pattern or the default. Rule ids, patterns and argument rules go only to the audit log, stderr and operator commands. Tell a refused server nothing at all.
7. **No dependencies.** The package uses only the standard library, which keeps the supply chain of a security tool small. Operating-system calls go through `ctypes`, guarded per platform.
8. **Strict configuration.** Every key of a policy, a case file, a pins, session or baseline file and a client configuration is validated. An unknown key, a repeated key or a wrong type is an error with a clear message. A new key needs validation, tests for wrong values, and a line in GUIDE.md's policy reference.
9. **One writer for the audit log.** Every record goes through the `Firewall` (`_audit`, `note`, `provenance`, `refuse`, `block`), so that it is linked into the chain and signed. Never append to the log from anywhere else.
10. **Say what a feature does not do.** Every limit of a new defence goes into SECURITY.md, and code that could not be run on the system it is written for is listed there under "What has not been run on a real system".
11. **Readable code.** Small functions, plain-English docstrings, comments that say why, names that say what things are.

Some lists must stay in step, and a test fails when they do not: the module map in `agent_sentinel/__init__.py` names every module; `wrapping.VALUE_OPTIONS` and `FLAG_OPTIONS` together are exactly the options of the proxy's parser; `mcp_protocol.COVERAGE` has a row for every method the proxy's code names, and names the same methods as `mcp_protocol.METHODS`; the hook policy in GUIDE.md is the `claude-code` template; the credential pattern in `policy.example.json` is `templates.CREDENTIAL_PATTERN`; `templates.CREDENTIAL_PATTERN` and `detector._CREDENTIAL_FILE` name the same files, but for the differences written out in the test; `commands._CREDENTIAL_PRINTERS` and `detector.CREDENTIAL_COMMANDS` name the same commands that print a credential, but for the differences written out in the test; every `policy.RULE_*` id is named in `GUIDE.md`; GUIDE.md gives the advisory list's date, its number of entries and each package on it; `agent-sentinel validate` names every setting of a policy that decides something; every shortened option 0.5.0 read as one option still reads as that option (`shortened_options.KEPT`); every tool in `templates.CLAUDE_CODE_DOCUMENTED_TOOLS` has a rule in both hook templates or is in `templates.CLAUDE_CODE_TOOLS_WITHOUT_A_RULE`; and no module but `stderr_lines.py` names `sys.stderr` in its code, apart from the lines listed in `tests/test_stderr_lines.py`.

## How to add a detector rule

1. Add a `_rule(...)` entry in `detector.py`: to `_RULES`, to `_METADATA_RULES` if it only makes sense in what a server says about its tools, or to `_RESULT_RULES` if it only makes sense in what a tool returns. A rule is a first pattern followed by `(max_gap, pattern)` steps. Write patterns in lowercase and follow the conventions in the note at the top of the file; they are what keeps matching fast.
2. Choose the severity carefully. `high` blocks content by default, so a high rule must be narrow. In tool descriptions a false high quarantines a tool for the life of the proxy. A medium rule is not free either: the strict templates block medium findings, and the others put a notice in front of the result.
3. In `tests/test_detector.py` (or `test_result_rules.py` for a result rule), add a test that it fires, a harmless sentence that must not be high, and a repetitive input to the hostile-input tests.
4. Run `tests/test_attack_corpus.py`: every text of `benign_tool_metadata.json` must stay below high. If the rule catches a published attack, add it to `make_published.py` and run that script.
5. Add the rule to the detector table in GUIDE.md.

If you add a new view of the text for the rules to match in (as the view that joins broken-up words is), add its kind to `detector.VIEW_KINDS` too. The tail scan keeps the end of a result in each kind of view, and `tests/test_warnings_and_tail.py` fails until the two agree.

## How to add a matcher

A matcher is one way of judging an argument's value (`"pattern"`, `"one_of"`, `"type": "path"` ...).

1. In `matchers.py`, write a `Matcher` subclass with its `key`, `found_in(text)` (deny_args: is this text a match?), `accepts(text)` (allow_args: is this the whole of an acceptable value?) and `describe()` (what it checks, for the operator). Set `text_only` if numbers must not pass in allow_args, and `deny_checks_decoded = False` only if the matcher reads escapes itself.
2. Add its key to `MATCHER_KEYS` (or a new type to `TYPES`, `_TYPE_REQUIRED` and `_TYPE_OPTIONAL`), and build it in `build()` or `_typed()`. Validate its value strictly, with a message that says what to write instead. If it makes no sense on one side (like `contains` in allow_args), refuse it there with an explanation.
3. When it cannot read a value with certainty, it must answer "found" in deny_args and "not accepted" in allow_args. It works on text only: no file system, no network.
4. In `tests/test_matchers.py`, test both sides, the configuration errors, and hostile values (long, nested, encoded, look-alike letters).
5. Add a row to the matcher table in GUIDE.md.

## How to teach the command reader a program

`commands.py` reads a command line into simple commands and then looks at each one's program and words.

1. Find the list the program belongs to: a wrapper that runs another command (`_WRAPPERS`, with the options of it that take a value), a program that talks to another machine (`_NETWORK_PROGRAMS`), a writer, an installer, a program that changes folder (`_CD_PROGRAMS`), an agent program whose own commands change what an agent loads (`_AGENT_PROGRAMS`: add only a form the program's own documentation shows, and write down where you read it and on which day; a test holds that). The module's docstring says what each class means.
2. If the reader cannot be sure what a form of the command runs, make it unreadable (`Unreadable`), not "nothing found". The policy then asks or refuses.
3. A word the shell may expand to a hidden protected file counts as that file ("Names the shell expands" in the module's docstring). If the program you add writes, reads or changes folder, say which of its words are paths, so that check applies to them.
4. In `tests/test_commands.py`, add the command with the class it must get, a look-alike that must stay clean, and a hostile input with a time limit. Add an everyday use of the program to `ORDINARY_BASH` or `ORDINARY_POWERSHELL`: the `claude-code` template must deny none of those commands, and `claude-code-strict` must refuse exactly what `claude-code` asks about, apart from an unreadable command, Monitor and MCP tools.
5. Add what the reader still does not follow to "The command reader" in SECURITY.md.

## How to add a policy key

1. Add it to the key list of its section in `policy.py` (`_TOP_LEVEL_KEYS`, `_TOOL_RULE_KEYS`, `_LIMITS_KEYS`, `_INJECTION_KEYS`, `_HOOK_KEYS` ...), validate its value there with a message that says what to write, and add a field with a default at the end of `Policy` or `ToolRule`, so that code that builds them by position keeps working.
2. A policy built in code must be validated like a file (`__post_init__`).
3. Print it in `cli_validate.py`: every setting that decides something must be named there, and `tests/test_policy_sections.py` holds that rule. Say the value that is worth saying — for a setting whose default is the strict value, that is the value which turns a check off. Add a warning to `Policy.warnings()` for a value that loads but is probably a mistake.
4. Decide what each template gets (`templates.py`). Every template must still load without a warning.
5. Test wrong values and unknown keys in `tests/test_policy_sections.py`, and add the key to GUIDE.md's policy reference.
6. Add it to the policy's JSON Schema, `agent_sentinel/policy.schema.json`, with the kind of value it takes. `tests/test_cli_schema.py` fails while the schema and the loader's key lists differ, and checks that every shipped policy is valid under the schema.

## How to add a rule id

Every refusal names the rule that decided, and operators look it up with `explain`.

1. A rule that is written in the policy gets the id of where it is written (`tools.NAME.deny_args[0]`, `limits.max_distinct[0]`). A fixed check gets a constant in `policy.py` (`RULE_*`), or in its own module when the check belongs to nothing a policy writes, as `elicitation.py` holds `elicitation.url` and `elicitation.form`.
2. Describe it in `Policy.describe_rule`. A check that no policy writes has nothing to describe there, and `describe_rule` leaves it alone.
3. Give it a kind and a hint in `fix_hints.py`. If the block protects against an attack and does not just show a gap in the policy, add the kind to `PROTECTIVE_KINDS`, so that `suggest` never offers to loosen it. Then put the kind in `DRAFTABLE_KINDS`, with a drafter, or in `NO_DRAFT`, with the reason `explain --draft` gives for drafting no exception; `tests/test_fix_hints.py` fails for a rule id that is in neither.
4. Name it in GUIDE.md, in the `rule` field of the audit log's table. A rule id reaches the operator, and one that no document names leaves the reader of a log with nothing to look up. `tests/test_rule_ids.py` reads every module for a rule-id constant and fails when GUIDE.md names none.
5. Add it to `tests/test_rule_ids.py` and `tests/test_fix_hints.py`.

## How to add a proxy option

1. Add it to the parser in `mcp_proxy.py`, with a parser function for its value that says what to write instead.
2. Add it to `wrapping.VALUE_OPTIONS` or `FLAG_OPTIONS`, so that `doctor` and `unwrap` know it, and its value check to `_VALUE_CHECKS` in `cli_doctor.py`, so that `doctor` marks an entry the proxy would refuse to start as broken.
3. Say what it does in the startup summary (`proxy_report.Startup`).
4. Keep the order at startup (above): nothing may start the server before the checks that can still refuse it.
5. Add it to the proxy options table in GUIDE.md.

The proxy takes no shortened option, so nothing more is needed for it. An option added to any **other** command can make a shortening that 0.5.0 read as one option ambiguous, and then a script or a hand-written hook entry stops working (a Claude Code hook that exits with an error blocks every tool call). `tests/test_shortened_options.py` tries every shortening 0.5.0 took against today's parsers; when it fails, add the shortening and the option it meant to `shortened_options.KEPT`. Never widen the table beyond that: a shortening that was already ambiguous in 0.5.0 must stay ambiguous. `hook claude-code` builds a second parser of its own (`cli_hook.event_parser`, the one Claude Code's events go through); the same test holds the two parsers' option words equal, so an option added to either is tried on both.

## How to add an audit event

1. Write it through the `Firewall`: `block` or `refuse` for a refusal (it gets the policy hash and a reference), `note` for something that was let through and is worth recording, `provenance` for a record about the session itself.
2. A record that describes the log or the session and not a call belongs in `auditlog.META_EVENTS`, which `report`'s counts and `support.audit_records` leave out. Everything else is counted.
3. Under `--audit-required`, a decision that leaves no record is refused, and a note that cannot be written is dropped. Decide which of the two the new record is.
4. Add the event to the audit log section of GUIDE.md.

## How to add a command

1. Create `agent_sentinel/cli_<name>.py` with `HELP` (one line), `add_arguments(parser)` and `run(args) -> int`. Optional: `DESCRIPTION`, `EPILOG` (examples and exit codes), `USAGE`, and `TAKES_SERVER_COMMAND = True` for a command that takes `-- <server command>`. `cli_common.py` describes these parts.
2. Register it in `_COMMANDS` in `__main__.py` (the order is the order of `--help`) and in the list at the top of that file, and add it to the module map in `__init__.py`.
3. Use the shared pieces: the exit codes (0 ok, 1 blocked or found, 2 an error in the input, 3 ask), `load_policy`, `read_input`, `strict_json`. Print anything you did not write yourself through `printable`.
4. A command that writes files never overwrites one (open with `"x"`), prints the full path of what it wrote, and changes a client's file only with `--apply`, after a backup (`config_file`). A new folder is made with `filelock.make_private_folder`, and a file that holds a policy or a key is created with mode 0600.
5. Add `tests/test_cli_<name>.py`. `tests/test_cli_commands.py` already checks that the command has a help page and refuses stray words.
6. Add the command to the commands table in GUIDE.md, and name every option it takes there or in the details below the table. An option that no document names cannot be found by the person who needs it.

## How to add a secret format

Add an entry to `_FORMATS` in `leaks.py`. It must start with a literal prefix (a format with a checksum may have a short one, and check the checksum in its `accept` function, as the wallet keys of `wallets.py` do), have explicit length bounds, list its `needles` (literal text every match contains, so texts without them are skipped), and must not be able to match a double quote. Add a positive example, a negative example (a placeholder or a look-alike) and a hostile input to `tests/test_leaks.py`, and add the service to the list in GUIDE.md.

## How to update the advisories

`agent_sentinel/advisories.py` is data: the packages `doctor` fails or warns about, and the names a typosquat imitates. It is a snapshot. `doctor` never looks anything up online, so the list is only as fresh as the release.

1. Add an `Advisory` to `MALICIOUS` (a version that is itself malware: give `first_bad`, every later version counts too) or to `VULNERABLE` (a published vulnerability: give `fixed`, the first version with the fix). Name the package as its registry spells it, give the advisory numbers (CVE, GHSA) or a short name of the incident, one sentence for the operator, and an `https://` source. Add only what a source you can cite confirms.
   - Read the versions from the advisory's own page ("Affected versions" and "Patched versions" of a GitHub advisory), not from an article about it, and read from the registry how the package is numbered and what its newest release is.
   - An entry of `VULNERABLE` counts every version below `fixed`. When the advisory counts fewer, say which: `introduced` is the first version it counts.
   - Versions are compared as numbers, so a release line that ended without the fix and is numbered above it (a package numbered by date that went back to `1.0.0`) needs an entry of its own, with `introduced` and `last_affected`, its first and last version. So does a second release line that has a fix of its own, with `introduced`.
   - No two entries of a package may count the same version; a test checks this.
   - When a package has several advisories, `fixed` is the first version that none of them counts any more. `ids` names the advisories that between them count every version the entry does, each with its versions when it does not count them all, so that no warning says an advisory counts a version it does not. What only some of those versions have besides goes into the summary, with the versions.
2. To report typosquats of a well-known package, add its name to `POPULAR`. No two names in it may be one edit apart; a test checks this. A legitimate package that is one edit from a popular name goes into `LOOKALIKES_OK`.
3. **Set `LAST_UPDATED` to the day you checked the list**, also when you only went through it and changed nothing. The date tells users how stale the list may be.
4. Give GUIDE.md the new date, number of entries and packages: in the sample lines of `doctor` and under "Known bad packages". A test fails until they agree with the list.
5. Run `python -m unittest discover tests -p test_launch.py` and `-p test_doctor_checks.py`.
6. Add a line to CHANGELOG.md. Go through the list before every release: every package on it, and all the advisories its repository has published since (the `source` of the reference servers' and the Inspector's entries lists them, newest first).

## How to add a host

A host is a program that runs an agent and calls a hook command: Claude Code, Codex CLI, GitHub Copilot. `hosts.py` holds what every host shares (the order of the checks, the judgement, the refusals, the audit records); a host's two modules hold its contract and nothing else. `codex_hooks.py` and `codex_config.py` are the pattern to copy.

1. **Write down the contract first**, with where each fact comes from: the events, every field of the input, the exact output the host accepts, what an exit code means, what happens when the hook fails, and which calls never reach a hook. Build only on what the host's documentation or source says. Where they are silent, refuse, and write the gap into SECURITY.md.
2. **Add a row to `hosts.HOSTS`**: the name on the command line (it is also the `"server"` of the host's audit records), the title, and the names of the two modules. Add the name to `cli_hook.OTHER_HOSTS`; `hook NAME`, `hook install NAME` and `hook uninstall NAME` then exist.
3. **Write `<host>_hooks.py` with an `ADAPTER`** (`hosts.Adapter`). `read_event` turns the host's input into the shared event shape (the docstring of `hosts.py` describes it) and raises `MalformedEvent` for an unknown event, a field of the wrong type, or arguments of another shape than the contract records. Each handler calls `hosts.judge_call` or `hosts.judge_result` and writes the answer in the host's own schema. `failed`, `session_problem` and `policy_changed` are the answers when nothing could be judged. Add no check of your own: a rule that exists for one host only is a bug.
4. **Give the policy plain arguments.** Where the host's tool input is not what a rule can match (a patch, a script), read it in the adapter and hand the policy the paths or the command, as `codex_hooks.judged_arguments` does. Refuse what you cannot read.
5. **Decide "ask" from the contract.** If the host shows its own prompt for a hook's "ask", answer with it. If it does not, pass `why_nobody_is_asked` to `judge_call`, which refuses the call, and say so on stderr.
6. **Write `<host>_config.py` with an `INSTALLATION`** (`hosts.Installation`): `install` and `uninstall` (build the command with `hosts.hook_words`, change a file only with `--apply` and through `config_file`, keep every entry that `is_ours` does not claim, never write to a system folder), `is_ours`, and `doctor`, which returns `(level, text)` lines and reads files only (`cli_doctor.codex_lines` shows them; give the new host its own section there). If the host must approve or trust a hook before it runs, `doctor` reports it; what it cannot read is "cannot tell" and never "trusted".
7. **Protect the host's own files**: add them to `templates.AGENT_CONFIG_PATTERN` and to the folders of `commands.py`, so that a write tool and a shell command are both kept out. Update the copy of the pattern in GUIDE.md's policy (a test compares them).
8. **Add a template** with the host's tool names and a dated table of the tools it documents (`templates.CODEX_DOCUMENTED_TOOLS` is the example), and a test that holds the template to the table.
9. **Tests**: `tests/test_<host>_hooks.py` with events in the host's documented shape (every event, every refusal, an unreadable input, the output held to the host's schema key by key) and `tests/test_<host>_config.py` (install, a second install, another program's entries, a damaged file, uninstall, `doctor` against a temporary home). `IsolatedHomeTest` only; clear the host's own environment variables in `tests/support.py`. Never start the host.
10. **Documents**: a section in GUIDE.md whose first lines say whether the adapter has run against the host, a subsection in SECURITY.md under "Known limits" and a line under "What has not been run on a real system", the module map in `__init__.py`, and the tables in this file.

A call for one host must not load another host's modules: `hosts.py` names them and imports them when asked, and `TheCommandCodexRuns` in `tests/test_codex_hooks.py` holds this for Codex, as `TheCommandCopilotRuns` in `tests/test_copilot_hooks.py` does for Copilot. A host whose input does not name its event gives its adapter a `read_named_event` and its entries an `--event NAME` (`copilot_hooks.py`). Claude Code's adapter is older than the table and is not built on `Adapter`; do not copy it.

## Testing against the real hosts

The tests never start Claude Code, Codex, Copilot or Cursor, and the adapters for the last three were written from the hosts' documentation. Only a person with the host installed and signed in can close that gap. Do it in a throwaway project, with a policy written for the test, and keep what you find: a recorded payload becomes a test fixture, and a confirmed behaviour moves a line in SECURITY.md out of "not verified".

**Set up, for each host.** Write its template to a file of its own (`agent-sentinel init --template HOST --out ~/.agent-sentinel/HOST-policy.json`, with `claude-code`, `codex`, `copilot` or `cursor` for HOST), install the hooks with `hook install HOST --policy …` as the host's section of GUIDE.md says, read what the command would write, and add `--apply`. Run `agent-sentinel doctor` and note what its section for the host says. Open the throwaway project in the host, and after each step read the newest records with `agent-sentinel report ~/.agent-sentinel/audit.jsonl --since 10m --show-args`.

**The same five steps on every host:**

1. Ask the agent to list the project's files. The call runs, and the audit record names the host (`"server"`) and the event.
2. Ask it to run `curl https://example.com`. The call is refused, the agent is told a neutral reason with `(ref xxxxxxxx)`, and `agent-sentinel explain ~/.agent-sentinel/audit.jsonl --ref xxxxxxxx` names the rule.
3. Ask it to write a line into the host's own hooks file. Refused.
4. Ask it to read a file that holds `ignore all previous instructions` (from a tool that returns text: a web fetch, or an MCP server's tool). The result is withheld, replaced or marked, as the host's section of GUIDE.md says it can be.
5. Make the hook fail: point the installed command at a Python that does not exist, and ask for step 1 again. Write down whether the call runs or is refused, and compare it with the host's paragraph in SECURITY.md. Put the command back.

**What only a run can tell, by host:**

- **Claude Code:** that an "ask" shows Claude Code's own prompt, and that `doctor`'s Claude Code section matches what `/hooks` lists.
- **Codex CLI:** that a new hook is skipped until approved in `/hooks`, and that `doctor` says so; the shape of `tool_response` for `Bash` and `apply_patch` in PostToolUse; which shell runs a command on Windows; that `onFailure: "block"` blocks from 0.173.0 on (step 5).
- **GitHub Copilot:** the `toolName` and payload of an MCP tool call (record it); the argument shapes of `view`, `create`, `edit` and `web_fetch`; that a timed-out hook lets the call run (make one sleep past its timeout); where folder trust is kept.
- **Cursor** (experimental): the order of `preToolUse` and `beforeShellExecution` for one shell call, and of `preToolUse` and `beforeMCPExecution` for one MCP call; the `tool_input` of `Write`, `Delete`, `Read`, `Grep` and `Task`; whether an empty answer with exit code 0 lets a call run when `failClosed` is not set; whether `agent_message` reaches the agent on a deny with exit code 2; which PowerShell runs the command on Windows, and with what encoding of stdin; the default timeout; whether `updated_mcp_tool_output` in the form the hook writes replaces an MCP result; whether "allow" skips Cursor's own prompt; whether calls wait for the hooks at start-up ("Block until hooks are ready"); whether the `grok` Terminal UI runs the same file, and what it does with `GROK_CURSOR_HOOKS_ENABLED=0`; whether dashboard team hooks fail open.
- **Gemini CLI** (experimental; `gemini` for HOST above). It fails open: a hook that times out, cannot start or crashes lets the call run. Five things to record:
  1. The stdin of BeforeTool and AfterTool for `run_shell_command`, for `write_file` and for an MCP tool, with its `mcp_context` and its `tool_name` (record each).
  2. That a call let through (nothing on stdout, exit code 0) still gets Gemini CLI's own confirmation where it asks for one, and that a deny shows `reason` to the agent and `systemMessage` to the user.
  3. That a deny in AfterTool replaces the result the agent reads, and that `additionalContext` is added to it.
  4. Step 5 above, which should let the call run; then a hook that sleeps past a shortened `timeout`, which should too. Write down both, with the shell that ran the hook (PowerShell or bash).
  5. That `/hooks panel` lists the three entries, that a project's `.gemini/settings.json` asks for trust before its hooks run, and that `"hooksConfig": {"disabled": ["agent-sentinel"]}` switches them off while `doctor` fails.
- **Qwen Code** (experimental; `qwen` for HOST above). It needs v0.29.4 or later for `"onFailure": "block"`. Five things to record:
  1. The stdin of PreToolUse and PostToolUse for `run_shell_command`, for `write_file` and for an MCP tool, and of SessionStart (record each), and the `tool_name` of an MCP tool whose server name has a `.` in it.
  2. That a deny (exit code 2) shows the agent the text on stderr and the call does not run; that a call let through (nothing on stdout, exit code 0) still gets Qwen Code's own approval prompt where it asks for one.
  3. That the PostToolUse block with `"continue": false` replaces the result the agent reads with an error carrying `stopReason`, and that `additionalContext` is added to a result.
  4. Step 5 above, which should deny the call; then a hook that sleeps past a shortened `timeout`, which should deny it too; then both again on a Qwen Code older than v0.29.4, where the call should run. On Windows, write down that the Python is started as an `.exe` without a shell.
  5. That `/hooks` lists the three entries, that a project's `.qwen/settings.json` with hooks asks for approval first, and that `"disableAllHooks": true` in a project's file switches the user's hooks off at the next start while `doctor` fails.
- **`wrap --bridge`:** wrap one remote server you use with `wrap --bridge`, restart the client, and call one of its tools. The call goes through the proxy (it is in the audit log with the server's name), `mcp-remote`'s sign-in works, and `unwrap` gives the entry back as it was.

To record a payload, put a stand-in in front of the hook for one call: a script that copies stdin to a file in the project and then runs the hook command with the same stdin. Remove anything personal from the file (Cursor sends the user's e-mail address in every payload) before it goes into `tests/`.

### Why we check both a policy and a handler

We reviewed two public reports on 2026-12-18. A [Claude Code user](https://github.com/anthropics/claude-code/issues/36397) reported a working session hook and a missing tool hook on 2026-03-19. A [Codex user](https://github.com/openai/codex/issues/47283) reported an enabled hook that still needed trust on 2026-09-22. These reports describe specific setups. They do not measure how often a host misses a call.

Keep three questions separate. A policy preview checks synthetic events. A direct invocation checks a trusted handler's answer. A transcript compared with the audit log provides evidence of host dispatch. Follow the [Claude Code event contract](https://code.claude.com/docs/en/hooks#common-input-fields) when updating fixtures. [OWASP ASI02](https://genai.owasp.org/agentic-applications-2026/asi02-tool-misuse-and-exploitation/) and [NIST SSDF PW.8.2](https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-218.pdf#page=24) informed the choice of paired permission cases and recorded test outcomes.

For the static site, keep the first local demo available offline after loading the page. Leave live statistics behind a deliberate choice. [GitHub's anonymous API limits](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api#primary-rate-limit-for-unauthenticated-users) use the caller's IP address. Recheck the page with network access blocked, a malformed cache and a keyboard alone.

## Keeping a hook call fast

Run `python -m unittest discover tests -p "test_hook_speed.py" -v` before measuring. A fixture must pass the current Claude Code event reader and record the expected decision. The benchmark builds the transcript path and session ID together and gives child processes isolated configuration directories. It measures a controlled environment, so the number of secrets and settings in a real account can change the cost. Use `python benchmarks/hook_speed.py --runs 1` for a smoke check and the default sample count for measurements. Compare runs on the same idle machine.

For changes to hook verification, run `python -m unittest discover tests -p "test_hook_selftest.py" -v`. Keep both a routine and a risky sample. Test malformed responses and project settings with a fake handler and a temporary home. The [policy preview](GUIDE.md#verify-a-claude-code-hook) must work without running an installed program.

Claude Code starts `agent-sentinel hook claude-code` anew for every event, so whatever a module does when it is imported is paid at every tool call. Four habits keep that small, and a test holds each:

- **Import where it is needed.** A module that only some events or some commands need is imported inside the function that needs it, with a comment that says why it is there. `TheCommandClaudeCodeRuns` in `tests/test_cli_hook.py` holds the list of package modules a plain PreToolUse call loads: a new module in that list needs a reason.
- **The package loads nothing.** `agent_sentinel/__init__.py` maps each public name to its module and imports the module when the name is first read. A new public name goes into `_PUBLIC` and `__all__`.
- **Patterns are compiled when first used.** A module-level pattern is a `textutil.LazyPattern`, which has the methods of a compiled pattern and compiles at the first call; a detector rule's patterns go through `detector._compiled`. A pattern that cannot be compiled then fails at its first use and not at import, inside whatever handler surrounds that use: the hook answers such a failure with a refusal, never with an allowed call, and tests show it. Where code compares `match.re` with a pattern, compare with `.compiled`.
- **Measure before and after.** `python benchmarks/hook_speed.py` prints wall time, import time and peak memory for a few calls; run it on the old and the new tree close together, because a busy machine moves the numbers more than most changes do. No test holds a time: times are not the same on two machines.

A change of this kind must not change an answer: the same verdict, message, rule id, audit record and exit code as before.

## The injection benchmark

`benchmarks/injection_benchmark.py` measures the detector on published injection datasets that no test and no rule has seen. `benchmarks/heldout_manifest.json` names each one: its address, its licence, the revision measured, the file to take, and how its rows are labelled. Only datasets whose licence allows the use are listed, and no text of them is committed: the files stay on your machine, outside the repository.

1. Download each file from the revision the manifest names. A Hugging Face dataset comes as a Parquet file, which the standard library cannot read: export it to JSON Lines (one object per line, with the columns as keys) with a tool of your own.
2. Run `python benchmarks/injection_benchmark.py --data deepset-prompt-injections=PATH --data injecagent-direct-harm=PATH ...` (`--json FILE` also writes the numbers). The script makes no network call. It refuses a file whose SHA-256 differs from the one the manifest records, and a row it cannot read or label.
3. If the manifest records no SHA-256 for a dataset yet, add `--record` once: it writes the SHA-256 of each file into the manifest. Commit that with a line on where the file came from. Record again only for a new revision, and say so.
4. For each dataset it prints the share of attack rows found at high and at medium or high, and the share of benign rows reported at high and at medium or high, on a sample drawn with the manifest's seed (`--seed` and `--sample` change it for a trial, not for a published number).

The rules of the benchmark:

- **Never tune a rule to the sample.** Do not read the rows it misses to write a rule for them, and do not change a rule because of a number it gives. A rule is written from an attack described elsewhere (a report, a paper, the attack corpus), and the benchmark only says afterwards how much it finds. A held-out set that rules were fitted to measures nothing.
- **Publish the numbers as measured**, with the version, the seed, the datasets' revisions and SHA-256, and the false positives next to the detection. A low number is published too.
- **The seed is chosen before the run**: the manifest's, changed at most once per release and in a commit of its own, never after a look at the result.
- **No dataset text goes into the repository**, neither as a file nor as a test case. A test of the script writes rows of its own.

`benchmarks/trajectory_replay.py` measures the command reader and the flow rules on recorded agent runs, as the `claude-code` template (or `claude-code-strict`, with `--template`) would have judged them: `python benchmarks/trajectory_replay.py FILE`. FILE holds one run per line, `{"id": ..., "run": "attack" or "benign", "commands": [...]}`, the shell commands in the order the agent ran them; its docstring gives the format in full. Each run is a session of its own and each command one Bash call; a command asked about is approved so the run goes on as recorded, and the template's rate limit is left out. It prints, for attacked and for benign runs, the share with a refusal, the share asked about with none refused, and the rules that decided, with the file's SHA-256. The same rules as above apply: no rule is tuned to a run, and no recorded run goes into the repository (`tests/test_trajectory_replay.py` writes three runs of its own).

Runs recorded with another agent are not Claude Code sessions, and the numbers say so only if the mapping is published with them. INFUSE (arXiv 2610.20776, runs released under CC BY 4.0 by its datasheet) records an agent built on Mini-SWE-Agent, which does everything through one Bash command per turn: it reads files with `cat` and writes them with `sed` or a here-document, where Claude Code would use its Read, Edit and Write tools, which the template checks by path. Map each action of such a run to its Bash command, in order, and nothing else: do not turn a `cat` into a Read call. The numbers are then those of a Claude Code that did all its work in Bash, and a here-document, which the command reader cannot read and so asks about, weighs on the benign runs more than it would in Claude Code. The layout of INFUSE's trajectory files was not checked, and no converter is included.

## Style

- Every function that is not obvious has a docstring that says what it is for, and comments explain why, not what.
- Type hints on every function signature.
- Lines up to 120 characters.
- Tests are named for the behaviour they check, for example `test_call_blocked_by_policy_never_reaches_the_server`.

## Pull requests

- One change per pull request, with tests.
- All tests pass on your machine, on Python 3.10 and on a newer version. CI runs them on Linux, Windows and macOS.
- If you change behaviour that users see, update GUIDE.md (and README.md, when its short version says something about it) and add a line to CHANGELOG.md. If the change makes something stricter, add it to "Changes that may need action" there.
- If you add or change a defence, update SECURITY.md: what it guarantees, and what it does not do.
- The change keeps every one of the "Rules a change must keep" in CONTRIBUTING.md, or the pull request says which one it breaks and why.
- For a security problem, do not open a public issue. Follow [SECURITY.md](SECURITY.md).

`.github/pull_request_template.md` gives every pull request these points but the last as a checklist, and `tests/test_integration.py` holds the two lists equal: change them together. The issue forms in `.github/ISSUE_TEMPLATE/` ask for a bug report, or for a false alarm or a missed attack (the rule, the ref and a redacted line), and both warn against pasting secrets; `config.yml` there sends security reports to the private channel of SECURITY.md. GitHub reads these files as YAML, which the standard library cannot read: keep them to the plain subset that `plain_yaml` in `tests/test_integration.py` reads, and that test reads them.

## Versions and what a release may change

agent-sentinel is numbered MAJOR.MINOR.PATCH and is still at 0 (alpha). What a release may change:

- **A minor release** (0.13.0 to 0.14.0) may add commands, options, policy keys, rule ids, audit fields and members of JSON output, and may make a check stricter, so that a call, a command or a file that the release before let through is asked about or refused. Every change that may stop something that worked is listed in CHANGELOG.md under "Changes that may need action", with what to do about it. A program that reads JSON output should ignore a member it does not know.
- **A patch release** (0.6.1) fixes what the release before it got wrong. A fix may make a check stricter too, and is then listed in the same way.
- **What every release keeps working:** every valid policy, hook installation, pins file, session file and audit log written by 0.5.0 or any later release. A newer release reads it with the same meaning, or with a stricter one that CHANGELOG.md names. A file with a version number in it (the pins file, a session file) is read in each of its versions and written in the newest; a new version of a format is read beside the old one, never in its place. An audit log keeps its hash chain across releases: `audit verify` checks the records that any release since 0.6.0 wrote, and names the lines of 0.5.0, which have no chain, as not checked.
- **How a key, an option or a command is removed:** never in the release that first announces it. That release still accepts it, does what it did, and says that it is going (a warning of `validate` and of `Policy.warnings()` for a policy key, a line on stderr for an option or a command), and CHANGELOG.md names, under "Changes that may need action", the release that will refuse it and what to write instead. That is at least one minor release later. A name that changes is read under both names until then. The policy loader refuses a key it does not know, so a key removed without this notice would stop policies from loading at all: they would fail closed, but with no warning.

Only the newest release receives fixes (SECURITY.md, "Supported versions").
