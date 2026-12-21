<p align="center">
<picture>
  <source media="(min-width: 0px)" srcset="docs/readme/banner.svg">
  <img src="https://raw.githubusercontent.com/FarooqAzamdogar/agent-sentinel/main/docs/readme/banner.svg" width="1040" alt="agent-sentinel — A local firewall for AI tool calls">
</picture>
</p>

<p align="center">
  <a href="https://github.com/FarooqAzamdogar/agent-sentinel/actions/workflows/tests.yml"><img src="https://github.com/FarooqAzamdogar/agent-sentinel/actions/workflows/tests.yml/badge.svg" alt="Test workflow"></a>
  &nbsp; <strong>Python 3.10–3.14</strong> &nbsp; · &nbsp; Linux, macOS, Windows &nbsp; · &nbsp; <a href="https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/LICENSE">MIT</a>
</p>

<p align="center">
  <a href="https://farooqazamdogar.github.io/agent-sentinel/"><strong>Website</strong></a> &nbsp; / &nbsp;
  <a href="#quick-start">Quick start</a> &nbsp; / &nbsp;
  <a href="#connect-your-agent">Integrations</a> &nbsp; / &nbsp;
  <a href="https://farooqazamdogar.github.io/agent-sentinel/#tools">CLI examples</a> &nbsp; / &nbsp;
  <a href="https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md">Guide</a> &nbsp; / &nbsp;
  <a href="https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/ARCHITECTURE.md">Architecture</a>
</p>

**Agent Sentinel checks tool calls and scans the replies.** Set rules for file access, shell commands and network requests. Screen tool results for prompt injection before the agent reads them. Everything runs locally with the Python standard library. No model. No telemetry.

<p align="center">
<picture>
  <source media="(min-width: 0px)" srcset="docs/readme/request.svg">
  <img src="https://raw.githubusercontent.com/FarooqAzamdogar/agent-sentinel/main/docs/readme/request.svg" width="390" alt="Request flow. Policy and secret checks allow the call, ask for approval or block it.">
</picture>
<picture>
  <source media="(min-width: 0px)" srcset="docs/readme/response.svg">
  <img src="https://raw.githubusercontent.com/FarooqAzamdogar/agent-sentinel/main/docs/readme/response.svg" width="390" alt="Response flow. Injection and secret scans can return, redact or withhold the result.">
</picture>
</p>

**In the MCP proxy**, blocking a private-key read stops the tool from running. Withholding a suspicious page keeps its contents out of the model’s context after the fetch has run.

## Quick start

From a trusted checkout, run `python -m agent_sentinel demo`. To install from GitHub and run the same demo anywhere, use a virtual environment with Git available.

```bash
python -m pip install git+https://github.com/FarooqAzamdogar/agent-sentinel.git
agent-sentinel demo
```

> **Package warning** — This project is **not on PyPI yet**. Its name there will be `agent-sentinel-mcp`. The PyPI name `agent-sentinel` belongs to another project. Use the [installation guide](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#install) or the [hardened setup](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#a-hardened-install).

The demo uses fake tools, a local MCP server and a temporary folder. No real email is sent.

| Demo call | Decision | What happens |
| :--- | :--- | :--- |
| `read_file("notes/todo.txt")` | **Allow** | The agent receives the notes. |
| `read_file("/home/me/.ssh/id_rsa")` | **Block** | The policy stops the private-key read. |
| `send_email("boss@example.com", …)` | **Ask** | The simulated approver agrees, then the tool runs. |
| `fetch_page(…)` | **Withhold** | The fetch succeeds. A hidden instruction triggers the result scan. |

## Connect your agent

| Where you work | How to connect | What it covers |
| :--- | :--- | :--- |
| Coding agent | [Host hooks](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#claude-code-hooks) | Tool events exposed by the host. Coverage varies by host. |
| MCP client | [Local proxy](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#what-the-proxy-does-with-each-mcp-message) | Tool calls, replies and changes to pinned tool definitions. |
| Python application | [`Firewall.run` or `guard()`](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#use-it-as-a-library) | Calls you route through the library, including Claude Agent SDK integrations. |
| Repository or CI | [`scan-repo`](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#checking-a-repositorys-agent-files) | Instructions, skills, hooks and MCP settings. Export [SARIF](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#in-ci-sarif-and-a-github-action) for code scanning. |

**Hooks** &nbsp; [Claude Code](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#claude-code-hooks) · [Codex CLI](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#codex-cli) · [GitHub Copilot](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#github-copilot)

**Experimental** &nbsp; [Cursor](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#cursor-experimental) · [Gemini CLI](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#gemini-cli-experimental) · [Qwen Code](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#qwen-code-experimental)

<details>
<summary><strong>Claude Code</strong> · Preview and install hooks</summary>

Use a checkout whose `hook selftest --help` lists `--policy` and `--paired` for the optional self-tests below. Create the policy and review the proposed settings change.

```bash
agent-sentinel init --template claude-code --out ~/.agent-sentinel/hook-policy.json
agent-sentinel hook install claude-code --policy ~/.agent-sentinel/hook-policy.json --settings ~/.claude/settings.json
```

Before applying changes, [test the policy in memory](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#verify-a-claude-code-hook). Neither sample command runs.

```bash
agent-sentinel hook selftest --policy ~/.agent-sentinel/hook-policy.json
```

If the preview looks right, apply it and check the installation.

```bash
agent-sentinel hook install claude-code --policy ~/.agent-sentinel/hook-policy.json --settings ~/.claude/settings.json --apply
agent-sentinel doctor
```

To check the installed handler, use a trusted working directory, settings file and executable. This starts each handler up to four times, checking routine Git and a download in separate sessions.

```bash
agent-sentinel hook selftest --settings ~/.claude/settings.json --paired
```

</details>

<details>
<summary><strong>Claude Desktop</strong> · Put the proxy in front of MCP servers</summary>

Generate the starter policy and preview the wrapper for each configured server.

```bash
agent-sentinel init --template starter
agent-sentinel wrap --client claude-desktop --policy ~/.agent-sentinel/policy.json --approve-with dialog
```

After reviewing the preview, apply it and check the configuration.

```bash
agent-sentinel wrap --client claude-desktop --policy ~/.agent-sentinel/policy.json --approve-with dialog --apply
agent-sentinel doctor
```

</details>

<details>
<summary><strong>CI</strong> · Export a repository scan as SARIF</summary>

Run this baseline scan from the root of a trusted repository. For a pull request, use a separately installed, trusted scanner and add `--no-accept` so the change cannot approve its own findings.

```bash
agent-sentinel scan-repo --fail-on medium --format sarif > scan-repo.sarif
```

For GitLab, see [Code Quality reports](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#gitlab-code-quality). On checkouts that list it, the `--format gitlab` option writes an array for your CI job to upload.

Exit `0` means the threshold passed, `1` means a finding reached it and `2` means the scan or input failed.

</details>

## Follow a decision

1. [Write a policy](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#write-a-policy) that allows ordinary work and asks before sensitive actions. The [secret guard](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#the-secret-guard) can refuse known token formats and configured secrets.
2. [Track untrusted data](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#flow-rules) across calls. For example, a policy can prevent sending email after the agent reads an untrusted page.
3. [Inspect the audit log](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#the-audit-log) using the reference in a refusal. Use `explain` to identify the rule and `replay` to try a policy change against recorded calls.

## Security and maturity

**Status: early version (0.72.0, alpha).** The [injection detector](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#what-the-detector-looks-for) uses patterns. It can miss paraphrases and translations or flag harmless text. Monitor mode records policy decisions without enforcing them. Code already running with your privileges can interfere with the controls or the audit log.

Third-party MCP testing and real-world sandbox testing on Linux and macOS are limited. There has been no independent audit. Read the [security limits and reporting instructions](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/SECURITY.md) and [framework mapping](https://farooqazamdogar.github.io/agent-sentinel/#frameworks) before deploying.

---

[Full guide](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md) · [Architecture](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/ARCHITECTURE.md) · [Module map](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/MODULES.md) · [Changelog](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/CHANGELOG.md) · [Contributing](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/CONTRIBUTING.md) · [License](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/LICENSE)
