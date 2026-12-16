# agent-sentinel

[![tests](https://github.com/FarooqAzamdogar/agent-sentinel/actions/workflows/tests.yml/badge.svg)](https://github.com/FarooqAzamdogar/agent-sentinel/actions/workflows/tests.yml)

**A firewall for AI agents' tool calls and a scanner for prompt injection. It runs on your machine, uses no model and has no dependencies.**

Python 3.10 to 3.14 on Linux, Windows and macOS · MIT license · standard library only · runs locally, no telemetry

agent-sentinel sits between an AI agent and its tools. It checks every tool call against a policy you can read, scans what tools send back for prompt injection and poisoned tool descriptions, keeps secrets from leaving, stops data from going out after the agent read something untrusted, and writes an audit log you can verify. It runs as a proxy in front of MCP servers, as hooks inside coding agents, or as a Python library.

This page is the short version. **The full guide is [GUIDE.md](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md)**; the website shows every command run on a real example: https://farooqazamdogar.github.io/agent-sentinel/

## Quick start

agent-sentinel is **not on PyPI yet**. Install it from GitHub (any Python 3.10 or newer, nothing else):

```bash
python -m pip install git+https://github.com/FarooqAzamdogar/agent-sentinel.git
```

See it stop an attack first. The demo needs nothing else and writes only to a temporary folder:

```bash
agent-sentinel demo
```

Then guard Claude Code's own tools (Read, Bash, WebFetch, MCP tools ...) with its hooks, or your MCP servers with the proxy:

```bash
agent-sentinel init --template claude-code --out ~/.agent-sentinel/hook-policy.json
agent-sentinel hook install claude-code --policy ~/.agent-sentinel/hook-policy.json --settings ~/.claude/settings.json --apply

agent-sentinel init --template starter
agent-sentinel wrap --client claude-desktop --policy ~/.agent-sentinel/policy.json --approve-with dialog --apply
agent-sentinel doctor
```

`wrap` and `hook install` show what they would change before `--apply` writes it, and `doctor` checks the result.

> **Do not install `agent-sentinel` from PyPI.** That name belongs to another project. When this one is published there, its name will be `agent-sentinel-mcp`; nothing is published under that name yet, so do not install that either. See [Install](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#install), and [a hardened install](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#a-hardened-install) for one your agents cannot rewrite.

## What it does

- **A policy for every tool call**, checked before the tool runs: allow, ask a person, or block, by tool, by argument, and by what a shell command does (network, install, delete, secret read, hidden commands ...). [Write a policy](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#write-a-policy)
- **Prompt injection and tool poisoning**: what servers and tools send is scanned before the agent reads it, through many disguises (invisible characters, look-alike letters, base64, hex, reversed text ...). [What the detector looks for](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#what-the-detector-looks-for)
- **Secrets stay in**: keys and tokens with a known format (GitHub, AWS, OpenAI, Anthropic, Slack, Stripe and many more) and the secrets in your own environment are refused in calls, also when encoded or split, and can be redacted from results. [The secret guard](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#the-secret-guard)
- **Flow rules**: once the agent has read something untrusted, sending data out can be refused, across the servers of one client. [Flow rules](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#flow-rules)
- **Pinned tools**: a tool whose description changes after you approved it is held back (rug pulls). [What the proxy does with each MCP message](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#what-the-proxy-does-with-each-mcp-message)
- **An audit log you can check**: hash-chained, optionally signed, with a short reference in every refusal; `report`, `explain`, `replay` and `suggest` read it. [The audit log](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#the-audit-log)
- **Hooks for six hosts**: [Claude Code](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#claude-code-hooks), [Codex CLI](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#codex-cli), [GitHub Copilot](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#github-copilot), and, experimentally, [Cursor](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#cursor-experimental), [Gemini CLI](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#gemini-cli-experimental) and [Qwen Code](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#qwen-code-experimental). A monitor mode records what would be blocked and blocks nothing.
- **A check of a repository's agent files** before an agent opens it (instructions, skills, hooks, MCP configurations), with SARIF and a GitHub Action for CI. [Checking a repository's agent files](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#checking-a-repositorys-agent-files)
- **A library** for your own agent: `Firewall.run`, `guard()`, and the Claude Agent SDK. [Use it as a library](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md#use-it-as-a-library)

Its framework mapping (OWASP Top 10 for LLM and Agentic Applications, OWASP MCP Top 10, MITRE ATLAS, CWE-1427) states the limit of each claim: https://farooqazamdogar.github.io/agent-sentinel/#frameworks

## Status

> **Status: early version (0.70.0, alpha).** The permission policy is the dependable part. The injection detector is a set of pattern rules, not a trained model: it catches common, direct injections and undoes many cheap disguises, but it will miss reworded or translated ones, and it can flag harmless text. Treat it as an extra layer. The checks of shell commands, the launch checks in `doctor` and the audit log's hash chain raise the bar; none of them is a boundary against code that already runs as you. The proxy is tested against test servers in this repository, not yet against many third-party MCP servers, and the Linux and macOS sandboxes have had little real-world testing. There has been no independent audit. [SECURITY.md](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/SECURITY.md) lists what is covered and what is not.

Not to be confused with "AgentSentinel", a research system from a 2025 paper that monitors agents with a language model. This project uses no model: every check is a rule you can read and test.

## More

- [GUIDE.md](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/GUIDE.md): everything, from each host's setup to the policy reference, the commands, their exit codes and the limits of each check
- [SECURITY.md](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/SECURITY.md): what is covered, what is not, and how to report a problem
- [ARCHITECTURE.md](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/ARCHITECTURE.md): how the whole system works, and its requirements
- [CHANGELOG.md](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/CHANGELOG.md) and [CONTRIBUTING.md](https://github.com/FarooqAzamdogar/agent-sentinel/blob/main/CONTRIBUTING.md)
