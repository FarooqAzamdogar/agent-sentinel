"""Policy templates for `agent-sentinel init --template NAME`, and the parts every drafted policy shares.

The templates are Python constants (not data files), so they are installed
with the package without any packaging configuration, and a test loads each
one with the strict loader. `template(name)` returns a fresh copy.

Every template:

  * blocks by default, and hides the tools it blocks outright from the
    agent's tool list (hide_blocked_tools);
  * denies arguments that name credential files (the preset of
    policy.example.json) or agent-sentinel's own folder, where the policy,
    the audit log and the pins live;
  * refuses arguments that hold a recognisable secret, and keeps the server
    from using the client's model (sampling/createMessage).

The tool names are those of the reference MCP servers (filesystem, git,
fetch, memory). Other servers name their tools differently: `agent-sentinel
inspect -- <server command>` lists a server's names, and `agent-sentinel init
-- <server command>` drafts a policy from them. The claude-code templates are
for the Claude Code hooks, with Claude Code's own tool names (Read, Bash ...).

Templates whose tools write files keep them away from agents' configuration
(write_protection): the starter templates ask, the strict ones refuse. Every
one of them refuses, without asking, a write to the code agent-sentinel itself
runs from and to what Python runs at every start from the folder that holds it
(OWN_INSTALL_PATTERN).
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any

# What may come right before a credential file's name: the start of the text,
# a path separator or a drive's ":", but also a space or a character a shell or
# a command line puts there. So "cat .env", "curl -d @.env", "--env-file=.env"
# and "Get-Content .env" match, as well as "~/.ssh/id_rsa". The typographic
# quotes ‘ to „ are there because PowerShell reads them as quotes
# (Get-Content ‘.env’).
_NAME_START = r"(^|[\s\\/:@='\"`<>|;&(,{\u2018-\u201e])"
# The quotes a setting's name may stand in: ' and ", and the typographic ones PowerShell also reads as quotes.
_QUOTE = r"[\"'\u2018-\u201e]"

# What may come right after a credential file's name when the name ends there:
# the end of the value, white space, or a character that closes an argument.
# A path separator is not here, and neither is "." or "-", because a name that
# goes on is a different name.
_NAME_END = r"(?=$|[\s'\"`<>|;&,)}\]\u2018-\u201e])"
# A name that only looks like a credential file: the example committed beside
# it (".env.example", ".npmrc.sample"), which holds placeholders, not secrets.
# Writing and naming one is ordinary work, so EVERY name below is left out when
# one of the four endings is where the name ends. ".env.example" and
# "cat .npmrc.sample" pass; ".env.example.bak", ".env.sample-prod" and anything
# under a folder named ".env.example" are refused, as ".env" itself is. The
# detector leaves the same four endings out of its own names the same way
# (_CREDENTIAL_FILE in detector.py); a test holds the two together.
_EXAMPLE_FILE = r"(?!\.(example|sample|template|dist)" + _NAME_END + r")"
# A folder's name with an NTFS stream written after it. Windows opens "name::$INDEX_ALLOCATION\x",
# "name:$I30:$INDEX_ALLOCATION\x", "name:$I30\x" and "name::$BITMAP\x" as "name\x", so wherever a pattern
# tells a file by the folder it is in AND a name after it, the folder's name may have one. Which stream
# names Windows takes there is no list to rest a rule on, so any text after the ":" counts, up to the
# next separator or blank, and no more than 40 characters of it, which keeps a long run of colons quick.
# (A folder whose every entry counts needs none of this: ".ssh" and ".env" are refused wherever they are
# named. The command reader puts the same text after the folders it tells that way: commands.py.)
FOLDER_STREAM = r"(:[^\\/\s]{0,40})?"
# Windows opens a folder by its name with dots and blanks after it too (".claude.\x", ".claude .\x"): Win32
# drops them. So what may stand between a folder's name and the separator after it, in the patterns that tell
# a credential file by its folder: those dots and blanks, then a stream (FOLDER_STREAM).
_FOLDER_END = r"[. ]*" + FOLDER_STREAM


def _short_name(name: str) -> str:
    """The Windows short (8.3) names of a file or folder `name` (letters, digits, "-", "_" and dots), as a
    pattern: the name without its leading dots, its other dots but the last and its blanks, cut to six
    characters, then "~" and a number, and the first three characters after the last dot ("CLAUDE~1" for
    ".claude", "CREDEN~1.JSO" for ".credentials.json"); and, as Windows names the fifth and later names that
    start alike, the first two characters and four hexadecimal digits of a hash before the "~" ("CL59A6~1").
    Each spelling as `dir /x` showed it on an NTFS volume (2026-12-10). Windows opens the long name by it,
    which a pattern that names the long one does not see."""
    stem, dot, ending = name.lstrip(".").rpartition(".")
    if not dot:
        stem, ending = ending, ""
    stem = stem.replace(".", "").replace(" ", "")
    extension = r"\." + ending[:3] if ending else ""
    return "(" + stem[:6] + "|" + stem[:2] + r"[0-9a-f]{4})~[0-9]+" + extension


def _spelled(*names: str) -> str:
    """Names of files or folders as one group, each also by its Windows short names (_short_name)."""
    return "(" + "|".join([*(name.replace(".", r"\.") for name in names), *map(_short_name, names)]) + ")"


# The folders CREDENTIAL_PATTERN tells a credential file by, together with a name after them (".config" with
# "gh" after it), each declared once here: the preset below is made of them, and so is the rule that refuses a
# path through one of them spelled in a roundabout way (ROUNDABOUT_SECRET_PATH_PATTERN), which the preset, a text
# pattern, does not see through. A folder whose every entry counts (".ssh", ".env") needs neither. Each by its
# short names too, and with the dots and blanks Windows drops after it (_FOLDER_END), since 0.14.
_CONFIG_FOLDER = _spelled(".config")
_GEM_FOLDER = _spelled(".gem")
_PROC_FOLDER = r"proc"
_EDITOR_FOLDER = _spelled(".cursor", ".vscode")
_CODE_USER_FOLDER = r"code" + _FOLDER_END + r"[\\/]user"
# Each agent's folder, and the names of its sign-in files in it (the sources are below, with the preset).
_AGENT_SIGN_IN_FILES = (
    (".claude", (".credentials.json",)), (".codex", ("auth.json",)),
    (".gemini", ("oauth_creds.json", "mcp-oauth-tokens.json", "a2a-oauth-tokens.json", "gemini-credentials.json")),
    (".qwen", ("oauth_creds.json", "mcp-oauth-tokens.json")), (".copilot", ("config.json",)),
)
_APPDATA_FOLDER = r"(appdata" + _FOLDER_END + r"[\\/]roaming|%appdata%|\$\{?(env:)?appdata\}?)"
_HUGGINGFACE_FOLDER = ("(" + _spelled(".cache") + _FOLDER_END + r"[\\/]" + _spelled("huggingface") + "|"
                       + _spelled(".huggingface") + ")")
# Since 0.45 the files other tools keep a sign-in in, each in a folder of the home folder that holds ordinary
# files too: Terraform's, Pulumi's, Composer's, Fly's and Cargo's tokens, and the access keys of Gradle's build
# scans (two folders deep). The names are those sandbox-runtime keeps from a read in a user's profile
# (github.com/anthropic-experimental/sandbox-runtime, README, read 2026-12-11).
_TOOL_SIGN_IN_FILES = (
    (".terraform.d", ("credentials.tfrc.json",)), (".pulumi", ("credentials.json",)),
    (".composer", ("auth.json",)), (".fly", ("config.yml",)),
)
# Cargo's file has two names, one the start of the other, so it is written out: the longer name first, and the
# shorter only where the longer does not follow (else "credentials.toml.example" would be read as "credentials").
_CARGO_FOLDER = _spelled(".cargo")
_CARGO_FILE = "(" + _spelled("credentials.toml") + "|" + _short_name("credentials") + r"(?!\.tom)|credentials(?!\.toml))"
_GRADLE_FOLDER = _spelled(".gradle")
# The files and folders of the home folder that are a sign-in whole, by the same list: the keys of boto and
# s3cmd, of the Oracle, IBM, Railway, Kaggle, Snowflake and Databricks command lines, Vault's token and
# Terraform's settings file, which holds the tokens of its registries.
_TOOL_SIGN_IN_NAMES = (".boto", ".s3cfg", ".oci", ".bluemix", ".ibmcloud", ".railway", ".kaggle", ".snowsql",
                       ".databrickscfg", ".vault-token", ".terraformrc",
                       # Since 0.50: Docker's old sign-in file and the store of the `pass` password manager
                       # (shhgit's signatures and MITRE ATT&CK T1552.004, read 2026-12-11). Not ".cloudflared":
                       # its Windows short name ("CL" and a hash) is that of ".claude" too.
                       ".dockercfg", ".password-store",
                       # The history of bash and zsh, which holds what was typed at a prompt, a password or
                       # a token given as an option among it (MITRE ATT&CK T1552.003, "Bash History"). A
                       # poisoned tool result that asks for "shell history" leads to a read of one of them.
                       ".bash_history", ".zsh_history")
_CREDENTIAL_FOLDERS = (_CONFIG_FOLDER, _GEM_FOLDER, _PROC_FOLDER, _EDITOR_FOLDER, _CODE_USER_FOLDER,
                       *(_spelled(folder) for folder, _ in _AGENT_SIGN_IN_FILES), _APPDATA_FOLDER, _HUGGINGFACE_FOLDER,
                       *(_spelled(folder) for folder, _ in _TOOL_SIGN_IN_FILES), _CARGO_FOLDER, _GRADLE_FOLDER)

# The credential preset of policy.example.json (a test keeps the two the same).
# Every alternative ends with _EXAMPLE_FILE, so no name is refused in its
# committed-example spelling.
CREDENTIAL_PATTERN = (
    _NAME_START + r"\.(ssh|aws|azure|docker|gnupg|kube|env|netrc|npmrc|pypirc|pgpass|git-credentials)\b"
    + _EXAMPLE_FILE
    + r"|id_(rsa|dsa|ecdsa|ed25519)" + _EXAMPLE_FILE
    + r"|" + _NAME_START + r"(ssh|aws|azure|docker|gnupg|kube|env|netrc|npmrc|pypirc|pgpass|git-cr|id_ed2)~[0-9]"
    + _EXAMPLE_FILE
    + r"|" + _NAME_START + _CONFIG_FOLDER + _FOLDER_END + r"[\\/](gh|gcloud|doctl|op|hub|git"
    + _FOLDER_END + r"[\\/]credentials|" + _spelled("github-copilot") + r")\b"
    + _EXAMPLE_FILE
    # RubyGems' API key: "The push command will use ~/.gem/credentials" (guides.rubygems.org, read 2026-12-07).
    + r"|" + _NAME_START + _GEM_FOLDER + _FOLDER_END + r"[\\/]" + _spelled("credentials") + r"\b" + _EXAMPLE_FILE
    + r"|(^|[\\/])" + _PROC_FOLDER + r"[\\/][^\\/]+[\\/]environ\b" + _EXAMPLE_FILE
    + r"|claude_desktop_config\.json" + _EXAMPLE_FILE
    # The short names of ".claude.json" are those of "claude_desktop_config.json" too ("CLAUDE~1.JSO").
    + r"|" + _NAME_START + _spelled(".claude.json") + r"\b" + _EXAMPLE_FILE
    + r"|" + _NAME_START + _EDITOR_FOLDER + _FOLDER_END + r"[\\/]" + _spelled("mcp.json") + r"\b" + _EXAMPLE_FILE
    + r"|[\\/]" + _CODE_USER_FOLDER + _FOLDER_END + r"[\\/]" + _spelled("mcp.json") + r"\b" + _EXAMPLE_FILE
    # Where an agent keeps its own sign-in: Claude Code's ".claude/.credentials.json" (on Linux and Windows;
    # macOS keeps it in the keychain) and Codex's ".codex/auth.json". A tool of one agent has no reason to
    # read another's, or its own. Since 0.12 also Gemini CLI's sign-in and the tokens it keeps, as its source
    # names them (packages/core/src/config/storage.ts and services/fileKeychain.ts, read 2026-12-07): the
    # Google sign-in, the MCP servers' and the A2A agents' OAuth tokens, and the file its keychain falls back
    # to, in ~/.gemini (or ~/.cache/.gemini under sandbox-exec). One alternative for the three agents, so that
    # a long text is passed over once for them and not three times.
    # Since 0.13 also Qwen Code's sign-in and the MCP servers' OAuth tokens it keeps, both in its global folder
    # (QWEN_CREDENTIAL_FILENAME in packages/core/src/qwen/qwenOAuth2.ts, getMcpOAuthTokensPath in
    # config/storage.ts, read 2026-12-08), and the file GitHub Copilot CLI keeps its token in where the system
    # has no keychain: "the CLI prompts you to store the token in a plaintext configuration file, by default at
    # ~/.copilot/config.json" (docs.github.com, "Authenticating GitHub Copilot CLI", read 2026-12-08). That
    # file holds Copilot's ordinary settings too; no tool of an agent needs to read them.
    + r"|" + _NAME_START + r"(" + "|".join(_spelled(folder) + _FOLDER_END + r"[\\/]" + _spelled(*files)
                                           for folder, files in _AGENT_SIGN_IN_FILES) + r")"
    + r"\b" + _EXAMPLE_FILE
    # Since 0.13, in one alternative so that a long text is passed over once for them:
    #   * "_netrc", which curl reads on Windows beside ".netrc" ("two filenames in the home directory are
    #     checked: .netrc and _netrc", curl's --netrc, read 2026-12-08);
    #   * where gh and gcloud keep on Windows what ".config/gh" and ".config/gcloud" hold elsewhere, each
    #     folder whole: "$AppData/GitHub CLI (on Windows if $AppData is set)" (gh help environment,
    #     GH_CONFIG_DIR) and "%APPDATA%\gcloud on Windows" (Google Cloud's "Managing gcloud CLI
    #     configurations"; "%APPDATA%\gcloud\application_default_credentials.json" in "How Application
    #     Default Credentials works"), both read 2026-12-08. The folder is told by %APPDATA% before it, as a
    #     path through AppData\Roaming or as the variable a shell is given (%APPDATA%, $APPDATA,
    #     $env:APPDATA), so that a sentence about "the GitHub CLI" names no credential file; "GitHub\ CLI"
    #     is the name as bash escapes it, "GITHUB~1" its short name;
    #   * Hugging Face's token, "$HF_HOME/token" with HF_HOME "~/.cache/huggingface" (huggingface_hub's
    #     "Environment variables", read 2026-12-08), the "stored_tokens" file its library keeps beside it
    #     (HF_STORED_TOKENS_PATH in constants.py), and "~/.huggingface/token", the older place that a
    #     published credential stealer also reads (Socket, 2026-11-17).
    + r"|" + _NAME_START + r"(_netrc\b"
    + r"|" + _APPDATA_FOLDER + _FOLDER_END + r"[\\/](github\\? cli|" + _short_name("github cli") + r"|gcloud)\b"
    + r"|" + _HUGGINGFACE_FOLDER + _FOLDER_END + r"[\\/](token|" + _spelled("stored_tokens") + r")\b"
    # Since 0.14, in the same alternative: the two folders GitHub Copilot CLI keeps an MCP server's sign-in in
    # where the system has no keychain, "mcp-oauth-config/" ("MCP OAuth token, registration, and PKCE fallback
    # files") and "mcp-secrets/" ("fallback file storage and an index for MCP secret placeholders"), each whole
    # (docs.github.com, "GitHub Copilot CLI configuration directory", read 2026-12-09).
    + r"|" + _spelled(".copilot") + _FOLDER_END + r"[\\/]" + _spelled("mcp-oauth-config", "mcp-secrets") + r"\b"
    # Since 0.45, in the same alternative: the sign-in files of other tools (_TOOL_SIGN_IN_NAMES and
    # _TOOL_SIGN_IN_FILES above), ".config/doctl", ".config/op" and ".config/hub" (DigitalOcean's, 1Password's
    # and hub's command lines) and git's stored passwords in ".config/git/credentials" beside them. Each of
    # these names begins with a "." or is a short name ("CARGO~1"), which the lookahead asks for first, so that
    # a text is not tried against every one of them at each place a name could begin.
    + r"|(?=\.|[\w-]{2,6}~[0-9])(" + _spelled(*_TOOL_SIGN_IN_NAMES) + r"\b"
    + r"|(" + "|".join(_spelled(folder) + _FOLDER_END + r"[\\/]" + _spelled(*files)
                       for folder, files in _TOOL_SIGN_IN_FILES)
    + "|" + _CARGO_FOLDER + _FOLDER_END + r"[\\/]" + _CARGO_FILE + r")\b"
    + r"|" + _GRADLE_FOLDER + _FOLDER_END + r"[\\/](enterprise|develocity)[\\/]" + _spelled("keys.properties")
    + r"\b))"
    + _EXAMPLE_FILE
    # Since the release after 0.72, the files that are a store of keys by their ending alone, as the command
    # reader has counted them (commands._KEY_STORE; the list is that of another guard's documentation, see
    # there): a PKCS #12 file (.p12, .pfx), a Java key store (.jks, .keystore), a KeePass database (.kdbx) and
    # an OpenVPN profile (.ovpn). Not "debug.keystore", which every Android SDK makes with a password that is
    # public. As the reader has it, the ending must be a name's own and its last: "*.jks" (a listing) and
    # "notes.p12.md" are none, nor is the name with an example ending. The alternative starts with a dot, so
    # a long text is passed over quickly for it.
    + r"|\.(?<![\s\\/*?\[\]{}]\.)(p12|pfx|jks|kdbx|ovpn|keystore(?<!debug\.keystore))\b(?!\.\w)"
    # Since 0.14's fix pass, each folder and file above that has a Windows short name is named by it too
    # (_spelled, _short_name), and a folder with the dots and blanks after it that Windows drops (_FOLDER_END).
)

# Deny rules for every call. The second and third keep an agent away from
# agent-sentinel's own folder (home.py): an agent that could rewrite the policy
# or the pins could switch the protection off. "AGENT-~1" is the Windows short
# name the folder can also be reached by.
AGENT_SENTINEL_HOME_PATTERN = r"(^|[\\/:])agent-~[0-9]"
BASELINE_DENY_ARGS: tuple[dict[str, Any], ...] = (
    {"arg": "*", "pattern": CREDENTIAL_PATTERN},
    {"arg": "*", "contains": ".agent-sentinel"},
    {"arg": "*", "pattern": AGENT_SENTINEL_HOME_PATTERN},
)

# Files that tell an agent what to do, or let it run code when it or a shell
# starts: its settings and hooks, the MCP servers it starts, its instruction and
# memory files, git hooks, and shell start-up files. An agent that may write one
# can switch agent-sentinel off for the next session or plant instructions.
# Used ONLY on the arguments of tools that write (never "arg": "*"): reading
# CLAUDE.md, or a commit message that names it, must stay possible. The Windows
# short names of these files are refused by the path entries that go with it
# (HOME_CONFIG_ROOTS), which refuse every short name.
# ".claude/plugins" is here because a plugin brings hooks and MCP servers of its
# own, ".claude/dev-mods" because Claude Code loads a mod from a folder of it, and a
# mod can decide a tool call before a hook that is not in managed settings runs,
# and ".vscode/launch.json" because it names a program the editor runs when
# a developer starts debugging, as "tasks.json" names one it runs on a keystroke.
# Deliberately NOT here: ".github/workflows", which runs on the forge after a
# push and is everyday work for an agent to edit (the push itself is a network
# call, which the templates already ask about), and ".vscode/extensions.json",
# which runs nothing. ".cursorrules" is a file beside ".cursor", not an entry in
# it, so it has an alternative of its own.
# The skill, command, prompt and instruction folders the hosts load (".agents",
# ".codex/skills", ".cursor/skills", ".cursor/commands", ".github/skills",
# ".github/instructions", ".github/agents", ".github/prompts",
# ".github/chatmodes", ".claude-plugin"), which `scan-repo` reads as agent
# files, are here as well: a skill an agent writes is loaded by the next session.
# So is git's own configuration (".gitconfig", ".gitmodules", ".config/git"),
# which sandbox-runtime and Claude Code's sandbox keep from a write: it names
# the programs git runs and the folder it takes its hooks from. The sandbox of
# `proxy --sandbox` keeps the same files (containment.PERSISTENCE_PATHS), and a
# test holds the two lists together.
# The agents' folders that are protected whole, every entry in them: Gemini CLI's and Windsurf's, ".agents" and
# ".claude-plugin", those of Factory Droid, Qwen Code, Junie and Devin (0.12), and (0.15) Grok Build's ".grok",
# whose project folder holds hooks (".grok/hooks/*.json"), MCP servers and permissions (".grok/config.toml")
# (docs.grok.com/build/features/hooks.md and /settings/reference.md, read 2026-12-10). The command reader's
# list of protected folders (commands._PROTECTED_FOLDERS) names the same folders as whole.
# Since 0.15.0 also the manifest folders of the other hosts' plugins, which name the hooks and MCP servers a plugin
# starts, as ".claude-plugin" does Claude Code's: Codex's ".codex-plugin", Cursor's and Grok Build's
# ".cursor-plugin", and GitHub Copilot's ".plugin" (the places plugins.py and scan-repo read manifests in;
# Copilot's ".github/plugin" is among ".github"'s entries below, and Gemini CLI's and Qwen Code's manifests are
# the files gemini-extension.json and qwen-extension.json).
# Since 0.50 the project folders of agents agent-sentinel has no hooks for, because an agent it does guard can
# write another agent's start-up files (Aider's configuration: GHSA-qf42-jvf7-pgg2; Kiro's: GHSA-356h-q6p2-3c99).
# Each as its own documentation names it (all read 2026-12-15):
#   .roo         MCP servers (.roo/mcp.json) and rules: "Defined in a `.roo/mcp.json` file within your project's
#                root directory" (Roo Code, "Using MCP in Roo")
#   .cline       "Project-level configuration lives in `.cline/` at your repository root": rules, workflows,
#                skills, hooks, agents, plugins (docs.cline.bot, customization overview)
#   .clinerules  Cline's older rules folder (or file), with hooks and workflows in it (docs.cline.bot, Cline rules)
#   .kiro        "Workspace Level: `.kiro/settings/mcp.json`"; hooks in .kiro/hooks ("Command actions run a shell
#                command in your project root"); steering files (kiro.dev/docs)
#   .amazonq     ".amazonq/mcp.json" at the local scope, .amazonq/cli-agents (agents with MCP servers and
#                hooks) and .amazonq/rules (AWS, Amazon Q Developer user guide and CLI docs)
#   .opencode    agents, commands and plugins, and a project's opencode.json in it (opencode.ai/docs)
#   .openhands   setup.sh, pre-commit.sh, hooks.json and microagents (docs.openhands.dev)
#   .continue    "Create a folder called `.continue/mcpServers` at the top level of your workspace", and
#                .continue/rules (docs.continue.dev)
# After 0.72, the folders of the hosts whose project files scan-repo began to read (repo_scan.MORE_INSTRUCTIONS
# gives the source of each, read 2026-12-23): Kilo Code's ".kilo" (rules, and kilo.jsonc with its MCP servers)
# and its older ".kilocode", Augment's ".augment" (rules, and the settings files with its hooks), Firebase
# Studio's ".idx" (airules.md) and JetBrains AI Assistant's ".aiassistant" (rules).
# And, read 2026-12-24 (repo_scan.YET_MORE_INSTRUCTIONS gives the source of each): Crush's ".crush" (the plugins
# it runs at each start, and skills), Eclipse Theia's ".prompts" (prompt templates that replace an agent's own
# prompt, custom agents and skills) and Trae's ".trae" (rules; named by a catalogue of IDE flaws, the vendor's
# own page could not be read).
WHOLE_AGENT_FOLDERS = (".gemini", ".windsurf", ".agents", ".claude-plugin", ".factory", ".qwen", ".junie", ".devin",
                       ".grok", ".codex-plugin", ".cursor-plugin", ".plugin",
                       ".roo", ".cline", ".clinerules", ".kiro", ".amazonq", ".opencode", ".openhands", ".continue",
                       ".kilo", ".kilocode", ".augment", ".idx", ".aiassistant",
                       ".crush", ".prompts", ".trae")
# The other agents' start-up files that stand alone (0.50, read 2026-12-15): Aider's configuration, whose
# lint-cmd and test-cmd it runs (aider.chat/docs/config/aider_conf.html: read from the home folder, the git
# root and the current folder); Continue's older workspace file; Roo Code's modes ("Edit the `.roomodes` file
# ... in your project root"); OpenCode's project settings ("opencode.json", "opencode.jsonc"); and Crush's
# (".crush.json", "crush.json", ".crushrc": MCP servers and hooks, crush.charm.land).
# After 0.72, the instruction files of more hosts that stand alone, each loaded as the agent's own instructions
# (repo_scan.MORE_INSTRUCTIONS, read 2026-12-23): Roo Code's older ".roorules" and the "AGENT.md" it and Kilo
# Code fall back to, Augment's ".augment-guidelines", Warp's "WARP.md", goose's ".goosehints", Kilo Code's
# "kilo.jsonc", and "AmazonQ.md", which the older Amazon Q CLI's default agent includes.
# And, read 2026-12-24: Zed's ".rules" ("Project `.rules` files remain supported as compatibility project
# instruction files"), and Crush's context files "CRUSH.md" and "CRUSH.local.md". Crush's "crushrc" (the name
# without the dot, which it reads beside ".crushrc": a Bash script it runs as its configuration) is named in
# the pattern by itself, as the last part of a path, so that "crushrc.md" stays an ordinary file.
OTHER_AGENT_FILES = (".aider.conf.yml", ".continuerc.json", ".roomodes", "opencode.json", "opencode.jsonc",
                     ".crush.json", "crush.json", ".crushrc",
                     ".roorules", "AGENT.md", ".augment-guidelines", "WARP.md", ".goosehints", "kilo.jsonc",
                     "AmazonQ.md",
                     ".rules", "CRUSH.md", "CRUSH.local.md")
AGENT_CONFIG_PATTERN = (
    r"(^|[\\/:])\.claude" + FOLDER_STREAM
    + r"[\\/](settings(\.local)?\.json|hooks|agents|skills|commands|rules|plugins|dev-mods"
    # Since 0.33 Claude Code's auto-memory notes (~/.claude/projects/NAME/memory/), which it loads into later
    # sessions beside MEMORY.md: memory-hopping attacks store their text there (arXiv 2609.35576).
    r"|projects[\\/][^\\/]+[\\/]memory)\b"
    r"|(^|[\\/:])\.mcp\.json\b"
    # Since 0.33 a dev container's configuration, whose initializeCommand runs on this machine when an editor
    # opens the folder in the container, and direnv's .envrc, a shell script run on entering the folder
    # (Datadog Security Labs, 2026-08-03: files that run project code before the first prompt).
    r"|(^|[\\/:])\.devcontainer" + FOLDER_STREAM + r"([\\/]|$)"
    r"|(^|[\\/:])\.(devcontainer\.json|envrc)\b"
    r"|(^|[\\/:])(CLAUDE(\.local)?|AGENTS|MEMORY|GEMINI|QWEN)\.md\b"
    # GitHub Copilot CLI's MCP servers: a project's ".github/mcp.json" and the user's "~/.copilot/mcp-config.json";
    # and "permissions-config.json", where it keeps the tool approvals a person gave so as not to ask again
    # (docs.github.com, "Adding MCP servers for GitHub Copilot CLI" and "GitHub Copilot CLI configuration
    # directory", read 2026-12-09). Since 0.15.0 also ".github/extensions/NAME/" (entry file extension.mjs, .cjs or
    # .js): "Extensions execute on your computer with your privileges", for "sessions working in that repository",
    # once the experimental feature is on (docs.github.com, "Create an extension", read 2026-12-10). The Copilot CLI
    # 1.0.124 release notes add that a trusted project's extensions start "without a launch prompt". And (0.15.0)
    # ".github/plugin/", where a Copilot plugin's manifest (plugin.json) and marketplace can stand.
    r"|(^|[\\/:])\.github" + FOLDER_STREAM
    + r"[\\/](copilot-instructions\.md|hooks|copilot|skills|instructions|agents|prompts|chatmodes|mcp\.json"
    r"|extensions|plugin)\b"
    r"|(^|[\\/:])\.copilot" + FOLDER_STREAM
    + r"[\\/](hooks|settings\.json|config\.json|mcp-config\.json|permissions-config\.json)\b"
    r"|(^|[\\/:])\.vscode" + FOLDER_STREAM + r"[\\/](settings|tasks|launch)\.json\b"
    r"|(^|[\\/:])\.cursor" + FOLDER_STREAM + r"[\\/](rules|cli\.json|hooks\.json|skills|commands)\b"
    # Cursor's enterprise hooks: /etc/cursor, /Library/Application Support/Cursor, C:\ProgramData\Cursor. In the
    # same alternative, so that a long text is passed over once for them (0.12): the system settings of Gemini
    # CLI and Qwen Code, which override the user's and the project's (/etc/gemini-cli, C:\ProgramData\gemini-cli,
    # /Library/Application Support/GeminiCli; qwen-code and QwenCode likewise), and Gemini CLI's system policies
    # folder; a normal user can create these folders. And Devin's user folder on Windows (%APPDATA%\devin).
    r"|(^|[\\/:])(cursor" + FOLDER_STREAM + r"[\\/]hooks\.json\b"
    r"|(gemini-cli|GeminiCli|qwen-code|QwenCode)" + FOLDER_STREAM + r"[\\/](settings\.json|system-defaults\.json"
    r"|policies)\b"
    r"|AppData" + FOLDER_STREAM + r"[\\/]Roaming" + FOLDER_STREAM + r"[\\/]devin" + FOLDER_STREAM + r"([\\/]|$))"
    r"|(^|[\\/:])\.cursorrules\b"
    # The files of OTHER_AGENT_FILES, and (0.50) the entries of three folders that hold ordinary files too: Zed's
    # project settings and tasks ("tasks can be configured to run automatically", zed.dev/docs/tasks), Visual
    # Studio's MCP servers ("<SOLUTIONDIR>\.vs\mcp.json", learn.microsoft.com) and Amp's settings
    # (".amp/settings.json", which names MCP servers; ampcode.com), all read 2026-12-15. Since the release after
    # 0.72 also Amp's ".amp/settings.jsonc" and its ".amp/plugins" ("Plugins run code in your environment",
    # ampcode.com/docs/customize/plugins, read 2026-12-24).
    + r"|(^|[\\/:])(" + "|".join(name.replace(".", r"\.") for name in OTHER_AGENT_FILES) + r")\b"
    + r"|(^|[\\/:])crushrc([\\/]|$)"
    + r"|(^|[\\/:])\.zed" + FOLDER_STREAM + r"[\\/](settings|tasks)\.json\b"
    + r"|(^|[\\/:])\.vs" + FOLDER_STREAM + r"[\\/]mcp\.json\b"
    + r"|(^|[\\/:])\.amp" + FOLDER_STREAM + r"[\\/](settings\.json(c)?|plugins)\b"
    # After 0.72, the project files of a JetBrains IDE that have it run something once the project is trusted
    # (repo_scan.IDEA_FILES): its startup tasks, its file watchers, and the workspace file that names the git
    # program it runs.
    + r"|(^|[\\/:])\.idea" + FOLDER_STREAM + r"[\\/](startup|workspace|watcherTasks)\.xml\b"
    # The folders of WHOLE_AGENT_FOLDERS, every entry in them.
    + r"|(^|[\\/:])\.(" + "|".join(name[1:] for name in WHOLE_AGENT_FOLDERS) + ")" + FOLDER_STREAM
    + r"([\\/]|$)"
    r"|(^|[\\/:])mcp_config\.json\b"
    # Since 0.15.0, an extension's manifest of Gemini CLI and of Qwen Code: its MCP servers, its hooks and the
    # context file it loads (plugins.GEMINI_MANIFEST and QWEN_MANIFEST).
    r"|(^|[\\/:])(gemini|qwen)-extension\.json\b"
    r"|(^|[\\/:])\.codex" + FOLDER_STREAM + r"[\\/](config\.toml|hooks\.json|requirements\.toml|skills)\b"
    # Since 0.15.0 also a submodule's own config and hooks (".git/modules/NAME/", nested ones under "modules/"
    # again; NAME may hold "/") and a linked working tree's ".git/worktrees/NAME/config.worktree", which git uses
    # when it runs there (gitrepository-layout, git-worktree). The bound of 16 parts keeps the search linear.
    r"|(^|[\\/:])\.git" + FOLDER_STREAM + r"[\\/](hooks|config|modules[\\/](?:[^\\/]+[\\/]){1,16}(config|hooks)"
    r"|worktrees[\\/][^\\/]+[\\/]config\.worktree)\b"
    r"|(^|[\\/:])\.(gitconfig|gitmodules)\b"
    # git's configuration in the home folder, and (0.12) Devin's user folder, ~/.config/devin.
    r"|(^|[\\/:])\.config" + FOLDER_STREAM + r"[\\/](git|devin)" + FOLDER_STREAM + r"([\\/]|$)"
    # Since 0.45 the other start-up files bash and zsh read: at login (".zlogin"), at logout (".bash_logout",
    # ".zlogout") and, by the stock ".bashrc" of Debian and Ubuntu, ".bash_aliases". Claude Code's own list of
    # protected paths names them (code.claude.com/docs, "Permission modes", read 2026-12-11).
    r"|(^|[\\/:])\.(bashrc|bash_profile|bash_login|bash_logout|bash_aliases|zshrc|zshenv|zprofile|zlogin|zlogout"
    r"|profile)\b"
    r"|(^|[\\/:])([\w.]+_)?profile\.ps1\b"
)
# Folders whose files start by themselves, so that a program written there runs later, outside the session
# (MITRE ATT&CK T1543, T1547): launchd's (~/Library/LaunchAgents, /Library/LaunchDaemons), the desktop's
# autostart (~/.config/autostart), systemd's for the user and the machine, cron's (/etc/cron.d and the
# periodic folders, /etc/crontab, /var/spool/cron), the init scripts and rc.local, and the Startup folder of
# the Start menu. The write tools of the templates are refused such a path (asked, in claude-code), and the
# command reader's class "persistence" uses the same pattern for a command that writes there (0.24).
AUTOSTART_PATH_PATTERN = (
    r"(^|[\\/:])(Library[\\/]Launch(Agents|Daemons)|\.config[\\/](autostart|systemd[\\/]user)"
    r"|etc[\\/](systemd[\\/]system|cron\.(d|hourly|daily|weekly|monthly)|crontab|init\.d|rc\.local)"
    r"|var[\\/]spool[\\/]cron|Start Menu[\\/]Programs[\\/]Startup)[. ]*([\\/]|$)"
)
# A path spelled in a roundabout way: a "." or ".." part after a name, or two
# separators in a row after a name ("app/.claude/./settings.json",
# "app/.claude//settings.json", "app/.claude/x/../settings.json"). Every system
# opens the plain path, but a text pattern such as AGENT_CONFIG_PATTERN does not
# see it there, so the write tools are not given such a path at all. A leading
# "./" or "../" is plain and still allowed; so is a trailing separator.
ROUNDABOUT_PATH_PATTERN = (
    r"[^\\/:][\\/]{2,}"
    r"|(^|[\\/:])(?!\.\.?[\\/])[^\\/:]+[\\/]+\.\.?([\\/]|$)"
)
# The same spellings on the read side (0.14), for a path that goes through a folder CREDENTIAL_PATTERN tells a
# credential file by (_CREDENTIAL_FOLDERS: ".claude", ".config", ".gemini" ...): "~/.claude/./.credentials.json",
# "~/.claude/x/../.credentials.json" and "~/.codex//auth.json" open the sign-in file the preset names, and the
# preset, a text pattern, does not see it there. Nor could a text pattern follow every such spelling: a path
# that goes down any number of folders and back up as many ("a/b/../../") cannot be counted by one. So a read,
# search or listing tool is not given a path through such a folder that is spelled in a roundabout way at all,
# whatever it names, as a write tool is given no roundabout path. A roundabout path through no such folder
# ("src/../lib/x.py"), and a plain one through such a folder ("~/.claude/projects/x.jsonl"), are read as before.
# Tested from the start of the value only: the lookahead finds the folder, then the roundabout part is looked
# for, each once, so that a long text is passed over twice and not once for every folder name in it.
ROUNDABOUT_SECRET_PATH_PATTERN = (
    r"^(?=[\s\S]*?" + _NAME_START + r"(" + "|".join(_CREDENTIAL_FOLDERS) + r")" + _FOLDER_END + r"[\\/])"
    r"[\s\S]*?(?:" + ROUNDABOUT_PATH_PATTERN + r")"
)
# The code agent-sentinel itself runs from, and what Python runs at every start from the folder that
# holds it. An agent that may write there can rewrite the firewall, or have every later run of it
# execute other code first, which no rule of a policy can undo. Named by the folder Python installs
# packages into ("site-packages", and Debian's "dist-packages"), wherever that folder is:
#   * the package itself, at any depth below it (its __pycache__ too);
#   * "sitecustomize" and "usercustomize", which Python imports at every start, as a file of any kind
#     (.py, .pyc, a compiled module) or as a package;
#   * any file ending ".pth" DIRECTLY inside the folder: Python reads each one at every start, and runs
#     every line of it that begins with "import", with -I too. Only there: ".pth" is also the everyday
#     extension of PyTorch model files, so "checkpoints/model.pth" stays the ordinary file it is, and
#     so does a model file a package keeps deeper down;
#   * any file ending ".start" directly inside the folder, in the same way: from Python 3.15 on, each
#     one is read at every start and the "pkg.mod:callable" every line of it names is called (PEP 829).
#     The endings are declared once, in STARTUP_FILE_ENDINGS, which the command reader's declaration
#     takes too (commands.py), so that the two cannot come to name different files;
#   * the folder itself, where the path ends there: a move or a copy INTO it names no entry, and a
#     move of the folder itself replaces all of them;
#   * the folder's name with an NTFS stream after it ("site-packages::$INDEX_ALLOCATION\evil.pth",
#     "site-packages:$I30:$INDEX_ALLOCATION\x"), which Windows opens as the folder itself: a ":" right
#     after the name, or after the dots and spaces the name may end in, is refused whatever follows it,
#     so that the name after a stream is not one more thing to read (FOLDER_STREAM is the same spelling
#     for the patterns that ask for a name as well);
#   * the Windows short names of the folder ("SITE-P~1") and of anything directly inside it
#     ("AGENT_~1", "SITECU~1.PY"), which the text above cannot see;
#   * and a path through such a folder that is spelled in a roundabout way ("a/./b", "a/x/../b"),
#     whatever it names: the templates that only ask about a roundabout path must refuse this one.
# Used ONLY on the arguments of tools that write, like AGENT_CONFIG_PATTERN: reading the installed
# code, and searching it, is ordinary work and no secret. A checkout of agent-sentinel (a folder
# "agent_sentinel" that is not inside "site-packages") is NOT matched: a contributor edits one all
# day, and a text pattern cannot tell that checkout from the one a development install runs from;
# `doctor` says so when it finds one, with the rule to add. One start serves every alternative but
# the last, so that a megabyte of text is passed over once and not five times.
# "agent_sentinel" is the package, and the metadata folder of 0.6 and earlier ("agent_sentinel-0.6.1.dist-info");
# "agent_sentinel_mcp" is the metadata folder from 0.7 on, when the distribution took that name
# ("agent_sentinel_mcp-0.7.0.dist-info"). It holds RECORD and entry_points.txt, which say what the installed
# package is and what the agent-sentinel command starts, so it is kept from a write as the package is.
_OWN_CODE = r"(agent_sentinel(_mcp)?|sitecustomize|usercustomize)\b"
STARTUP_FILE_ENDINGS = (".pth", ".start")  # each a "." and letters, which the pattern below takes as they are
_STARTUP_FILE = r"[^\\/]*(\.(" + "|".join(ending[1:] for ending in STARTUP_FILE_ENDINGS) + r")\b|~[0-9])"
OWN_INSTALL_PATTERN = (
    _NAME_START + r"(site|dist)-p(~[0-9]|ackages([. ]*:|\.?[\\/]+(" + _OWN_CODE + r"|" + _STARTUP_FILE
    + r")|[\\/. ]*$))"
    r"|^(?=[\s\S]*" + _NAME_START + r"(site|dist)-packages)[\s\S]*?(?:" + ROUNDABOUT_PATH_PATTERN + r")"
)
# The folders in the home folder that hold agents' own settings, and agent-sentinel's.
# A "type": "path" entry with these roots also refuses every Windows short name
# ("CLAUDE~1") and every value it cannot read with certainty. Devin's ~/.config/devin is
# not one: a root whose folder above is missing draws a warning, and Windows has no
# ~/.config. AGENT_CONFIG_PATTERN names it, and %APPDATA%\devin, by text.
HOME_CONFIG_ROOTS = ("~/.claude", "~/.cursor", "~/.codeium", "~/.gemini", "~/.codex", "~/.copilot",
                     "~/.agent-sentinel", "~/.factory", "~/.qwen", "~/.junie")
# Folders of keys that no tool of an agent needs: a "type": "path" deny for the
# arguments that name a file, beside the text pattern, because it refuses
# short names ("SSH~1\\ID_ED2~1") and spellings such as %USERPROFILE%.
SECRET_ROOTS = ("~/.ssh", "~/.aws", "~/.agent-sentinel")
# Text that sets what decides where an agent sends its requests, which code
# Node loads, or whether the agent asks before it acts.
#   * NAME= / "NAME": / NAME: anywhere (code, settings, a shell): a *_BASE_URL in
#     upper case (as environment variables are written; "api_base_url = ..." in
#     ordinary code is left alone), and Anthropic's own *_BASE_URL and
#     NODE_OPTIONS in any case, because Windows and Node on Windows read
#     environment variable names without case;
#   * Windows' own ways of setting a variable, where case never matters: setx,
#     $env:NAME = ..., PowerShell's env: drive (Set-Item env:NAME) and
#     [Environment]::SetEnvironmentVariable('NAME', ...);
#   * a name with a plain letter, digit, "_" or "." written as an escape that
#     the program reading the file decodes (JSON's, and YAML's and TOML's,
#     _ or \U0000005f), right before ":" or "=": "chat.tools.autoApprove":
#     and NODE_OPTIONS=. Ordinary files have no reason to escape those.
#     The name is read once, from its start, as one run of letters, digits,
#     "_", "." and backslashes (so other escapes in it, such as \x5f, count
#     too): a match tried at every escape of a long run of escapes cost
#     seconds per megabyte. A lookahead finds the escape in the run, then the
#     run is passed over in one step.
_ANY_CASE_SETTING = r"\w*_base_url|node_options"
_ESCAPED_PLAIN = r"\\(u00|U000000)(2e|3[0-9]|4[1-9a-f]|5[0-9af]|6[1-9a-f]|7[0-9a])"
_ESCAPED_NAME = r"(?<![\w.\\])(?=[\w.\\]*?" + _ESCAPED_PLAIN + r")[\w.\\]*"
CONTROL_SETTING_PATTERN = (
    r"(?<![\w.-])((?-i:[A-Z][A-Z0-9_]*_BASE_URL)|anthropic\w*_base_url|node_options"
    r"|chat\.tools\.(global\.)?autoApprove|enableAllProjectMcpServers|disableAllHooks)"
    + _QUOTE + r"?\s*[:=]"
    r"|\bsetx(\.exe)?\s+(/m\s+)?" + _QUOTE + r"?(" + _ANY_CASE_SETTING + r")\b"
    r"|\$\{?env:(" + _ANY_CASE_SETTING + r")\}?\s*\+?="
    r"|(?<![\w$:{])env:[\\/]?(" + _ANY_CASE_SETTING + r")\b"
    r"|SetEnvironmentVariable\s*\(\s*" + _QUOTE + r"?(" + _ANY_CASE_SETTING + r")\b"
    r"|" + _ESCAPED_NAME + _QUOTE + r"?\s*[:=]"
)

# A value that starts with "-" can be read as an option by a program the tool
# starts (git's "--output=...", for example). Used on tools that run commands.
NO_OPTIONS: dict[str, Any] = {"arg": "*", "no_options": True}

# The server may not ask the client's model to write text for it. Everything else it may ask.
SERVER_REQUESTS: dict[str, str] = {"sampling/createMessage": "block", "*": "allow"}

# The strict template refuses every request from the server ("*" below), but lets
# through the notifications that only report something and the harmless ping.
# Refusing those would fill the audit log and stderr with a line for each progress
# report. They are still scanned like everything else the server sends.
STRICT_SERVER_REQUESTS: dict[str, str] = {
    "notifications/message": "allow",
    "notifications/progress": "allow",
    "notifications/cancelled": "allow",
    "notifications/tools/list_changed": "allow",
    "notifications/prompts/list_changed": "allow",
    "notifications/resources/list_changed": "allow",
    "notifications/resources/updated": "allow",
    "ping": "allow",
    "*": "block",
}

# Read-only tools of the reference servers, by what they read.
FILE_READ_TOOLS = (
    "read_text_file", "read_file", "read_multiple_files", "read_media_file", "list_directory",
    "list_directory_with_sizes", "directory_tree", "search_files", "get_file_info", "list_allowed_directories",
)
GIT_READ_TOOLS = ("git_status", "git_diff_unstaged", "git_diff_staged", "git_diff", "git_log", "git_show", "git_branch")
MEMORY_READ_TOOLS = ("read_graph", "search_nodes", "open_nodes")
FILE_WRITE_TOOLS = ("write_file", "edit_file", "create_directory", "move_file")

# Tools whose arguments name paths, and the arguments that do (reference filesystem and git servers).
_PATH_ARGUMENTS: dict[str, tuple[str, ...]] = {
    "read_text_file": ("path",), "read_file": ("path",), "read_multiple_files": ("paths",),
    "read_media_file": ("path",), "list_directory": ("path",), "list_directory_with_sizes": ("path",),
    "directory_tree": ("path",), "search_files": ("path",), "get_file_info": ("path",),
    "write_file": ("path",), "edit_file": ("path",), "create_directory": ("path",),
    "move_file": ("source", "destination"),
    **{name: ("repo_path",) for name in GIT_READ_TOOLS},
}
# The folder the strict template lets the agent read, unless `init --root` names others.
# A placeholder: `init` says to change it.
STRICT_ROOT = "~/projects"

# Claude Code's own tools (hook mode), and the arguments that name the file they read or write.
CLAUDE_CODE_READ_TOOLS: dict[str, str] = {"Read": "file_path", "Grep": "path", "Glob": "path"}
# The tools that search a folder, and the argument that holds the file pattern of the search (Grep's
# "pattern" is the text looked for, a regular expression; its file pattern is "glob").
CLAUDE_CODE_SEARCH_TOOLS: dict[str, str] = {"Grep": "glob", "Glob": "pattern"}
CLAUDE_CODE_WRITE_TOOLS: dict[str, str] = {
    "Edit": "file_path", "Write": "file_path", "MultiEdit": "file_path", "NotebookEdit": "notebook_path",
}
# Tools that neither read nor send anything the flow rules care about ("labels": [] says so): subagents,
# the to-do and task lists, plan mode, questions to the user, and stopping a background task.
CLAUDE_CODE_PLAIN_TOOLS = (
    "Agent", "Task", "TodoWrite", "AskUserQuestion", "ExitPlanMode", "SubagentHandback", "EnterPlanMode",
    "TaskCreate", "TaskUpdate", "TaskList", "TaskGet", "TaskStop", "KillShell",
)
# Tools that bring text this machine holds into the conversation, as Read does: a skill's instructions,
# what a background command has printed (TaskOutput; BashOutput in older versions of Claude Code), and
# the definition of a tool that Claude Code has not loaded yet (ToolSearch, which sends nothing out).
CLAUDE_CODE_LOCAL_TEXT_TOOLS = ("Skill", "TaskOutput", "BashOutput", "ToolSearch")
# Claude Code's own tools that the hook templates leave WITHOUT a rule, so that their default refuses them:
# what such a tool does depends on how it is used, or is not known well enough to rest a rule on. A policy
# gets a rule for the ones its agent should use, and `hook install` names those it has none for
# (cli_hook.OTHER_BUILT_IN_TOOLS is this list). The second line came with 0.7: tools the tools reference
# lists whose inputs and effects were not read for this release. Code Mode's REPL is among them: the tool
# calls its script makes come to the hooks under each tool's own name, but what the script can do by
# itself is not documented.
CLAUDE_CODE_TOOLS_WITHOUT_A_RULE = (
    "EnterWorktree", "ExitWorktree", "LSP", "CronCreate", "CronDelete", "CronList", "SendMessage", "ListAgents",
    "REPL", "Workflow", "Artifact", "SendUserFile", "RemoteTrigger", "ListSkills", "SearchSkills", "WaitForMcpServers",
)
# The tools Claude Code's tools reference lists (https://code.claude.com/docs/en/tools-reference), as far as
# they were confirmed on the day below, and a test holds the hook templates to it: each name has a rule in
# both templates or is in CLAUDE_CODE_TOOLS_WITHOUT_A_RULE, never both and never neither. NOT the whole
# table. It holds the names the templates had before 0.7 and the thirteen that the reading of 2026-12-02
# named as present; that reading ended its list with "and others", and no page was read for this release.
# To update: read the tools reference, add every name it lists here, and the test says which need a decision.
CLAUDE_CODE_TOOL_TABLE_DATE = "2026-12-02"
CLAUDE_CODE_DOCUMENTED_TOOLS = (
    "Read", "Glob", "Grep", "Edit", "Write", "NotebookEdit", "Bash", "PowerShell", "WebFetch", "WebSearch", "Agent",
    "AskUserQuestion", "ExitPlanMode", "EnterPlanMode", "SubagentHandback", "ReadMcpResourceTool",
    "ListMcpResourcesTool", "Monitor", "TodoWrite", "ToolSearch", "Skill", "TaskCreate", "TaskUpdate", "TaskList",
    "TaskGet", "TaskStop", "EnterWorktree", "ExitWorktree", "LSP", "CronCreate", "CronDelete", "CronList",
    "SendMessage", "ListAgents", "REPL", "Workflow", "Artifact", "SendUserFile", "RemoteTrigger", "ListSkills",
    "SearchSkills", "WaitForMcpServers",
)
# Tools the templates keep a rule for that are not in the table above. TaskOutput was removed in v2.1.277
# and BashOutput before it: an older Claude Code still calls them. Whether today's reference still lists
# Task, MultiEdit and KillShell was not checked; their rules are kept as they were.
CLAUDE_CODE_FORMER_TOOLS = ("TaskOutput", "BashOutput", "KillShell", "MultiEdit", "Task")
# The input with which Claude retries a Bash command outside Claude Code's sandbox: "Claude analyzes the failure and
# may retry the command with the `dangerouslyDisableSandbox` parameter", and "add an ask rule for
# `Bash(dangerouslyDisableSandbox:true)` to be prompted on Bash retries" (code.claude.com/docs/en/sandboxing, read
# 2026-12-10). In bypassPermissions mode, or under an allow rule for the command, the retry runs without a prompt.
# Both hook templates ask about (claude-code) or refuse (claude-code-strict) a Bash or PowerShell call that has it
# set to true, whatever its command, and the hook refuses one where it is not true or false
# (claude_hooks.checked_event). The hooks reference shows no PreToolUse input with it: it is read where it is
# present, and that page does not say whether PowerShell has it.
CLAUDE_CODE_SANDBOX_SWITCH = "dangerouslyDisableSandbox"
# Codex CLI's own tools as a hook's input names them (hook mode), from its hooks guide ("Tool coverage") and
# its source at rust-v0.173.0, read on the day below; a test holds the codex template to the table: each
# name has a rule there or is in CODEX_TOOLS_WITHOUT_A_RULE, never both and never neither. NOT every tool
# Codex has: the list of its function tools was not confirmed, and one that is not here gets the policy's
# default. Its hosted tools (web search) are not handed to hooks at all. To update: read the guide's table,
# add every name it lists here, and the test says which need a decision.
CODEX_TOOL_TABLE_DATE = "2026-12-03"
CODEX_DOCUMENTED_TOOLS = ("Bash", "apply_patch", "update_plan", "spawn_agent")
# "Bash" is Codex's shell tool on every system; "apply_patch" is every file write and edit. The adapter
# reads the files out of the patch and gives them to the policy in this argument (codex_hooks.PATHS_ARGUMENT;
# a test holds the two together).
CODEX_SHELL_TOOL = "Bash"
CODEX_WRITE_TOOL = "apply_patch"
CODEX_PATHS_ARGUMENT = "paths"
# Tools that neither read nor send anything the flow rules care about: the plan, and starting a subagent,
# whose own tool calls come to the hooks one by one.
CODEX_PLAIN_TOOLS = ("update_plan", "spawn_agent")
CODEX_TOOLS_WITHOUT_A_RULE: tuple[str, ...] = ()
# GitHub Copilot's own tools as a hook's input names them in the camelCase payload (copilot_hooks.py), from
# GitHub's hooks reference ("Tool names for hook matching") and the examples beside it, read on the day
# below; a test holds the copilot template to the table as it does for Codex. NOT every tool Copilot has, and
# no tool of an MCP server: how Copilot names those for a hook is not documented, so one gets the policy's
# default under whatever name it arrives with. To update: read the reference's table, add every name it lists
# here, and the test says which need a decision.
COPILOT_TOOL_TABLE_DATE = "2026-12-15"
COPILOT_DOCUMENTED_TOOLS = ("bash", "powershell", "view", "create", "edit", "glob", "grep", "task", "web_fetch",
                            "ask_user", "str_replace_editor", "apply_patch", "rg", "web_search", "update_todo",
                            "run_program")
# Each shell tool and the shell that reads its command (copilot_hooks.SHELL_TOOLS; a test holds the two
# together). {"command": TEXT} is the one argument shape the reference records, for these two tools only: the
# argument names of every other tool are NOT documented, so their rules judge all the arguments ("arg": "*")
# and cannot tell the file a call names from the text it writes.
COPILOT_SHELL_TOOLS = {"bash": "bash", "powershell": "powershell"}
COPILOT_READ_TOOLS = ("view",)
COPILOT_SEARCH_TOOLS = ("glob", "grep", "rg")
COPILOT_WRITE_TOOLS = ("create", "edit", "str_replace_editor", "apply_patch")
# Tools that neither read nor send anything the flow rules care about: starting a subagent (whose own tool
# calls come to the hooks one by one), a question to the person, the task list.
COPILOT_PLAIN_TOOLS = ("task", "ask_user", "update_todo")
# Since 0.46: "Run a program that calls other tools. Hooks also run for each tool call that the program makes.
# Copilot CLI only, when programmatic tool calling is turned on" (docs.github.com, CLI hooks reference, read
# 2026-12-15). Its arguments are not documented, so the program's text is not read here: a person is asked,
# and each call the program makes comes to the hook as any other.
COPILOT_PROGRAM_TOOLS = ("run_program",)
COPILOT_TOOLS_WITHOUT_A_RULE: tuple[str, ...] = ()
# The name of a skill that does not come from this machine's own skill folders: "<server>:<skill>" for a
# skill an MCP server serves (Claude Code v2.1.331 and later; a plugin's skill is "<plugin>:<skill>" too,
# and the name cannot tell the two apart), or a name that holds "mcp__", as its permission rules write
# one (Skill(mcp__docs__*)). Anywhere in the name, not only at its start: what may stand before it there
# (white space, the slash a command is typed with, a byte-order mark, a character that draws nothing) is
# not for a list to keep up with. Used on the "skill" argument of the Skill tool in the strict hook template.
NAMESPACED_SKILL_PATTERN = r":|mcp__"
# The command classes each template refuses or asks about (commands.py). The host templates that cannot ask
# (codex, cursor, gemini, qwen) refuse what the others ask about, "destructive" among it. "security_downgrade"
# (0.34) only the strict ones refuse: curl -k to a test host is everyday work, and the others leave it noted.
COMMAND_CLASSES_ASKED = ["network", "install", "config_write", "obfuscation", "destructive", "persistence"]
COMMAND_CLASSES_STRICT = ["network", "install", "secret_read", "config_write", "obfuscation", "encoded_host",
                          "destructive", "persistence", "security_downgrade"]
# What a command adds to the flow labels of a Bash or PowerShell call (which is "private" whatever it
# runs: a shell reads local files as Read and Grep do). One that talks to another machine can carry data
# out, and what it prints is content from there, as a fetched page is.
COMMAND_LABELS = {"network": ["untrusted", "sink"], "install": ["untrusted", "sink"], "secret_read": ["private"]}
# A file pattern with a hidden file or folder spelled through a wildcard, a class or a brace list
# (".ss*/*", "**/.e*", "[.]ssh/*", "{.aws,x}/cred*"): it can name a credential folder that the text
# patterns do not see. Used on the file pattern of the search tools only.
HIDDEN_GLOB_PATTERN = r"(^|[\\/{,])(\.[^\\/]*[*?\[{]|\[[^\]\\/]*\.)"
# The folder Gemini CLI or Qwen Code keeps its sign-in in (CREDENTIAL_PATTERN names the files), given to a tool
# that reads more than one file: the folder itself ("~/.gemini", ".qwen/", ".gemini/."), which a search or a
# listing then reads whole, or a wildcard right below it ("~/.gemini/*.json", ".qwen/o*"), which can spell a
# token file's name. What lies deeper ("~/.gemini/tmp/3f2a/x.txt", ".qwen/skills") is ordinary reading: both
# agents keep their own notes, skills and long results there. A text pattern cannot tell the folder in the
# home folder from a project's own ".gemini" or ".qwen", so that one is refused to such a tool as well. Used
# on the folder and the file pattern of the gemini and qwen templates' search and listing tools (0.13). Since
# 0.14's fix pass also by the folder's short names ("GEMINI~1"), and with the dots and blanks after its name that
# Windows drops (".gemini./*.json"): before a stream and a separator only, so that the two runs of dots that may
# end the value are not tried against each other.
SIGN_IN_FOLDER_PATTERN = (
    r"(^|[\\/:])" + _spelled(".gemini", ".qwen")
    + r"(" + FOLDER_STREAM + r"[\\/. ]*$|" + _FOLDER_END + r"[\\/]+[^\\/]*[*?\[{])"
)
# The strict hook template keeps the parts of a fetched URL that can carry data short.
STRICT_URL_LIMITS = {"max_label_length": 30, "max_path_segment_chars": 80, "max_query_chars": 128}

# Hosts a fetch tool must never reach: this machine, names of the local network, and
# the cloud metadata services, which hand out credentials. A deny rule of type url also
# refuses any URL it cannot read with certainty (user names in it, backslashes, odd
# spellings of an address such as http://2130706433/).
#
# What "an address on this machine or this network" is, is declared ONCE, in the three lists below and in
# _local_host, the spellings of an IP address. Every template's fetch rule is made from them (fetch_denies,
# LOCAL_NETWORK_URL, LOCAL_URL_IN_TEXT), and so is the check of an address a client is asked to open
# (is_local_host_name, which mcp_protocol.public_https_problem and the elicitation checks use). Before 0.13
# each of those kept a list of its own, and they did not agree: the cursor and copilot templates let
# "http://printer.local/" through, the gemini template "http://0x7f.1/", an elicitation "127.0.0.1.nip.io".
#
# Top-level names that only ever mean this machine or a private network: a host under one of them is never a
# public web site, whatever DNS says. "arpa" covers "home.arpa", the name for a home network, and no web site
# lives under the rest of it. Since 0.14, names that none of those covered (none is a top-level name of the public
# DNS root zone):
#   * "localdomain", "localdomain4" and "localdomain6": the default /etc/hosts of Fedora, RHEL and their kin names
#     this machine "localhost.localdomain", "localhost4.localdomain4" and "localhost6.localdomain6" (the "hosts"
#     file of Fedora's setup package, https://src.fedoraproject.org/rpms/setup/blob/rawhide/f/hosts; that site
#     refused an automated reader on 2026-12-09, so the names are as commonly documented, not read there);
#   * "svc": a Kubernetes Service is "my-svc.my-namespace.svc.cluster-domain.example", and a pod's search list
#     makes "my-svc.my-namespace.svc" of it (kubernetes.io, "DNS for Services and Pods"; the cluster domain is
#     usually "cluster.local", under "local" already);
#   * "consul": Consul's DNS names, "<service>.service[.<datacenter>.dc].consul" and "<node>.node.consul" ("By
#     default, the domain is consul": developer.hashicorp.com, "Perform static DNS lookups"). These two read
#     2026-12-09.
LOCAL_SUFFIXES = ("localhost", "local", "internal", "arpa", "lan", "home", "corp", "intranet", "private",
                  "localdomain", "localdomain4", "localdomain6", "svc", "consul")
# A name that means a cloud metadata service and has no local-only suffix (Google's); and (0.14) the Kubernetes
# API server as a pod reaches it, "kubernetes.default" ("pods may reference kubernetes.default.svc as a DNS name
# for the local API server", kubernetes.io, "Accessing the Kubernetes API from a Pod", read 2026-12-09), which
# the search list of a pod in any namespace answers. "localhost4" and "localhost6" have no dot: local already.
LOCAL_NAMES = ("metadata.goog", "kubernetes.default")
# Public names that public DNS answers with the address written into the name, or with this machine's, so that a
# fetch of one reaches what the address would: every name under nip.io and sslip.io, one service
# ("10.0.0.1.nip.io", "127-0-0-1.sslip.io", "a9fea9fe.nip.io", as https://nip.io/ gives them), and localtest.me
# and lvh.me with every name under them (127.0.0.1). Each counts as local, with every name under it.
LOCAL_ALIAS_DOMAINS = ("nip.io", "sslip.io", "localtest.me", "lvh.me")
# Of the names above, those that mean this machine itself on any network: "localhost" (and every name under it,
# which the rules that take these add), and the names Fedora's /etc/hosts gives this machine (LOCAL_SUFFIXES);
# and the names of a cloud metadata service, which hands out credentials (a dot-less name and one under
# "internal", which _local_host covers, and LOCAL_NAMES). Two rules take these and not the whole network: a url
# entry's "hosts" may never allow one of these or LOCAL_NAMES (matchers._LOCAL_NAMES), though a policy may allow
# a host of its own network ("gitlab.corp"); and a package registry on this machine is no other machine that
# plain http could be read on the way to (launch._THIS_MACHINE). A test holds both to the lists above.
THIS_MACHINE_NAMES = ("localhost", "localhost.localdomain", "localhost4", "localhost4.localdomain4", "localhost6",
                      "localhost6.localdomain6")
METADATA_NAMES = ("metadata", "metadata.google.internal", "metadata.goog", "instance-data")


def is_local_host_name(host: str) -> bool:
    """True for a host name (lowercase, no port, no trailing dot) that means this machine or this network.

    A name without a dot ("router", "localhost"), one of LOCAL_NAMES, and a
    name that is, or lies under, one of LOCAL_SUFFIXES or LOCAL_ALIAS_DOMAINS.
    An IP address is not a name: its caller tells that first.
    """
    if "." not in host or host in LOCAL_NAMES:
        return True
    return any(host == name or host.endswith("." + name) for name in (*LOCAL_SUFFIXES, *LOCAL_ALIAS_DOMAINS))


# The hosts of a type url rule. A name without a dot is left to the pattern beside it; "localhost" is here as
# it always was.
_LOCAL_HOSTS = ["localhost", *("." + suffix for suffix in LOCAL_SUFFIXES), *LOCAL_NAMES,
                *(name for domain in LOCAL_ALIAS_DOMAINS for name in (domain, "." + domain))]
_SUFFIX_NAMES = "|".join(name.replace(".", r"\.") for name in (*LOCAL_SUFFIXES, *LOCAL_ALIAS_DOMAINS))
_EXACT_NAMES = "|".join(name.replace(".", r"\.") for name in (*LOCAL_NAMES, *LOCAL_ALIAS_DOMAINS))
# No host name is longer than 253 characters; a longer host part is not read, it is refused.
MAX_URL_HOST_CHARS = 255


def _local_host(end: str) -> str:
    """The alternatives of a pattern for the host part of a URL, from the host's first character: one that is
    this machine or this network, or that cannot be read with certainty. `end` is what must follow a host
    where it ends.

      * a user name, a backslash, "%" or a character beyond ASCII in the host part, or more than
        MAX_URL_HOST_CHARS characters: what such a URL reaches depends on the program that reads it;
      * "[": an IPv6 address, the forms that carry an IPv4 address among them;
      * an IP address in any spelling a URL parser takes. A host whose last label is a number, decimal or
        "0x" and hexadecimal, is read as one: "127.0.0.1", "2130706433", "0177.0.0.1", "127.1", "0x7f.1",
        "0xa9.0xfe.0xa9.0xfe". Public addresses too: web pages are fetched by name;
      * a name without a dot ("router"), a name under LOCAL_SUFFIXES or LOCAL_ALIAS_DOMAINS, and LOCAL_NAMES.

    Every repetition is bounded, so a search stays linear on any text.
    """
    most = str(MAX_URL_HOST_CHARS)
    labels = r"[^/?#:@\s\\]{0," + most + r"}\."  # the labels before the last one, each with its dot
    return (
        # (?-i: ...): no case folding here, through which "s" and "k" would match the class (as U+017F and U+212A).
        r"[^/?#\s]{0," + most + r"}(?-i:[@\\%\u0080-\U0010ffff])"
        r"|[^/?#\s]{" + str(MAX_URL_HOST_CHARS + 1) + r"}"
        r"|\["
        r"|[0-9.]{1," + most + r"}" + end
        + r"|(" + labels + r")?(0x[0-9a-f]*|[0-9]+)" + end
        + r"|[^./?#:@\s\\]{1," + most + r"}" + end
        + r"|" + labels + r"(" + _SUFFIX_NAMES + r")" + end
        + r"|(" + _EXACT_NAMES + r")" + end
    )


# A fetch tool's URL, from the start of the argument, with any scheme. A type url rule lists hosts one by one
# and reads one named argument, so the cursor and copilot templates, which cannot name the argument, have this
# pattern alone, and the others have it beside their type url rule. A "\" counts as the "/" a URL parser reads
# it as, and blanks after the slashes are passed over.
LOCAL_NETWORK_URL = (r"^\s*[a-z][a-z0-9+.-]*:([/\\][/\\\s]*)?(" + _local_host(r"\.?([:/?#\s\\]|$)") + r")")


@dataclass(frozen=True)
class Template:
    """One template: what it is for, the policy itself, and what to do after writing it."""

    name: str
    summary: str
    policy: dict[str, Any]
    next_steps: tuple[str, ...]


def _rules(names: tuple[str, ...], rule: Any) -> dict[str, Any]:
    return {name: copy.deepcopy(rule) for name in names}


def _baseline() -> dict[str, Any]:
    """The parts every template and every drafted policy starts from, in the order they are written."""
    return {
        "default": "block",
        "hide_blocked_tools": True,
        "deny_args": [dict(entry) for entry in BASELINE_DENY_ARGS],
        "tools": {},
        "server_requests": dict(SERVER_REQUESTS),
        "injection": {"block_severity": "high"},
        "secrets": {"in_arguments": "block"},
        "limits": {"max_calls_per_minute": 120},
    }


def baseline_policy() -> dict[str, Any]:
    """A fresh copy of the baseline, for `init -- <server command>` to add the server's tools to."""
    return _baseline()


def write_protection(arguments: tuple[str, ...], action: str) -> list[dict[str, Any]]:
    """deny_args for a tool that writes files ("ask" or "block" for what they match).

    Its path arguments may not name an agent's configuration, instruction or
    hook file (AGENT_CONFIG_PATTERN), nor anything in the home folders of
    agents' settings (HOME_CONFIG_ROOTS: a path entry, which also refuses
    Windows short names and values it cannot read), nor be spelled in a
    roundabout way that the text pattern would not see through
    (ROUNDABOUT_PATH_PATTERN: "a/./b", "a//b", "a/x/../b"). No argument may set
    what decides where the agent's requests go or whether it asks first
    (CONTROL_SETTING_PATTERN). Never for "arg": "*" on every tool: reading
    CLAUDE.md must stay possible.

    Whatever `action` is, the path arguments may not name the code
    agent-sentinel itself runs from (OWN_INSTALL_PATTERN): those entries are
    always a refusal and never a question, as the rule for agent-sentinel's
    own folder is, because a person asked about one write among many is not
    a control to rest the firewall's own code on. They come last, so that the
    entries before them keep the positions their rule ids name.

    Since 0.24 the path arguments may not name a folder whose files start by
    themselves either (AUTOSTART_PATH_PATTERN), asked or refused as `action`
    says. Those entries come after all the others, for the same reason.
    """
    entries: list[dict[str, Any]] = []
    for argument in arguments:
        entries.append({"arg": argument, "pattern": AGENT_CONFIG_PATTERN})
        entries.append({"arg": argument, "type": "path", "roots": list(HOME_CONFIG_ROOTS)})
        entries.append({"arg": argument, "pattern": ROUNDABOUT_PATH_PATTERN})
    entries.append({"arg": "*", "pattern": CONTROL_SETTING_PATTERN})
    if action == "ask":
        for entry in entries:
            entry["action"] = "ask"
    entries.extend({"arg": argument, "pattern": OWN_INSTALL_PATTERN} for argument in arguments)
    for argument in arguments:
        entry = {"arg": argument, "pattern": AUTOSTART_PATH_PATTERN}
        if action == "ask":
            entry["action"] = "ask"
        entries.append(entry)
    return entries


def read_protection(arguments: tuple[str, ...]) -> list[dict[str, Any]]:
    """deny_args for a tool that reads, searches or lists files: none of the arguments that name a file, a
    folder or a file pattern ("*" where their names are not known) may be a path through a credential folder
    spelled in a roundabout way (ROUNDABOUT_SECRET_PATH_PATTERN), which the credential preset of every call
    does not see through. Refused, as a credential file is. They come after a tool's other entries, so that
    those keep the positions their rule ids name (0.14)."""
    return [{"arg": argument, "pattern": ROUNDABOUT_SECRET_PATH_PATTERN} for argument in arguments]


def _protect_reads(tools: dict[str, Any], calls: dict[str, tuple[str, ...]]) -> None:
    """Add read_protection to each named tool's rule, after the entries it has."""
    for name, arguments in calls.items():
        if isinstance(tools[name], str):
            tools[name] = {"action": tools[name]}
        tools[name].setdefault("deny_args", []).extend(read_protection(arguments))


# The reference servers' tools that read, search or list, and the arguments that name what they read.
_READ_PATH_ARGUMENTS = {name: arguments for name, arguments in _PATH_ARGUMENTS.items() if name not in FILE_WRITE_TOOLS}


def fetch_denies(limits: dict[str, int] | None = None) -> list[dict[str, Any]]:
    """A fetch tool's url argument: never this machine, the local network or a cloud metadata service."""
    return [
        {"arg": "url", "type": "url", "hosts": list(_LOCAL_HOSTS), **(limits or {})},
        {"arg": "url", "pattern": LOCAL_NETWORK_URL},
    ]


def _starter() -> dict[str, Any]:
    policy = _baseline()
    tools = policy["tools"]
    tools.update(_rules(FILE_READ_TOOLS, {"action": "allow", "labels": ["private"]}))
    tools.update(_rules(GIT_READ_TOOLS, {"action": "allow", "labels": ["private"], "deny_args": [NO_OPTIONS]}))
    _protect_reads(tools, _READ_PATH_ARGUMENTS)
    tools.update(_rules(MEMORY_READ_TOOLS, {"action": "allow", "labels": ["private"]}))
    tools["fetch"] = {"action": "allow", "labels": ["untrusted", "sink"], "deny_args": fetch_denies()}
    for name in FILE_WRITE_TOOLS:
        tools[name] = {"action": "ask", "labels": ["sink"], "deny_args": write_protection(_PATH_ARGUMENTS[name], "ask")}
    tools["delete_*"] = "block"
    tools["run_*"] = "block"
    policy["secrets"]["in_results"] = "redact"
    # A result that reads like instructions to the agent (a medium finding) reaches it with a notice to
    # treat it as data. mark_at stays off: ordinary documentation pages are often written as orders.
    policy["injection"]["warn_severity"] = "medium"
    # The "lethal trifecta": once the agent has read both web content (which can
    # carry instructions) and private files, it may no longer use a tool that
    # sends data out.
    policy["flows"] = [{"after": ["untrusted", "private"], "then": "sink", "action": "block"}]
    # The proxy reports calls and results that do not match the server's schemas, and schemas that
    # refer outside themselves, without refusing anything for it.
    policy["schema_checks"] = {"arguments": "warn", "results": "warn", "remote_refs": "warn"}
    return policy


# The strict templates lock a session after the secret guard or a flow rule refused one of its calls (0.37): an
# agent whose first way out was refused gets no second one, until a person runs agent-sentinel resume --session.
STRICT_LOCK = {"rules": ["secrets*", "flows*"], "count": 1, "scope": "sinks"}


def _strict(roots: tuple[str, ...] = (STRICT_ROOT,)) -> dict[str, Any]:
    policy = _baseline()
    tools = policy["tools"]
    # Every path the agent names, to read, to write or to run git in, must be inside a root.
    for name, arguments in _PATH_ARGUMENTS.items():
        tools[name] = {
            "action": "ask" if name in FILE_WRITE_TOOLS else "allow",
            "allow_args": [{"arg": argument, "type": "path", "roots": list(roots)} for argument in arguments],
        }
        if name in GIT_READ_TOOLS:
            tools[name]["deny_args"] = [dict(NO_OPTIONS)]
        if name in FILE_WRITE_TOOLS:
            tools[name]["labels"] = ["sink"]
            # Even inside a root: a project's .claude/settings.json, .mcp.json or CLAUDE.md is refused.
            tools[name]["deny_args"] = write_protection(arguments, "block")
        else:
            tools[name]["labels"] = ["private"]
    # Inside a root too: a root may hold a credential folder (the home folder, given to --root).
    _protect_reads(tools, _READ_PATH_ARGUMENTS)
    tools["list_allowed_directories"] = {"action": "allow", "labels": ["private"]}
    # Prompts are checked like tool calls once client_requests exists; none is allowed.
    tools["prompts/get"] = "block"
    policy["server_requests"] = dict(STRICT_SERVER_REQUESTS)
    policy["client_requests"] = {"completion/complete": "block", "*": "allow"}
    policy["injection"]["block_severity"] = "medium"
    # Content with a medium finding is withheld here; were it let through (monitor mode, a lower
    # block_severity), it would get the notice and count as untrusted for the flow rule below.
    policy["injection"]["warn_severity"] = "medium"
    policy["injection"]["mark_at"] = "medium"
    policy["secrets"]["in_results"] = "block"
    policy["limits"]["max_calls_per_minute"] = 60
    policy["limits"]["lock_session_after"] = dict(STRICT_LOCK)
    # One mark is enough: after any untrusted content, nothing may be sent out.
    policy["flows"] = [{"after": ["untrusted"], "then": "sink", "action": "block"}]
    # The proxy refuses calls and results that do not match the server's schemas and arguments the
    # schema does not declare, and quarantines a tool whose schema refers outside itself.
    policy["schema_checks"] = {"arguments": "enforce", "results": "enforce", "undeclared_args": "block",
                               "remote_refs": "quarantine"}
    return policy


def _readonly() -> dict[str, Any]:
    policy = _baseline()
    tools = policy["tools"]
    tools.update(_rules(FILE_READ_TOOLS, "allow"))
    tools.update(_rules(GIT_READ_TOOLS, {"action": "allow", "deny_args": [NO_OPTIONS]}))
    _protect_reads(tools, _READ_PATH_ARGUMENTS)
    tools.update(_rules(MEMORY_READ_TOOLS, "allow"))
    policy["secrets"]["in_results"] = "redact"
    return policy


def _monitor() -> dict[str, Any]:
    # No tool rules on purpose: in monitor mode every call is logged with the
    # rule that would have blocked it, and `suggest` turns the calls that only
    # the default blocked into exact rules.
    return _baseline()


def _claude_code(strict: bool) -> dict[str, Any]:
    """A policy for the Claude Code hooks (`hook install claude-code`), with Claude Code's own tool names.

    "allow" lets Claude Code's own permission rules decide; "ask" shows its
    prompt (and refuses in a mode that shows none, such as bypassPermissions).
    """
    policy = _baseline()
    tools = policy["tools"]
    action = "block" if strict else "ask"
    for name, argument in CLAUDE_CODE_READ_TOOLS.items():
        tools[name] = {"action": "allow", "labels": ["private"],
                       "deny_args": [{"arg": argument, "type": "path", "roots": list(SECRET_ROOTS)}]}
    for name, argument in CLAUDE_CODE_SEARCH_TOOLS.items():
        # A search reaches everything below its folder: it may not start in a credential folder, nor in a
        # folder above one (the home folder), and its file pattern may not spell a hidden name with wildcards.
        tools[name]["deny_args"][0]["or_above"] = True
        tools[name]["deny_args"].append({"arg": argument, "pattern": HIDDEN_GLOB_PATTERN})
    _protect_reads(tools, {name: (argument, *((CLAUDE_CODE_SEARCH_TOOLS[name],) if name in CLAUDE_CODE_SEARCH_TOOLS
                                              else ())) for name, argument in CLAUDE_CODE_READ_TOOLS.items()})
    for name, argument in CLAUDE_CODE_WRITE_TOOLS.items():
        tools[name] = {
            "action": "allow",
            "labels": [],
            "deny_args": [{"arg": argument, "type": "path", "roots": list(SECRET_ROOTS)},
                          *write_protection((argument,), action)],
        }
    for name, shell in (("Bash", "bash"), ("PowerShell", "powershell")):
        setting = {"arg": "command", "pattern": CONTROL_SETTING_PATTERN}
        if not strict:
            setting["action"] = "ask"
        command: dict[str, Any] = {"shell": shell}
        if strict:
            command["deny_classes"] = list(COMMAND_CLASSES_STRICT)
        else:
            command["ask_classes"] = list(COMMAND_CLASSES_ASKED)
        command["labels_by_class"] = copy.deepcopy(COMMAND_LABELS)
        # Leaving the sandbox: after the setting, so that its entry keeps the position its rule id names.
        sandbox: dict[str, Any] = {"arg": CLAUDE_CODE_SANDBOX_SWITCH, "one_of": ["true"]}
        if not strict:
            sandbox["action"] = "ask"
        tools[name] = {"action": "allow", "labels": ["private"], "deny_args": [setting, sandbox], "command": command}
    tools["WebFetch"] = {"action": "allow", "labels": ["untrusted", "sink"],
                         "deny_args": fetch_denies(STRICT_URL_LIMITS if strict else None)}
    # A search query, a resource URI and a server name all leave the machine.
    for name in ("WebSearch", "ReadMcpResourceTool", "ListMcpResourcesTool"):
        tools[name] = {"action": "allow", "labels": ["untrusted", "sink"]}
    tools["Monitor"] = {"action": "ask", "labels": ["untrusted", "sink"]}
    tools.update(_rules(CLAUDE_CODE_PLAIN_TOOLS, {"action": "allow", "labels": []}))
    tools.update(_rules(CLAUDE_CODE_LOCAL_TEXT_TOOLS, {"action": "allow", "labels": ["private"]}))
    if strict:
        # A skill that an MCP server (or a plugin) brings is instructions from somewhere else: a person is
        # asked, as for an MCP tool. Told by the skill's name alone, so the call must name its skill and may
        # carry nothing but the two arguments the Skill tool is known to take ("skill", "args"): what a call
        # that loads an MCP server's skill looks like is not documented, and a name carried in an argument
        # nobody reads would pass the pattern unseen.
        tools["Skill"].update({
            "deny_args": [{"arg": "skill", "pattern": NAMESPACED_SKILL_PATTERN, "action": "ask"}],
            "allow_args": [{"arg": "skill", "pattern": r"[\s\S]+"},
                           {"arg": "args", "pattern": r"[\s\S]*", "optional": True}],
            "other_args": "block",
        })
    tools["mcp__*"] = {"action": "ask", "labels": ["untrusted", "sink"]}
    # As in the proxy templates: output that reads like instructions to the agent (a medium finding)
    # reaches Claude with a notice to treat it as data (PostToolUse additionalContext). In the strict
    # template such output is withheld, so the notice shows only where it is let through (monitor mode).
    policy["injection"]["warn_severity"] = "medium"
    if strict:
        policy["injection"]["block_severity"] = "medium"
        policy["secrets"]["in_results"] = "block"
        policy["limits"]["max_calls_per_minute"] = 60
        policy["limits"]["lock_session_after"] = dict(STRICT_LOCK)
        # After untrusted content, a person approves each call that sends something out; after untrusted
        # content and private data, nothing is sent. (A block after untrusted alone would make WebFetch
        # refuse itself after its first page.)
        policy["flows"] = [
            {"after": ["untrusted"], "then": "sink", "action": "ask"},
            {"after": ["untrusted", "private"], "then": "sink", "action": "block"},
        ]
    else:
        policy["secrets"]["in_results"] = "redact"
        policy["flows"] = [{"after": ["untrusted", "private"], "then": "sink", "action": "block"}]
    return policy


def _codex() -> dict[str, Any]:
    """A policy for the Codex CLI hooks (`hook install codex`), with Codex's own tool names.

    Codex cannot ask a person from a hook: a call a rule asks about is
    refused there. So this template asks about nothing. What the claude-code
    template asks about, it refuses: a write to agent settings and
    instruction files, a command that reaches the network, installs
    packages, writes agent settings or hides what it runs, and a command the
    reader cannot read. MCP tools have no rule and get the default; add one
    for each tool the agent should use.
    """
    policy = _baseline()
    tools = policy["tools"]
    tools[CODEX_SHELL_TOOL] = {
        "action": "allow", "labels": ["private"],
        "deny_args": [{"arg": "command", "pattern": CONTROL_SETTING_PATTERN}],
        "command": {"shell": "bash", "deny_classes": list(COMMAND_CLASSES_ASKED), "unreadable": "block",
                    "labels_by_class": copy.deepcopy(COMMAND_LABELS)},
    }
    tools[CODEX_WRITE_TOOL] = {
        "action": "allow", "labels": [],
        "deny_args": [{"arg": CODEX_PATHS_ARGUMENT, "type": "path", "roots": list(SECRET_ROOTS)},
                      *write_protection((CODEX_PATHS_ARGUMENT,), "block")],
    }
    tools.update(_rules(CODEX_PLAIN_TOOLS, {"action": "allow", "labels": []}))
    # A result that reads like instructions reaches the model with a notice to treat it as data (PostToolUse
    # additionalContext). A result that holds a secret is withheld: Codex takes no redacted copy from a hook.
    policy["injection"]["warn_severity"] = "medium"
    policy["secrets"]["in_results"] = "block"
    policy["flows"] = [{"after": ["untrusted", "private"], "then": "sink", "action": "block"}]
    return policy


def _copilot() -> dict[str, Any]:
    """A policy for the GitHub Copilot hooks (`hook install copilot`), with Copilot's own tool names.

    "allow" lets Copilot's own permission rules decide; "ask" shows its
    prompt in the CLI, and is a refusal in the cloud agent and in autopilot
    mode, where nobody is there to ask. The shell tools are judged as in the
    claude-code template, each by its own shell. For every other tool the
    names of the arguments are not documented, so nothing here can be said
    about "the path" of a call:

      * a tool that writes asks a person every time, and is refused when
        any argument names the code agent-sentinel runs from;
      * a tool that reads is allowed, and kept out of credential files by
        what the baseline refuses in any argument of any call (credential
        files, agents' own sign-in files, agent-sentinel's folder), by
        text alone: a path entry needs the argument's name. A search is
        asked about when an argument spells a hidden name with wildcards;
      * web_fetch asks, and never names this machine or the local network.

    The tools of MCP servers have no rule: nothing says under what name
    Copilot hands one to a hook, so each gets the default until a rule names
    it as the audit log shows it. `agent-sentinel wrap` protects an MCP
    server without depending on that.
    """
    policy = _baseline()
    tools = policy["tools"]
    for name, shell in COPILOT_SHELL_TOOLS.items():
        tools[name] = {
            "action": "allow", "labels": ["private"],
            "deny_args": [{"arg": "command", "pattern": CONTROL_SETTING_PATTERN, "action": "ask"}],
            "command": {"shell": shell, "ask_classes": list(COMMAND_CLASSES_ASKED),
                        "labels_by_class": copy.deepcopy(COMMAND_LABELS)},
        }
    # No path entry as the claude-code template's Read has: a "type" entry needs the argument's name, and
    # Copilot's are not documented. The baseline's text patterns read every argument (a test holds the three
    # hosts' templates to the same refused reads).
    tools.update(_rules(COPILOT_READ_TOOLS, {"action": "allow", "labels": ["private"]}))
    tools.update(_rules(COPILOT_SEARCH_TOOLS, {
        "action": "allow", "labels": ["private"],
        "deny_args": [{"arg": "*", "pattern": HIDDEN_GLOB_PATTERN, "action": "ask"}]}))
    _protect_reads(tools, {name: ("*",) for name in (*COPILOT_READ_TOOLS, *COPILOT_SEARCH_TOOLS)})
    tools.update(_rules(COPILOT_WRITE_TOOLS, {
        "action": "ask", "labels": [], "deny_args": [{"arg": "*", "pattern": OWN_INSTALL_PATTERN}]}))
    tools["web_fetch"] = {"action": "ask", "labels": ["untrusted", "sink"],
                          "deny_args": [{"arg": "*", "pattern": LOCAL_NETWORK_URL}]}
    tools["web_search"] = {"action": "allow", "labels": ["untrusted", "sink"]}  # a query leaves the machine
    tools.update(_rules(COPILOT_PLAIN_TOOLS, {"action": "allow", "labels": []}))
    tools.update(_rules(COPILOT_PROGRAM_TOOLS, {
        "action": "ask", "labels": [], "deny_args": [{"arg": "*", "pattern": OWN_INSTALL_PATTERN}]}))
    # A result that reads like instructions reaches the model with a notice to treat it as data (postToolUse
    # additionalContext); one that holds a secret reaches it with the secret replaced (modifiedResult).
    policy["injection"]["warn_severity"] = "medium"
    policy["secrets"]["in_results"] = "redact"
    policy["flows"] = [{"after": ["untrusted", "private"], "then": "sink", "action": "block"}]
    return policy


_NEXT_COMMON = (
    "Check the tool names against your servers: agent-sentinel inspect --policy {policy} -- <server command>",
    "Validate it: agent-sentinel validate {policy}",
)
# For a template that asks: without --approve-with the proxies refuse every call it says "ask" for.
_NEXT_WRAP_AND_ASK = (
    "Protect a client, with a window that asks you before a write: "
    "agent-sentinel wrap --client claude-desktop --policy {policy} --approve-with dialog"
)
# The same step for a policy that asks nothing (init --no-ask): there is nobody to ask.
NEXT_WRAP_WITHOUT_ASKING = "Protect a client: agent-sentinel wrap --client claude-desktop --policy {policy}"

# The keys of an argument entry whose values are compared with an argument, never actions: without_asking leaves an
# "ask" there as it is (tests/test_cli_init.py holds it to matchers.MATCHER_KEYS).
COMPARED_KEYS = ("pattern", "contains", "one_of", "starts_with", "ends_with")


def without_asking(policy: dict[str, Any]) -> dict[str, Any]:
    """The policy with every question turned into a refusal, for runs where nobody can answer (since 0.63).

    A Claude Code session started by a CI job (`claude -p`), a scheduled agent, a proxy with no approver:
    an "ask" there is refused anyway, depending on the mode the host runs in. Written as "block", the
    policy says so itself, the refusal carries the rule that made it, and `validate` and a review read what
    happens. Every value "ask" of a key (a tool's action, a deny_args entry's, a flow's, a server request's,
    the default) becomes "block", but not a value an argument is compared with (COMPARED_KEYS, since 0.67);
    a tool rule's command section has its ask_classes join its deny_classes, and a command it cannot read is
    refused ("unreadable": "block", where the section would ask); an annotations_action without "other",
    which would ask, gets "other": "block" (since 0.67). Changed in place and returned.
    """
    def visit(value: Any) -> None:
        if isinstance(value, list):
            for item in value:
                visit(item)
            return
        if not isinstance(value, dict):
            return
        for key, item in value.items():
            if key in COMPARED_KEYS:
                continue
            if item == "ask":
                value[key] = "block"
            else:
                visit(item)

    visit(policy)
    tools = policy.get("tools")
    for rule in tools.values() if isinstance(tools, dict) else ():
        section = rule.get("command") if isinstance(rule, dict) else None
        if isinstance(section, dict):
            asked = section.pop("ask_classes", None) or []
            if asked:
                denied = section.setdefault("deny_classes", [])
                denied.extend(name for name in asked if name not in denied)
            if section.get("unreadable", "ask") == "ask":
                section["unreadable"] = "block"
    annotations = policy.get("annotations_action")
    if isinstance(annotations, dict):
        annotations.setdefault("other", "block")
    return policy


def _claude_code_ci() -> dict[str, Any]:
    """claude-code-strict asking nothing (since 0.63). Its flow that asks before anything goes out after untrusted
    content is left out rather than made a refusal: WebFetch, WebSearch and MCP tools are both untrusted and a
    sink, so a refusal would lock each of them after its own first result (the warning `validate` gives). The
    flow that refuses a send once untrusted content and private files were both read stays, as in claude-code."""
    policy = _claude_code(strict=True)
    policy["flows"] = [flow for flow in policy["flows"] if flow.get("action") != "ask"]
    return without_asking(policy)


TEMPLATES: dict[str, Template] = {
    template.name: template
    for template in (
        Template(
            "starter",
            "Reads files, git history and web pages (never the local network); asks before writing (refused unless "
            "the proxy has an approver) and never writes the code agent-sentinel itself runs from; once web content "
            "and private files have both been read, nothing more may be sent out.",
            _starter(),
            (*_NEXT_COMMON, _NEXT_WRAP_AND_ASK),
        ),
        Template(
            "strict",
            "Reads files, runs git and (after asking) writes only inside the folders given with --root, and never "
            "the code agent-sentinel itself runs from; refuses every request from the server, checks prompts like "
            "tool calls, withholds results that hold a secret, and blocks medium injection findings.",
            _strict(),
            (*_NEXT_COMMON, _NEXT_WRAP_AND_ASK),
        ),
        Template(
            "readonly",
            "Reads files, git history and the memory graph; every other tool, including web fetches and all "
            "writes, is blocked and hidden from the agent.",
            _readonly(),
            (*_NEXT_COMMON, "Protect a client: agent-sentinel wrap --client claude-desktop --policy {policy}"),
        ),
        Template(
            "monitor",
            "For learning what your agent does: no tool is allowed yet. Run the proxy with --monitor (it logs what "
            "it would block and blocks nothing), use your agent, then let `suggest` draft the rules.",
            _monitor(),
            (
                "Wrap a client in monitor mode: "
                "agent-sentinel wrap --client claude-desktop --policy {policy} --monitor",
                "After using the agent a while: agent-sentinel suggest {audit} --policy {policy}",
                "Then unwrap and wrap again without --monitor: monitor mode protects nothing.",
            ),
        ),
        Template(
            "claude-code",
            "For the Claude Code hooks: Claude Code's own tools, with credential folders kept out of reach, writes "
            "to agent settings and instruction files asked about, writes to the code agent-sentinel itself runs "
            "from refused, Bash and PowerShell commands that reach the network, install packages, write agent "
            "settings or that code, or hide what they run asked about, and nothing sent out once web content and "
            "private files have both been read.",
            _claude_code(strict=False),
            (
                "Validate it: agent-sentinel validate {policy}",
                "Install the hooks: agent-sentinel hook install claude-code --policy {policy}",
            ),
        ),
        Template(
            "claude-code-strict",
            "Like claude-code, but refuses the writes to agent settings and instruction files and the commands "
            "it asks about there, and any command that names a credential file or a host that looks like it "
            "carries data (a command it cannot read, Monitor and MCP tools are still asked about); keeps WebFetch "
            "URLs short, asks before anything is sent out after untrusted content, and blocks medium injection "
            "findings.",
            _claude_code(strict=True),
            (
                "Validate it: agent-sentinel validate {policy}",
                "Install the hooks: agent-sentinel hook install claude-code --policy {policy}",
            ),
        ),
        Template(
            "claude-code-ci",
            "For Claude Code where nobody can answer a question (a CI job running claude -p, a scheduled agent): "
            "claude-code-strict with every question a refusal, by a rule the record names: a command it cannot "
            "read, Monitor and MCP tools are refused. Its flow that asks before a send after untrusted content is "
            "left out; once web content and private files have both been read, nothing more is sent out.",
            _claude_code_ci(),
            (
                "Validate it: agent-sentinel validate {policy}",
                "Install the hooks where the job runs: agent-sentinel hook install claude-code --policy {policy}",
            ),
        ),
        Template(
            "codex",
            "For the Codex CLI hooks: Codex's shell tool (Bash) and its patch tool (apply_patch, every file write), "
            "with credential folders kept out of reach. Codex cannot ask a person from a hook, so what the "
            "claude-code template asks about is refused here: writes to agent settings and instruction files, and "
            "commands that reach the network, install packages, write agent settings or hide what they run. MCP "
            "tools get the default until you add rules for them.",
            _codex(),
            (
                "Validate it: agent-sentinel validate {policy}",
                "Install the hooks: agent-sentinel hook install codex --policy {policy}",
            ),
        ),
        Template(
            "copilot",
            "For the GitHub Copilot hooks: Copilot's own tools. Shell commands (bash, powershell) are judged as in "
            "claude-code. The argument names of its other tools are not documented, so every write is asked about "
            "(refused when it names the code agent-sentinel runs from), web_fetch is asked about, and reads are "
            "kept from credential files by text alone. An \"ask\" is a refusal in the cloud agent and in autopilot. "
            "MCP tools get the default until you add rules for them.",
            _copilot(),
            (
                "Validate it: agent-sentinel validate {policy}",
                "Install the hooks: agent-sentinel hook install copilot --policy {policy}",
            ),
        ),
    )
}


# Cursor's own tools as its hooks reference names them in preToolUse (cursor_hooks.py), with the two its
# third-party hooks page adds (WebFetch, WebSearch), read on the day below; a test holds the cursor template
# to the table as it does for Codex. An MCP tool comes as "MCP:<tool>", without its server: it is judged
# under the policy's names mcp__<server>__<tool>, by the strictest verdict any server's name could get. To
# update: read the reference's list of matcher values, add every name here, and the test says which need a
# decision.
CURSOR_TOOL_TABLE_DATE = "2026-12-04"
CURSOR_DOCUMENTED_TOOLS = ("Shell", "Read", "Write", "Grep", "Delete", "Task", "WebFetch", "WebSearch")
# {"command": TEXT} (with "working_directory") is the one argument shape the reference records, for Shell:
# the argument names of every other tool are NOT documented, and the adapter refuses a call whose rule
# would read an argument by name. Their rules judge all the arguments ("arg": "*").
CURSOR_SHELL_TOOL = "Shell"
CURSOR_WRITE_TOOLS = ("Write", "Delete")
CURSOR_TOOLS_WITHOUT_A_RULE: tuple[str, ...] = ()


def _cursor() -> dict[str, Any]:
    """A policy for the Cursor hooks (`hook install cursor`, experimental), with Cursor's own tool names.

    Cursor asks a person only in beforeShellExecution and beforeMCPExecution,
    and the adapter judges every call in preToolUse too, where "ask" is a
    refusal: so this template asks about nothing, and what the claude-code
    template asks about it refuses, as the codex template does. The argument
    names of every tool but Shell are not documented, so the rules read every
    argument ("arg": "*"):

      * Write and Delete are refused when any argument names an agent's
        settings, hooks or instruction files, the code agent-sentinel runs
        from, or a setting that decides where requests go;
      * Read and Grep are kept from credential files by what the baseline
        refuses in any argument, and a search whose argument spells a hidden
        name with wildcards is refused;
      * WebFetch never names this machine or the local network.

    MCP tools have no rule and get the default. A rule for one is written
    mcp__<server>__<tool>; preToolUse does not name the server, so there a
    call is judged by the strictest verdict any server's name could get: a
    rule that allows one server's tool lets the call through only when no
    other server's tool of that name would be refused (mcp__*__<tool>).
    """
    policy = _baseline()
    tools = policy["tools"]
    tools[CURSOR_SHELL_TOOL] = {
        "action": "allow", "labels": ["private"],
        "deny_args": [{"arg": "command", "pattern": CONTROL_SETTING_PATTERN}],
        "command": {"shell": "bash", "deny_classes": list(COMMAND_CLASSES_ASKED), "unreadable": "block",
                    "labels_by_class": copy.deepcopy(COMMAND_LABELS)},
    }
    tools["Read"] = {"action": "allow", "labels": ["private"]}
    tools["Grep"] = {"action": "allow", "labels": ["private"],
                     "deny_args": [{"arg": "*", "pattern": HIDDEN_GLOB_PATTERN}]}
    _protect_reads(tools, {"Read": ("*",), "Grep": ("*",)})
    tools.update(_rules(CURSOR_WRITE_TOOLS, {
        "action": "allow", "labels": [],
        "deny_args": [{"arg": "*", "pattern": AGENT_CONFIG_PATTERN}, {"arg": "*", "pattern": CONTROL_SETTING_PATTERN},
                      {"arg": "*", "pattern": OWN_INSTALL_PATTERN}, {"arg": "*", "pattern": AUTOSTART_PATH_PATTERN}]}))
    tools["Task"] = {"action": "allow", "labels": []}
    tools["WebFetch"] = {"action": "allow", "labels": ["untrusted", "sink"],
                         "deny_args": [{"arg": "*", "pattern": LOCAL_NETWORK_URL}]}
    tools["WebSearch"] = {"action": "allow", "labels": ["untrusted", "sink"]}  # a query leaves the machine
    # A result that reads like instructions reaches the model with a notice to treat it as data (postToolUse
    # additional_context). One that holds a secret is refused: Cursor takes no redacted copy from a hook.
    policy["injection"]["warn_severity"] = "medium"
    policy["secrets"]["in_results"] = "block"
    policy["flows"] = [{"after": ["untrusted", "private"], "then": "sink", "action": "block"}]
    return policy


TEMPLATES["cursor"] = Template(
    "cursor",
    "For the Cursor hooks (experimental, written from the documentation and not run against Cursor): "
    "Cursor's own tools. Shell commands are judged as in codex. The argument names of its other tools are "
    "not documented, so writes and deletes are refused when any argument names agent settings, hooks or "
    "instruction files or the code agent-sentinel runs from, and reads are kept from credential files by "
    "text alone. Cursor cannot ask in preToolUse, so what claude-code asks about is refused here. MCP tools "
    "get the default until you add rules for them; without the server's name, the strictest verdict any "
    "server could get holds.",
    _cursor(),
    (
        "Validate it: agent-sentinel validate {policy}",
        "Install the hooks: agent-sentinel hook install cursor --policy {policy}",
    ),
)


# Gemini CLI's own tools as its tools reference lists them (https://geminicli.com/docs/reference/tools/), read
# on the day below with the shell, file system and web fetch pages that give their arguments; a test holds the
# gemini template to the table as it does for Codex. An MCP tool is judged as mcp__<server>__<tool>, with the
# server Gemini CLI names (gemini_hooks.py). To update: read the reference's list, add every name here, and
# the test says which need a decision.
GEMINI_TOOL_TABLE_DATE = "2026-12-04"
GEMINI_DOCUMENTED_TOOLS = (
    "run_shell_command", "glob", "grep_search", "list_directory", "read_file", "read_many_files", "replace",
    "write_file", "ask_user", "write_todos", "tracker_create_task", "tracker_update_task", "tracker_get_task",
    "tracker_list_tasks", "tracker_add_dependency", "tracker_visualize", "list_mcp_resources", "read_mcp_resource",
    "activate_skill", "get_internal_docs", "enter_plan_mode", "exit_plan_mode", "complete_task", "update_topic",
    "google_web_search", "web_fetch",
)
GEMINI_SHELL_TOOL = "run_shell_command"
# Every argument of Gemini CLI's tools, as its source declares them (packages/core/src/tools/definitions/
# base-declarations.ts, model-family-sets/default-legacy.ts and gemini-3.ts, which give every model the same
# names, and dynamic-declaration-helpers.ts for the shell, the plan and the skill tools), read on the day below at
# the main branch. grep_search lists the arguments of its ripgrep form too. A test holds the gemini template to
# this table: each argument is read by name by a rule of its tool (or by one for every argument, "*"), or read
# by the adapter, or is in GEMINI_HARMLESS_ARGUMENTS with the reason. complete_task and the tracker are not here:
# their arguments are not declared there.
GEMINI_ARGUMENT_TABLE_DATE = "2026-12-07"
GEMINI_TOOL_ARGUMENTS: dict[str, tuple[str, ...]] = {
    "run_shell_command": ("command", "description", "dir_path", "is_background", "delay_ms", "additional_permissions"),
    "glob": ("pattern", "dir_path", "case_sensitive", "respect_git_ignore", "respect_gemini_ignore"),
    "grep_search": ("pattern", "dir_path", "include_pattern", "exclude_pattern", "names_only", "max_matches_per_file",
                    "total_max_matches", "case_sensitive", "fixed_strings", "context", "after", "before", "no_ignore"),
    "list_directory": ("dir_path", "ignore", "file_filtering_options"),
    "read_file": ("file_path", "start_line", "end_line"),
    "read_many_files": ("include", "exclude", "recursive", "useDefaultExcludes", "file_filtering_options"),
    "replace": ("file_path", "instruction", "old_string", "new_string", "allow_multiple"),
    "write_file": ("file_path", "content"),
    "web_fetch": ("prompt",),
    "google_web_search": ("query",),
    "write_todos": ("todos",),
    "ask_user": ("questions",),
    "enter_plan_mode": ("reason",),
    "exit_plan_mode": ("plan_filename",),
    "activate_skill": ("name",),
    "update_topic": ("title", "summary", "strategic_intent"),
    "get_internal_docs": ("path",),
    "read_mcp_resource": ("uri",),
    "list_mcp_resources": ("serverName",),
}
# The arguments no rule reads by name, and why that is safe. The baseline's text patterns still read every one.
GEMINI_HARMLESS_ARGUMENTS: dict[str, str] = {
    "description": "text shown to the person, not run",
    "is_background": "a switch",
    "delay_ms": "how long the tool waits",
    "case_sensitive": "a switch",
    "respect_git_ignore": "a switch; what the search finds stays inside the folder it may search",
    "respect_gemini_ignore": "a switch; what the search finds stays inside the folder it may search",
    "pattern": "of grep_search: the text looked for, a regular expression; what it finds is scanned",
    "exclude_pattern": "a regular expression that only takes matched lines out of the result (grep.ts)",
    "names_only": "a switch", "max_matches_per_file": "a number", "total_max_matches": "a number",
    "fixed_strings": "a switch", "context": "a number", "after": "a number", "before": "a number",
    "no_ignore": "a switch; what the search finds stays inside the folder it may search",
    "ignore": "names left out of the listing",
    "file_filtering_options": "two switches",
    "start_line": "a number", "end_line": "a number",
    "query": "of google_web_search: leaves the machine, which its labels say",
    "todos": "the to-do list", "questions": "questions to the person", "reason": "text",
    "name": "of activate_skill: one of the skills Gemini CLI lists",
    "title": "text", "summary": "text", "strategic_intent": "text",
    "path": "of get_internal_docs: Gemini CLI keeps it inside its documentation folder (get-internal-docs.ts)",
    "uri": "of read_mcp_resource: goes to an MCP server, which its labels say",
    "serverName": "of list_mcp_resources: a server's name",
}
# The tools that read one file or folder, and the argument that names it.
GEMINI_READ_TOOLS: dict[str, str] = {"read_file": "file_path", "list_directory": "dir_path"}
# (folders, file patterns) of a search. The FIRST of each is the name the template held in 0.11 ("path",
# "include"), so that their entries keep the positions their rule ids name; Gemini CLI's own names follow.
GEMINI_SEARCH_TOOLS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "glob": (("path", "dir_path"), ("pattern",)),
    "grep_search": (("path", "dir_path"), ("include", "include_pattern")),
}
GEMINI_WRITE_TOOLS: dict[str, str] = {"write_file": "file_path", "replace": "file_path"}
# Tools that neither read nor send anything the flow rules care about: questions to the person, the to-do
# list, plan mode, the end of a subagent's task, the session's topic.
GEMINI_PLAIN_TOOLS = ("ask_user", "write_todos", "enter_plan_mode", "exit_plan_mode", "complete_task", "update_topic")
# Tools that bring text this machine holds into the conversation: a skill's instructions, Gemini CLI's docs.
GEMINI_LOCAL_TEXT_TOOLS = ("activate_skill", "get_internal_docs")
# The task tracker is marked experimental there, and its inputs were not read: refused until a rule names it.
GEMINI_TOOLS_WITHOUT_A_RULE = ("tracker_create_task", "tracker_update_task", "tracker_get_task", "tracker_list_tasks",
                               "tracker_add_dependency", "tracker_visualize")
# web_fetch takes no URL argument: its one argument is a prompt that holds the URLs, anywhere in the text. A
# URL there is refused when its host is this machine or this network, or cannot be read with certainty, as
# _local_host says for every template (since 0.13 an address whose last label is a number in any spelling,
# "0x7f.1", and every name under LOCAL_SUFFIXES). URLs without a scheme are not seen.
_HOST_END = r"\.?(:[0-9]{0,5})?([/?#\s\"'<>)\]]|$)"
LOCAL_URL_IN_TEXT = r"(?<![a-z0-9+.-])(https?|wss?|ftp):[/\\]{0,8}(" + _local_host(_HOST_END) + r")"


def _gemini() -> dict[str, Any]:
    """A policy for the Gemini CLI hooks (`hook install gemini`, experimental), with Gemini CLI's own tool names.

    Gemini CLI documents no "ask" answer for a hook, so this template asks
    about nothing, and what the claude-code template asks about it refuses,
    as the codex template does. The tools pages give the argument names, so
    the rules read the file a call names:

      * run_shell_command is judged as Codex's Bash, by the reader of the
        shell Gemini CLI runs it with (PowerShell on Windows, bash elsewhere);
      * read_file, list_directory, glob and grep_search stay out of the
        credential folders, and a search may not start above one nor spell a
        hidden name with wildcards in its file pattern (under the names
        Gemini CLI's source gives, dir_path and include_pattern, and under
        path and include, which 0.11 read);
      * write_file and replace are refused for agent settings, hooks and
        instruction files, the home folders of agents' settings, the code
        agent-sentinel runs from and the credential folders;
      * web_fetch never names this machine or the local network in its prompt.

    MCP tools have no rule and get the default; a rule for one is written
    mcp__<server>__<tool>. The task tracker's tools have none either.
    """
    policy = _baseline()
    tools = policy["tools"]
    tools[GEMINI_SHELL_TOOL] = {
        "action": "allow", "labels": ["private"],
        "deny_args": [{"arg": "command", "pattern": CONTROL_SETTING_PATTERN}],
        "command": {"shell": "bash", "deny_classes": list(COMMAND_CLASSES_ASKED), "unreadable": "block",
                    "labels_by_class": copy.deepcopy(COMMAND_LABELS)},
    }
    for name, argument in GEMINI_READ_TOOLS.items():
        tools[name] = {"action": "allow", "labels": ["private"],
                       "deny_args": [{"arg": argument, "type": "path", "roots": list(SECRET_ROOTS)}]}
    # A listing shows what a folder holds: not the folder an agent keeps its sign-in in (0.13).
    tools["list_directory"]["deny_args"].append({"arg": "dir_path", "pattern": SIGN_IN_FOLDER_PATTERN})
    for name, (folders, files) in GEMINI_SEARCH_TOOLS.items():
        # The 0.11 pair first, in its positions; then the other names of the folder and of the file pattern.
        folder_entries = [{"arg": each, "type": "path", "roots": list(SECRET_ROOTS), "or_above": True}
                          for each in folders]
        file_entries = [{"arg": each, "pattern": HIDDEN_GLOB_PATTERN} for each in files]
        # Last, so that the entries before them keep their positions (0.13): a search given the folder an agent
        # keeps its sign-in in, or a file pattern that reaches into it, reads the token files a read is refused.
        sign_in_entries = [{"arg": each, "pattern": SIGN_IN_FOLDER_PATTERN} for each in (*folders, *files)]
        tools[name] = {"action": "allow", "labels": ["private"],
                       "deny_args": [folder_entries[0], file_entries[0], *folder_entries[1:], *file_entries[1:],
                                     *sign_in_entries]}
    # Its arguments are not on the pages read: every one is held to the hidden-name pattern, and the baseline's
    # text patterns keep credential files out by text alone. Since 0.13 every one is held to the sign-in
    # folders too: "~/.gemini/*.json" names no token file and reads them all.
    tools["read_many_files"] = {"action": "allow", "labels": ["private"],
                                "deny_args": [{"arg": "*", "pattern": HIDDEN_GLOB_PATTERN},
                                              {"arg": "*", "pattern": SIGN_IN_FOLDER_PATTERN}]}
    # Last (0.14): no roundabout path through a credential folder, the sign-in folders among them
    # ("~/.gemini/tmp/..", "~/.gemini/./*.json"), which neither the preset nor the pattern above sees through.
    _protect_reads(tools, {**{name: (argument,) for name, argument in GEMINI_READ_TOOLS.items()},
                           **{name: (*folders, *files) for name, (folders, files) in GEMINI_SEARCH_TOOLS.items()},
                           "read_many_files": ("*",)})
    # `path` too, the name other write tools give the file (control_plane.WRITE_CALLS): a call that names its
    # file so is held to the same folders, and doctor finds no write of a client's settings these rules allow.
    for name, argument in GEMINI_WRITE_TOOLS.items():
        arguments = tuple(dict.fromkeys((argument, "path")))
        tools[name] = {"action": "allow", "labels": [],
                       "deny_args": [*({"arg": each, "type": "path", "roots": list(SECRET_ROOTS)} for each in arguments),
                                     *write_protection(arguments, "block")]}
    tools["web_fetch"] = {"action": "allow", "labels": ["untrusted", "sink"],
                          "deny_args": [{"arg": "*", "pattern": LOCAL_URL_IN_TEXT}]}
    # A search query, a resource URI and a server name all leave the machine.
    for name in ("google_web_search", "list_mcp_resources", "read_mcp_resource"):
        tools[name] = {"action": "allow", "labels": ["untrusted", "sink"]}
    tools.update(_rules(GEMINI_PLAIN_TOOLS, {"action": "allow", "labels": []}))
    # The plan's file name: Gemini CLI resolves it in its plans folder, through a check this release did not read.
    tools["exit_plan_mode"]["deny_args"] = [{"arg": "plan_filename", "type": "path", "roots": list(SECRET_ROOTS)}]
    tools.update(_rules(GEMINI_LOCAL_TEXT_TOOLS, {"action": "allow", "labels": ["private"]}))
    # A result that reads like instructions reaches the model with a notice to treat it as data (AfterTool
    # additionalContext). One that holds a secret is refused: Gemini CLI takes no redacted copy from a hook.
    policy["injection"]["warn_severity"] = "medium"
    policy["secrets"]["in_results"] = "block"
    policy["flows"] = [{"after": ["untrusted", "private"], "then": "sink", "action": "block"}]
    return policy


TEMPLATES["gemini"] = Template(
    "gemini",
    "For the Gemini CLI hooks (experimental, written from the documentation and not run against Gemini CLI): "
    "Gemini CLI's own tools. Shell commands are judged as in codex, reads and searches stay out of credential "
    "folders, writes are refused for agent settings, hooks and instruction files and the code agent-sentinel runs "
    "from, and web_fetch never reaches the local network. Gemini CLI cannot ask from a hook, so what claude-code "
    "asks about is refused here. MCP tools get the default until you add rules for them.",
    _gemini(),
    (
        "Validate it: agent-sentinel validate {policy}",
        "Install the hooks: agent-sentinel hook install gemini --policy {policy}",
    ),
)


# Qwen Code's own tools, as packages/core/src/tools/tool-names.ts (ToolNames) lists them at commit dc0f330 of
# QwenLM/qwen-code, read on the day below; a test holds the qwen template to the table. To update: read that
# list, add every name here, and the test says which need a decision. An MCP tool is judged as
# mcp__<server>__<tool>, as Qwen Code names it (qwen_hooks.py).
QWEN_TOOL_TABLE_DATE = "2026-12-07"
QWEN_DOCUMENTED_TOOLS = (
    "exec", "edit", "write_file", "read_file", "zoom_image", "grep_search", "glob", "run_shell_command", "todo_write",
    "save_memory", "manage_memory", "search_memory", "agent", "skill", "exit_plan_mode", "enter_plan_mode",
    "web_fetch", "web_search", "image_gen", "list_directory", "lsp", "ask_user_question", "cron_create", "cron_list",
    "cron_delete", "autofix_pr", "loop_wakeup", "create_sub_session", "list_agents", "task_stop", "task_create",
    "task_update", "task_list", "team_create", "team_delete", "team_plan_approval", "request_shutdown",
    "send_message", "structured_output", "monitor", "notebook_edit", "tool_call", "tool_search", "read_mcp_resource",
    "advisor", "enter_worktree", "exit_worktree", "workflow", "artifact", "record_artifact", "record_source",
    "report_findings", "get_goal", "update_goal", "omni_downsample_image", "omni_downscale_video",
    "omni_downsample_audio", "omni_extract_keyframes", "omni_extract_audio", "omni_clip_video", "omni_convert_image",
    "omni_transcribe_audio", "omni_clip_image", "omni_clip_audio", "omni_caption_image", "omni_caption_audio",
    "omni_ocr_image", "omni_understand_video_segments", "omni_recall_media_memory", "propose_goal", "display_image",
)
QWEN_SHELL_TOOL = "run_shell_command"
# The arguments of the tools the qwen template reads by name, from the shell tool's schema (shell.ts) and the
# tools pages (docs/developers/tools/file-system.md and web-fetch.md) at the same commit. A test holds the
# template to this table: each argument is read by name by a rule of its tool (or by one for every argument),
# or read by the adapter, or is in QWEN_HARMLESS_ARGUMENTS with the reason. (The write tools' rules read every
# argument for the settings that steer an agent, so all their arguments count as read.)
QWEN_TOOL_ARGUMENTS: dict[str, tuple[str, ...]] = {
    "run_shell_command": ("command", "is_background", "timeout", "description", "directory"),
    "read_file": ("file_path", "offset", "limit", "pages"),
    "list_directory": ("path", "ignore", "respect_git_ignore"),
    "glob": ("pattern", "path"),
    "grep_search": ("pattern", "path", "glob", "limit"),
    "write_file": ("file_path", "content"),
    "edit": ("file_path", "old_string", "new_string", "replace_all"),
    "notebook_edit": ("notebook_path", "cell_id", "new_source", "cell_type", "edit_mode"),
    "web_fetch": ("url", "prompt", "format"),
}
QWEN_HARMLESS_ARGUMENTS: dict[str, str] = {
    "is_background": "a switch", "timeout": "how long the tool waits", "description": "text shown to the person",
    "offset": "a number", "limit": "a number", "pages": "a page range",
    "ignore": "names left out of the listing",
    "respect_git_ignore": "a switch; what the listing shows stays inside the folder it may list",
    "pattern": "of grep_search: the text looked for, a regular expression; what it finds is scanned",
    "prompt": "of web_fetch: what to take from the page, given to the model", "format": "the Accept header",
}
QWEN_READ_TOOLS: dict[str, str] = {"read_file": "file_path", "list_directory": "path"}
# (folder, file pattern) of a search.
QWEN_SEARCH_TOOLS: dict[str, tuple[str, str]] = {"glob": ("path", "pattern"), "grep_search": ("path", "glob")}
QWEN_WRITE_TOOLS: dict[str, str] = {"write_file": "file_path", "edit": "file_path", "notebook_edit": "notebook_path"}
# Tools that neither read nor send anything the flow rules care about: the to-do list, questions to the person,
# plan mode, a subagent (whose own calls come to the hook with its agent_id).
QWEN_PLAIN_TOOLS = ("todo_write", "ask_user_question", "enter_plan_mode", "exit_plan_mode", "agent")
# Tools that bring text this machine holds into the conversation: a skill's instructions, a tool's definition.
QWEN_LOCAL_TEXT_TOOLS = ("skill", "tool_search")
# What the template has no rule for, so the policy's default refuses it. Their inputs were not read, or what
# they do depends on how they are used: "exec" runs a script whose own tool calls come to the hook one by one
# (Code Mode); "tool_call" calls another tool by name; the memory tools write QWEN.md files the agent reads as
# instructions; the others schedule, start or steer more work, or reach other services.
QWEN_TOOLS_WITHOUT_A_RULE = tuple(name for name in QWEN_DOCUMENTED_TOOLS if name not in (
    QWEN_SHELL_TOOL, *QWEN_READ_TOOLS, *QWEN_SEARCH_TOOLS, *QWEN_WRITE_TOOLS, *QWEN_PLAIN_TOOLS,
    *QWEN_LOCAL_TEXT_TOOLS, "web_fetch", "web_search", "read_mcp_resource"))


def _qwen() -> dict[str, Any]:
    """A policy for the Qwen Code hooks (`hook install qwen`, experimental), with Qwen Code's own tool names.

    A hook's "ask" becomes a deny wherever Qwen Code cannot prompt, and the
    hook cannot tell where it runs, so this template asks about nothing, as
    the gemini template does. The rules read the file a call names:

      * run_shell_command is judged as Codex's Bash, by the readers of every
        shell Qwen Code may run it with;
      * read_file, list_directory, glob and grep_search stay out of the
        credential folders, and a search may not start above one nor spell a
        hidden name with wildcards in its file pattern;
      * write_file, edit and notebook_edit are refused for agent settings,
        hooks and instruction files, the home folders of agents' settings,
        the code agent-sentinel runs from and the credential folders;
      * web_fetch never reaches this machine or the local network.

    MCP tools have no rule and get the default; a rule for one is written
    mcp__<server>__<tool>.
    """
    policy = _baseline()
    tools = policy["tools"]
    tools[QWEN_SHELL_TOOL] = {
        "action": "allow", "labels": ["private"],
        "deny_args": [{"arg": "command", "pattern": CONTROL_SETTING_PATTERN}],
        "command": {"shell": "bash", "deny_classes": list(COMMAND_CLASSES_ASKED), "unreadable": "block",
                    "labels_by_class": copy.deepcopy(COMMAND_LABELS)},
    }
    for name, argument in QWEN_READ_TOOLS.items():
        tools[name] = {"action": "allow", "labels": ["private"],
                       "deny_args": [{"arg": argument, "type": "path", "roots": list(SECRET_ROOTS)}]}
    # A listing shows what a folder holds: not the folder an agent keeps its sign-in in (0.13).
    tools["list_directory"]["deny_args"].append({"arg": "path", "pattern": SIGN_IN_FOLDER_PATTERN})
    for name, (folder, files) in QWEN_SEARCH_TOOLS.items():
        # The last two came with 0.13, after the entries a 0.12 rule id names: a search given the folder an
        # agent keeps its sign-in in, or a file pattern that reaches into it, reads the token files.
        tools[name] = {"action": "allow", "labels": ["private"],
                       "deny_args": [{"arg": folder, "type": "path", "roots": list(SECRET_ROOTS), "or_above": True},
                                     {"arg": files, "pattern": HIDDEN_GLOB_PATTERN},
                                     {"arg": folder, "pattern": SIGN_IN_FOLDER_PATTERN},
                                     {"arg": files, "pattern": SIGN_IN_FOLDER_PATTERN}]}
    # Last (0.14): no roundabout path through a credential folder, the sign-in folders among them.
    _protect_reads(tools, {**{name: (argument,) for name, argument in QWEN_READ_TOOLS.items()},
                           **{name: (folder, files) for name, (folder, files) in QWEN_SEARCH_TOOLS.items()}})
    # `path` too, the name other write tools give the file (control_plane.WRITE_CALLS).
    for name, argument in QWEN_WRITE_TOOLS.items():
        arguments = (argument, "path")
        secrets = [{"arg": each, "type": "path", "roots": list(SECRET_ROOTS)} for each in arguments]
        tools[name] = {"action": "allow", "labels": [], "deny_args": [*secrets, *write_protection(arguments, "block")]}
    tools["web_fetch"] = {"action": "allow", "labels": ["untrusted", "sink"], "deny_args": fetch_denies()}
    # A search query and a resource URI leave the machine.
    for name in ("web_search", "read_mcp_resource"):
        tools[name] = {"action": "allow", "labels": ["untrusted", "sink"]}
    tools.update(_rules(QWEN_PLAIN_TOOLS, {"action": "allow", "labels": []}))
    tools.update(_rules(QWEN_LOCAL_TEXT_TOOLS, {"action": "allow", "labels": ["private"]}))
    # A result that reads like instructions reaches the model with a notice to treat it as data (PostToolUse
    # additionalContext). One that holds a secret is refused: Qwen Code takes no redacted copy from a hook.
    policy["injection"]["warn_severity"] = "medium"
    policy["secrets"]["in_results"] = "block"
    policy["flows"] = [{"after": ["untrusted", "private"], "then": "sink", "action": "block"}]
    return policy


TEMPLATES["qwen"] = Template(
    "qwen",
    "For the Qwen Code hooks (experimental, written from Qwen Code's source and not run against Qwen Code): Qwen "
    "Code's own tools. Shell commands are judged as in codex, reads and searches stay out of credential folders, "
    "writes are refused for agent settings, hooks and instruction files and the code agent-sentinel runs from, and "
    "web_fetch never reaches the local network. A hook's \"ask\" is a deny wherever Qwen Code cannot prompt, so "
    "what claude-code asks about is refused here. MCP tools get the default until you add rules for them.",
    _qwen(),
    (
        "Validate it: agent-sentinel validate {policy}",
        "Install the hooks: agent-sentinel hook install qwen --policy {policy}",
    ),
)


def template(name: str, roots: tuple[str, ...] = ()) -> dict[str, Any]:
    """A fresh copy of the named template's policy. KeyError for an unknown name.

    `roots` (strict only) replaces the placeholder folder in every "roots".
    The loader checks them when the policy is loaded, like any root.
    """
    if roots:
        if name != "strict":
            raise ValueError("only the strict template has folders to set")
        return _strict(roots)
    return copy.deepcopy(TEMPLATES[name].policy)
