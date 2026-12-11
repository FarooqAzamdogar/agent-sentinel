"""Policy packs: ready tool rules for common MCP servers, which `init --template NAME --pack NAME` adds.

A template names the tools of the reference servers only. A pack names the
tools of one other server, as that server's own page lists them, and gives
each one of three answers:

  * allowed: it reads. The rule says "allow", with the flow labels of what it
    reads;
  * asked: it writes, posts or acts for the user. The rule says "ask" and is
    labelled a sink. The readonly template leaves these out;
  * refused: it deletes, runs code, reads credentials or changes what
    protects a repository. The pack writes NO rule for it, so the policy's
    default refuses it, as it refuses a tool that a later version of the
    server adds.

Every pack records where its tool list was read (`source`, with the version
in the address), the version and the day. Nothing here was run against a
server: a pack is written from the server's documentation or source code
(`checked` says which), and it goes stale when the server renames a tool. A
stale pack refuses the new name; it never allows more. `agent-sentinel
inspect --policy FILE -- <server command>` shows what the policy does with
the tools a server really lists.

The rules are Python constants, like the templates, and
tests/test_packs.py holds each pack to the recorded list in
tests/pack_tool_lists/NAME.json: every tool of the list is in exactly one of
the three groups, and every argument a rule names is one the list gives that
tool.

To update a pack: read the server's page for the new version, write the new
list into tests/pack_tool_lists/NAME.json with its address, version and day,
give the pack the same three, and let the test say which tools need a
decision. Decide each from what the page says the tool does, never from its
name alone. Then update the pack's row in the README.

A rule names a tool, not a server. Two packs never name the same tool (a
test checks it), but a policy with a pack allows a tool of that name from
whatever server the proxy stands in front of: use one policy per server
where that matters, and `--pins`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from . import templates
from .textutil import printable

# The templates a pack can be added to: the proxy templates that have tool rules. Not monitor, which has
# none on purpose, and not the hook templates: in a hook, an MCP tool is named mcp__SERVER__TOOL, and the
# server's name is whatever the user's configuration calls it.
TEMPLATES_WITH_PACKS = ("starter", "strict", "readonly")

FROM_DOCUMENTATION = "written from the server's documentation, not run against it"
FROM_SOURCE = "written from the server's source code, not run against it"

# What a rule adds for one argument of a tool (Pack.argument_checks), by name:
#   url           the address a browser is sent to: never this machine, the local network or a cloud
#                 metadata service (templates.fetch_denies, as for the reference fetch tool);
#   saved_file    a file name a reading tool saves its result under. With it the tool writes a file, so a
#                 person is asked, and an agent's settings and instruction files, the home folders of
#                 agents' settings and the code agent-sentinel runs from are refused whatever the answer
#                 would be: a page saved as CLAUDE.md is a page that instructs the next session;
#   one_statement SQL that a server runs inside a read-only transaction: text after a ";" is refused,
#                 because a second statement can end that transaction and write. A ";" inside a quoted
#                 text is refused with it; the pattern does not read SQL.
#   sql_side_effects  PostgreSQL that leaves the database (since 0.42): a statement that runs a program,
#                 loads a library, ends the transaction or sends a notice (COPY, DO, CALL, LOAD, NOTIFY,
#                 COMMIT), and a call of a function that reads the server's files, opens a connection to
#                 another host, signals other sessions or runs SQL text (SQL_SIDE_EFFECT_FUNCTIONS). Text
#                 inside quotes, dollar quotes and comments is passed over, read both as a server with
#                 standard_conforming_strings on and off reads it (SQL_SIDE_EFFECT_PATTERN).
ARGUMENT_CHECKS = ("url", "saved_file", "one_statement", "sql_side_effects")
# One statement, with nothing but white space after its ";". Each ";" is tried once and the white space
# after it read once, so a long value costs its length.
SECOND_STATEMENT_PATTERN = r";\s*\S"

# The pieces PostgreSQL's lexer splits a statement into, each written so that a text splits into them in one
# way only: the pattern then tries each piece once, and a long value costs its length. A piece the lexer
# would end later (a nested comment) ends sooner here, so more of the text is read as code, never less.
_SQL_LINE_COMMENT = r"--[^\n\r]*(?![^\n\r])"  # PostgreSQL ends one at a carriage return too
_SQL_BLOCK_COMMENT = r"/\*(?:(?!\*/)[\s\S])*\*/"
_SQL_IDENTIFIER = r'"(?:[^"]|"")*"(?!")'
_SQL_DOLLAR_QUOTE = r"\$((?:[^\W\d]\w*)?)\$(?:(?!\$\1\$)[\s\S])*\$\1\$"
_SQL_PARAMETER = r"\$\d+(?!\d)"
_SQL_DOLLAR = r"\$(?!\d)(?!(?:[^\W\d]\w*)?\$)"
_SQL_WORD = r"\w[\w$]*(?![\w$])"  # a name or a keyword, $ included, read whole
_SQL_STANDARD_TEXT = r"'(?:[^']|'')*'(?!')"
_SQL_ESCAPED_TEXT = r"'(?:[^'\\]|\\[\s\S]|'')*'(?!')"
_SQL_OTHER = r"[^\w'\"$/-]|-(?!-)|/(?!\*)"
# Statements that leave the read-only transaction's bounds, at the start of the text.
SQL_SIDE_EFFECT_STATEMENTS = ("copy", "do", "call", "load", "notify", "commit", "end", "abort")
# Functions that read the server's files, connect elsewhere, signal other sessions, or run SQL given as text
# (which a quote would hide). "u&" starts a name written with escapes, which could spell any of them.
SQL_SIDE_EFFECT_FUNCTIONS = (
    r"dblink\w*", "pg_read_file", "pg_read_binary_file", r"pg_ls_\w+", "pg_stat_file", r"pg_file_\w+",
    "lo_import", "lo_export", "pg_notify", "pg_terminate_backend", "pg_cancel_backend", "pg_reload_conf",
    "pg_rotate_logfile", "pg_promote", r"http(?:_(?:get|post|put|patch|delete|head|request|set_curlopt))?",
    r"query_to_xml\w*", "ts_stat", "ts_rewrite",
)


def _sql_side_effect_pattern() -> str:
    found = r'(?:"?(?:' + "|".join(SQL_SIDE_EFFECT_FUNCTIONS) + r')(?![\w$])|u&")'
    shared = (_SQL_LINE_COMMENT, _SQL_BLOCK_COMMENT, _SQL_IDENTIFIER, _SQL_DOLLAR_QUOTE, _SQL_PARAMETER, _SQL_DOLLAR)
    # standard_conforming_strings on: a backslash escapes only in E'...'; off: in every quoted text.
    standard = "|".join((*shared, r"[eE]" + _SQL_ESCAPED_TEXT, r"(?![eE]')" + _SQL_WORD, _SQL_STANDARD_TEXT,
                         _SQL_OTHER))
    escaped = "|".join((*shared, _SQL_WORD, _SQL_ESCAPED_TEXT, _SQL_OTHER))
    start = (r"\A(?:\s|\(|" + _SQL_LINE_COMMENT + "|" + _SQL_BLOCK_COMMENT + r')*"?(?:'
             + "|".join(SQL_SIDE_EFFECT_STATEMENTS) + r")(?![\w$])")
    return "(?i)" + "|".join((start, r"\A(?:" + standard + ")*?" + found, r"\A(?:" + escaped + ")*?" + found))


SQL_SIDE_EFFECT_PATTERN = _sql_side_effect_pattern()
# Any value at all, for an argument whose presence alone is the thing to ask about.
ANY_VALUE_PATTERN = r"[\s\S]"


class PackError(ValueError):
    """A pack that cannot be added: unknown, not for this template, or naming a tool the policy already has."""


@dataclass(frozen=True)
class Pack:
    """The rules for one server's tools, and where the tool names come from.

    name                the word given to --pack
    server              the server, in words, with its repository or package
    source              the page the tool list was read from, with the version in the address
    version             the version or commit of that page
    read_on             the day it was read (YYYY-MM-DD)
    checked             FROM_DOCUMENTATION or FROM_SOURCE
    templates           the templates the pack goes with
    why_not_the_others  for a pack that does not go with every template: the reason, said to the user
    allowed             tools that read: "allow" with allowed_labels
    asked               tools that write or send: "ask" with asked_labels (no rule in the readonly template)
    refused             tools of the recorded list that get no rule, so that the default refuses them
    argument_checks     tool -> ((check, argument), ...): see ARGUMENT_CHECKS
    allowed_though_not_read_only
                        where the server itself says which tools are read-only: the allowed tools it does
                        not call so (the comment beside each pack says why they are allowed)
    limit               one sentence the user must know before relying on the pack
    """

    name: str
    server: str
    source: str
    version: str
    read_on: str
    checked: str
    allowed: tuple[str, ...]
    allowed_labels: tuple[str, ...]
    limit: str
    asked: tuple[str, ...] = ()
    asked_labels: tuple[str, ...] = ("sink",)
    refused: tuple[str, ...] = ()
    templates: tuple[str, ...] = TEMPLATES_WITH_PACKS
    why_not_the_others: str = ""
    argument_checks: dict[str, tuple[tuple[str, str], ...]] = field(default_factory=dict)
    allowed_though_not_read_only: tuple[str, ...] = ()


_ARCHIVED = ("https://github.com/modelcontextprotocol/servers-archived/blob/"
             "9be4674d1ddf8c469e6461a27a337eeb65f76c2e/src/")
_ARCHIVED_VERSION = "0.6.2 (commit 9be4674)"
_STARTER_ONLY = (
    "every tool it allows sends a request that the agent words (an address, a search), so the strict "
    "template's flow rule would refuse it after its own first result, and the readonly template allows "
    "nothing that sends"
)

# GitHub's server. What a read returns is labelled both "untrusted" and "private": an issue, a comment,
# a pull request or a file is text that someone else may have written, and the tool cannot say whether
# the repository it came from is private. The published attack on this server used exactly that pair: an
# issue in a public repository told the agent to copy a private repository into a public pull request.
# So with the starter template, one read is enough for every write to be refused (flows[0]).
# Refused: the tools that delete (a file, a repository), the three that read or settle secret-scanning
# alerts (an alert holds the secret that was found), and the two that write what protects a repository
# (rulesets, custom properties).
_GITHUB = Pack(
    name="github",
    server="GitHub's MCP server (github/github-mcp-server)",
    source="https://github.com/github/github-mcp-server/blob/v2.3.0/README.md",
    version="v2.3.0",
    read_on="2026-12-03",
    checked=FROM_DOCUMENTATION,
    allowed=(
        "actions_get", "actions_list", "get_job_logs", "get_code_quality_finding", "get_code_scanning_alert",
        "list_code_scanning_alerts", "get_me", "get_team_members", "get_teams", "ui_get", "get_dependabot_alert",
        "list_dependabot_alerts", "get_discussion", "get_discussion_comments", "list_discussion_categories",
        "list_discussions", "get_gist", "list_gists", "get_repository_tree", "custom_properties_read",
        "repository_ruleset_read", "get_label", "issue_read", "list_issue_fields", "list_issue_types", "list_issues",
        "search_issues", "list_label", "get_notification_details", "list_notifications", "search_orgs",
        "projects_get", "projects_list", "list_pull_requests", "pull_request_read", "search_pull_requests",
        "get_commit", "get_file_contents", "get_latest_release", "get_release_by_tag", "get_tag", "list_branches",
        "list_commits", "list_releases", "list_repository_collaborators", "list_tags", "search_code",
        "search_commits", "search_repositories", "get_global_security_advisory", "list_global_security_advisories",
        "list_org_repository_security_advisories", "list_repository_security_advisories",
        "list_starred_repositories", "search_users",
    ),
    allowed_labels=("untrusted", "private"),
    asked=(
        "actions_run_trigger", "update_code_scanning_alert", "assign_copilot_to_issue", "request_copilot_review",
        "assign_copilot_to_issue_with_intent", "update_dependabot_alert", "discussion_comment_write", "create_gist",
        "update_gist", "add_issue_comment", "issue_write", "sub_issue_write", "update_issue_comment", "label_write",
        "dismiss_notification", "manage_notification_subscription", "manage_repository_notification_subscription",
        "mark_all_notifications_read", "projects_write", "add_comment_to_pending_review",
        "add_reply_to_pull_request_comment", "create_pull_request", "merge_pull_request",
        "pull_request_review_write", "update_pull_request", "update_pull_request_branch", "create_branch",
        "create_or_update_file", "create_repository", "fork_repository", "push_files", "star_repository",
        "unstar_repository",
    ),
    refused=(
        "delete_file", "delete_repository", "get_secret_scanning_alert", "list_secret_scanning_alerts",
        "update_secret_scanning_alert", "create_repository_ruleset", "custom_properties_write",
    ),
    limit=(
        "Every read counts as both untrusted and private, so with the starter template the write tools are "
        "refused after the first read; the server's own toolsets and --read-only decide which tools it lists at all."
    ),
)

# Playwright MCP. Only the tools it lists without an opt-in capability ("Core automation" and "Tab
# management"); everything behind --caps (cookies and storage, which are credentials; network routes;
# devtools; coordinates; PDF; test assertions; configuration) is refused, and so are the tools that run
# code in the page (browser_evaluate, browser_run_code_unsafe) or hand local files to it
# (browser_file_upload, browser_drop).
# Every tool is labelled "untrusted" and "sink": what comes back is a web page, and a browser sends
# requests whatever it is asked to do. NOT "private", although the default profile is kept on disk and
# may be signed in somewhere: with that label the browser would be refused after its first page.
# Allowed although the server does not call them read-only: going to an address or a tab (checked like a
# fetch), going back, waiting, hovering, resizing, media emulation and closing, none of which carries
# text of the agent's to a page. Clicking, typing, keys, forms, options, dragging and dialogs do, or act
# for the user on the site: a person is asked.
_PLAYWRIGHT_SAVE = (("saved_file", "filename"),)
_PLAYWRIGHT = Pack(
    name="playwright",
    server="Playwright MCP (microsoft/playwright-mcp)",
    source="https://github.com/microsoft/playwright-mcp/blob/v0.0.86/README.md",
    version="v0.0.86",
    read_on="2026-12-03",
    checked=FROM_DOCUMENTATION,
    templates=("starter",),
    why_not_the_others=_STARTER_ONLY,
    allowed=(
        "browser_navigate", "browser_navigate_back", "browser_tabs", "browser_snapshot", "browser_find",
        "browser_take_screenshot", "browser_console_messages", "browser_network_requests",
        "browser_network_request", "browser_wait_for", "browser_hover", "browser_resize", "browser_emulate_media",
        "browser_close",
    ),
    allowed_labels=("untrusted", "sink"),
    allowed_though_not_read_only=(
        "browser_navigate", "browser_navigate_back", "browser_tabs", "browser_wait_for", "browser_hover",
        "browser_resize", "browser_emulate_media", "browser_close",
    ),
    asked=(
        "browser_click", "browser_type", "browser_press_key", "browser_fill_form", "browser_select_option",
        "browser_drag", "browser_handle_dialog",
    ),
    asked_labels=("untrusted", "sink"),
    refused=(
        "browser_evaluate", "browser_run_code_unsafe", "browser_file_upload", "browser_drop",
        "browser_get_config", "browser_network_state_set", "browser_route", "browser_route_list", "browser_unroute",
        "browser_cookie_clear", "browser_cookie_delete", "browser_cookie_get", "browser_cookie_list",
        "browser_cookie_set", "browser_localstorage_clear", "browser_localstorage_delete",
        "browser_localstorage_get", "browser_localstorage_list", "browser_localstorage_set",
        "browser_sessionstorage_clear", "browser_sessionstorage_delete", "browser_sessionstorage_get",
        "browser_sessionstorage_list", "browser_sessionstorage_set", "browser_set_storage_state",
        "browser_storage_state", "browser_annotate", "browser_hide_highlight", "browser_highlight", "browser_resume",
        "browser_start_recording", "browser_start_tracing", "browser_start_video", "browser_stop_recording",
        "browser_stop_tracing", "browser_stop_video", "browser_video_chapter", "browser_video_hide_actions",
        "browser_video_show_actions", "browser_mouse_click_xy", "browser_mouse_down", "browser_mouse_drag_xy",
        "browser_mouse_move_xy", "browser_mouse_up", "browser_mouse_wheel", "browser_pdf_save",
        "browser_generate_locator", "browser_verify_element_visible", "browser_verify_list_visible",
        "browser_verify_text_visible", "browser_verify_value",
    ),
    argument_checks={
        "browser_navigate": (("url", "url"),),
        "browser_tabs": (("url", "url"),),
        "browser_snapshot": _PLAYWRIGHT_SAVE,
        "browser_find": _PLAYWRIGHT_SAVE,
        "browser_take_screenshot": _PLAYWRIGHT_SAVE,
        "browser_console_messages": _PLAYWRIGHT_SAVE,
        "browser_network_requests": _PLAYWRIGHT_SAVE,
        "browser_network_request": _PLAYWRIGHT_SAVE,
    },
    limit=(
        "Only the address the agent names is checked: a page can redirect, and a click can lead, to the local "
        "network. A profile that is signed in anywhere makes pages private, which the pack does not label; run "
        "the server with --isolated, or add \"private\" to its labels."
    ),
)

# Context7. Both tools send the agent's words to the Context7 service and bring back documentation that
# anyone can have submitted: "untrusted" and "sink", as the hook templates label a web search.
_CONTEXT7 = Pack(
    name="context7",
    server="Context7 (upstash/context7, @upstash/context7-mcp)",
    source="https://github.com/upstash/context7/blob/%40upstash/context7-mcp%404.9.2/README.md",
    version="@upstash/context7-mcp@4.9.2",
    read_on="2026-12-03",
    checked=FROM_DOCUMENTATION,
    templates=("starter",),
    why_not_the_others=_STARTER_ONLY,
    allowed=("resolve-library-id", "query-docs"),
    allowed_labels=("untrusted", "sink"),
    limit="The documentation it returns is written by third parties; it is scanned like any result, and no more.",
)

# The archived reference servers. Their tool lists no longer change, and they get no fixes either.
# PostgreSQL: one tool, which runs the query inside "BEGIN TRANSACTION READ ONLY". The query text is sent
# as it is, so a second statement can end that transaction: the rule refuses text after a ";".
# One statement is still whatever the database user may do. Read-only is no promise that nothing leaves:
# COPY (SELECT ...) TO PROGRAM runs a program, dblink() and postgres_fdw open a connection to another
# host, pg_read_file() reads the server's files, and a lone COMMIT ends the read-only transaction. Since
# 0.42 a second rule refuses those it knows by name (sql_side_effects), outside quotes and comments. A
# function of the database that it does not know can still send, so the tool is still labelled "sink" as
# well as "private", as the packs label every allowed tool that can send (the browser, Context7): the
# template's flow rule then refuses it once the session holds what that rule names. A pack with such a
# tool goes only with a template that has a flow rule, so not with readonly, which allows nothing that
# sends and has no flow rule to hold one.
_POSTGRES = Pack(
    name="postgres",
    server="the archived reference PostgreSQL server (@modelcontextprotocol/server-postgres)",
    source=_ARCHIVED + "postgres/index.ts",
    version=_ARCHIVED_VERSION,
    read_on="2026-12-03",
    checked=FROM_SOURCE,
    templates=("starter", "strict"),
    why_not_the_others=(
        "its one tool runs whatever statement the database user may run, and one statement can send or run a "
        "program (COPY ... TO PROGRAM, dblink); the readonly template allows nothing that sends, and has no flow "
        "rule to hold a tool that can"
    ),
    allowed=("query",),
    allowed_labels=("private", "sink"),
    argument_checks={"query": (("one_statement", "sql"), ("sql_side_effects", "sql"))},
    limit=(
        "One statement goes through, and it is refused when it runs a program, ends the transaction or calls a "
        "function that reads the server's files or connects elsewhere by a name the rule knows (COPY, DO, "
        "dblink, pg_read_file, http_get ...). A function of the database it does not know, such as one "
        "written in it, can still send or run a program if the database user may, so connect as a user that "
        "can only read the tables the agent needs. The tool counts as a sink for that reason: the template's "
        "flow rule refuses it once the session has read what that rule names. Rows that other people wrote "
        "are not counted as untrusted."
    ),
)

# SQLite: read_query takes only text that begins with SELECT (the server checks it), and Python's sqlite3
# runs one statement per call. write_query, create_table and append_insight change the database or the memo.
_SQLITE = Pack(
    name="sqlite",
    server="the archived reference SQLite server (mcp-server-sqlite)",
    source=_ARCHIVED + "sqlite/src/mcp_server_sqlite/server.py",
    version=_ARCHIVED_VERSION,
    read_on="2026-12-03",
    checked=FROM_SOURCE,
    allowed=("read_query", "list_tables", "describe_table"),
    allowed_labels=("private",),
    asked=("write_query", "create_table", "append_insight"),
    limit="Rows that other people wrote are not counted as untrusted; add \"untrusted\" to the read tools if they are.",
)

# Slack: messages are written by other people, in a workspace that is private.
_SLACK = Pack(
    name="slack",
    server="the archived reference Slack server (@modelcontextprotocol/server-slack)",
    source=_ARCHIVED + "slack/index.ts",
    version=_ARCHIVED_VERSION,
    read_on="2026-12-03",
    checked=FROM_SOURCE,
    allowed=("slack_list_channels", "slack_get_channel_history", "slack_get_thread_replies", "slack_get_users",
             "slack_get_user_profile"),
    allowed_labels=("untrusted", "private"),
    asked=("slack_post_message", "slack_reply_to_thread", "slack_add_reaction"),
    limit=(
        "Every read counts as both untrusted and private, so with the starter template nothing is posted after "
        "the first read. Slack's own hosted server names its tools differently and has no pack."
    ),
)

PACKS: dict[str, Pack] = {
    pack.name: pack for pack in (_GITHUB, _PLAYWRIGHT, _CONTEXT7, _POSTGRES, _SQLITE, _SLACK)
}


def _checks(pack: Pack, tool: str) -> list[dict[str, Any]]:
    """The deny_args of one tool, in an order that never changes: a rule id names the position."""
    entries: list[dict[str, Any]] = []
    for check, argument in pack.argument_checks.get(tool, ()):
        if check == "url":
            entries.extend({**entry, "arg": argument} for entry in templates.fetch_denies())
        elif check == "saved_file":
            entries.append({"arg": argument, "pattern": templates.AGENT_CONFIG_PATTERN})
            entries.append({"arg": argument, "type": "path", "roots": list(templates.HOME_CONFIG_ROOTS)})
            entries.append({"arg": argument, "pattern": templates.OWN_INSTALL_PATTERN})
            entries.append({"arg": argument, "pattern": ANY_VALUE_PATTERN, "action": "ask"})
        elif check == "one_statement":
            entries.append({"arg": argument, "pattern": SECOND_STATEMENT_PATTERN})
        elif check == "sql_side_effects":
            entries.append({"arg": argument, "pattern": SQL_SIDE_EFFECT_PATTERN})
        else:
            raise ValueError(f"unknown argument check {check!r}")
    return entries


def rules(pack: Pack, template: str) -> dict[str, Any]:
    """The tool rules `pack` adds to `template`, by tool name, in the pack's own order.

    The tools and the positions of their deny_args are the same for every
    template the pack goes with, so a rule id means the same rule in each.
    """
    if template not in pack.templates:
        raise PackError(_not_with(pack, template))
    found: dict[str, Any] = {}
    # The readonly template has no flow rules, and its own rules carry no labels: with labels and no flow
    # rule, the loader would warn that nothing stops what the labels describe.
    labelled = template != "readonly"
    for tool in pack.allowed:
        rule: dict[str, Any] = {"action": "allow"}
        if labelled:
            rule["labels"] = list(pack.allowed_labels)
        checks = _checks(pack, tool)
        if checks:
            rule["deny_args"] = checks
        found[tool] = rule if len(rule) > 1 else "allow"
    if template != "readonly":
        for tool in pack.asked:
            found[tool] = {"action": "ask", "labels": list(pack.asked_labels)}
    return found


def _not_with(pack: Pack, template: str) -> str:
    only = " or ".join(pack.templates)
    return (f"the '{pack.name}' pack goes with the {only} template only, not with '{printable(template, limit=40)}': "
            f"{pack.why_not_the_others}")


def add_to(policy: dict[str, Any], template: str, names: list[str] | tuple[str, ...]) -> list[Pack]:
    """Add the named packs' rules to `policy` (the template `template`), and return the packs added.

    The rules go after the template's own, pack by pack in the order of
    PACKS, whatever order they were asked for in. Nothing a policy already
    holds is replaced: a tool that has a rule is an error. PackError, with
    the policy untouched, when anything is wrong.
    """
    chosen = []
    for name in names:
        if not isinstance(name, str) or name not in PACKS:
            raise PackError(f"there is no pack '{printable(str(name), limit=40)}'; the packs are: {', '.join(PACKS)}")
        if PACKS[name] in chosen:
            raise PackError(f"the pack '{name}' is given more than once")
        chosen.append(PACKS[name])
    if chosen and template not in TEMPLATES_WITH_PACKS:
        raise PackError(
            f"a pack adds to the starter, strict or readonly template, not to '{printable(template, limit=40)}' "
            "(monitor has no tool rules on purpose, and the Claude Code templates name MCP tools "
            "mcp__SERVER__TOOL, with a server name only your configuration knows)"
        )
    chosen.sort(key=list(PACKS.values()).index)
    added: dict[str, Any] = {}
    for pack in chosen:
        for tool, rule in rules(pack, template).items():
            if tool in policy["tools"] or tool in added:
                raise PackError(f"the policy already has a rule for '{tool}', which the '{pack.name}' pack would "
                                "replace")
            added[tool] = rule
    policy["tools"].update(added)
    return chosen


def described(pack: Pack, template: str | None = None) -> str:
    """What a pack says of itself: its server, version, day and source, what it decides, and its limit."""
    asked = 0 if template == "readonly" else len(pack.asked)
    left = len(pack.refused) + len(pack.asked) - asked
    return "\n".join((
        f"{pack.server}, {pack.version}, read on {pack.read_on} from",
        f"  {pack.source}",
        f"  ({pack.checked}).",
        f"{len(pack.allowed)} tool(s) allowed, {asked} asked about"
        + (f", {left} of that version left without a rule" if left else "")
        + ". A tool the pack does not name is refused by the policy's default.",
        pack.limit,
    ))
