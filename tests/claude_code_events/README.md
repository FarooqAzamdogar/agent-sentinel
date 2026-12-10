Hook events in the shape Claude Code sends them on stdin (https://code.claude.com/docs/en/hooks),
modelled on the examples in its documentation. tests/test_claude_hooks.py and
tests/test_hook_events.py feed them to `agent-sentinel hook claude-code`, changing a field where a
test needs it.

The documentation shows no output of ReadMcpResourceTool. Its tool_response in
post_tool_use_read_mcp_resource.json has the shape of an MCP resources/read result ("contents"),
which is an assumption.

pre_skill_shell_command.json and user_prompt_expansion.json are built from the field lists of the
hooks reference, not from an example or a captured event. How Claude Code spells the `command_name`
and the `command_source` of an MCP prompt is not documented: "mcp__docs__summarize" and "mcp" are
assumptions, and no test rests on them.

user_prompt_submit.json is the example input of UserPromptSubmit in the hooks reference (read 2026-12-10).
