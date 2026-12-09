"""`agent-sentinel schema policy`: print the JSON Schema of the policy file, for an editor.

    agent-sentinel schema policy > policy.schema.json

The schema (draft 2020-12) ships inside the package, as
agent_sentinel/policy.schema.json. An editor that knows JSON Schema (VS Code
does) offers the keys and their values while a policy is typed, and marks a
key that is misspelt, once the policy names the file:

    {"$schema": "./policy.schema.json", "default": "block", ...}

The loader takes "$schema" as text and never reads it, so naming the schema
changes nothing in what a policy decides. It is never fetched from anywhere:
point "$schema" at a file of your own, not at an address on the web, so that
the editor does not fetch it either.

The schema helps while typing; the loader decides (`agent-sentinel validate`).
It is stricter: it also checks patterns, paths, hosts, labels and which keys
may go together. tests/test_cli_schema.py holds the keys of the schema equal
to the keys the loader takes, so that a key cannot be added to one alone.
"""

from __future__ import annotations

import argparse
import sys
from importlib import resources

from .cli_common import EXIT_OK, CommandError

HELP = "print the JSON Schema of the policy file, for an editor (schema policy)"
DESCRIPTION = (
    "Print the JSON Schema (draft 2020-12) of the policy file. Save it beside your policy and name it there with "
    '"$schema": an editor then offers the keys and marks a misspelt one. agent-sentinel validate decides.'
)
EPILOG = """\
example:
  agent-sentinel schema policy > policy.schema.json
  then, at the top of the policy:  "$schema": "./policy.schema.json"

exit codes:
  0  printed    2  a usage error, or a damaged installation that lacks the file
"""

# What can be asked for, and the file of the package that holds it.
SCHEMAS = {"policy": "policy.schema.json"}


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("which", choices=tuple(SCHEMAS), help="the file whose schema to print: policy")


def run(args: argparse.Namespace) -> int:
    sys.stdout.write(schema_text(args.which))
    return EXIT_OK


def schema_text(which: str) -> str:
    """The text of a schema the package ships. CommandError if the installation lacks it."""
    try:
        return resources.files(__package__).joinpath(SCHEMAS[which]).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise CommandError(f"the installation has no readable {SCHEMAS[which]} ({type(exc).__name__}); install "
                           "agent-sentinel again") from exc
