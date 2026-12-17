"""The error a command's input can raise, kept apart from the command-line code.

CommandError lived in cli_common, so every module that raised it (home,
config_file, doctor_baseline, server_probe) loaded the command-line helpers
and, through them, the policy and the secret guard. cli_common still offers
it under the same name: there is one class, so `except CommandError` catches
it whichever module it was imported from.
"""

from __future__ import annotations


class CommandError(Exception):
    """A problem with what the command was given. main() prints it and exits with code 2."""
