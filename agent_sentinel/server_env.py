"""The environment variables the MCP server is started with (proxy --clean-env, --pass-env, --env-file).

By default the server inherits every environment variable the proxy has, as
any program does. A server, or an agent that has taken over one of its tools
(a shell, a file reader that can open /proc/<pid>/environ), can read them all:
cloud keys, tokens, passwords. So:

* --clean-env starts the server with only what the operating system needs to
  start a program (MINIMAL_WINDOWS or MINIMAL_POSIX), plus
* --pass-env NAME for each variable the server needs (NAME may end in "*" to
  pass every variable whose name starts with what comes before it), and
* --env-file FILE, whose NAME=VALUE lines are added to the server's
  environment (see read_env_file), with or without --clean-env.

MCP clients built on the official SDKs already start a stdio server (here,
the proxy) with a short list of variables plus those configured for it, so
--clean-env matters most when the proxy is started from a shell, a script or
CI, or by a client that passes on its whole environment.

Whatever the mode, the proxy warns at startup about the variables the server
gets whose names look like secrets (looks_secret) and that no --pass-env or
--env-file named. Names are printed; values never are, not in warnings and
not in error messages.

The secret guard (leaks.SecretGuard, built by the firewall) guards the values
of the variables whose names say that they hold a secret and whose values
look generated (secret_values), in the proxy's environment and the server's,
and in the hook's.
"""

from __future__ import annotations

import math
import re
import sys
from pathlib import Path
from typing import Iterable, Mapping

# What a program needs to start and run normally, and nothing that is usually secret.
MINIMAL_WINDOWS = (
    "ALLUSERSPROFILE", "APPDATA", "COMMONPROGRAMFILES", "COMMONPROGRAMFILES(X86)", "COMMONPROGRAMW6432",
    "COMPUTERNAME", "COMSPEC",
    "HOMEDRIVE", "HOMEPATH", "LOCALAPPDATA", "NUMBER_OF_PROCESSORS", "OS", "PATH", "PATHEXT",
    "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)",
    "PROGRAMW6432", "PUBLIC", "SYSTEMDRIVE", "SYSTEMROOT", "TEMP", "TMP", "USERDOMAIN", "USERNAME",
    "USERPROFILE", "WINDIR",
)
MINIMAL_POSIX = ("HOME", "LANG", "LANGUAGE", "LC_*", "LOGNAME", "PATH", "SHELL", "TERM", "TMPDIR", "TZ", "USER")

# Keeps cmd.exe, and whatever the server starts, from running a file in the
# current folder in place of a command of the same name on PATH (Windows).
NO_CURRENT_FOLDER_LOOKUP = ("NoDefaultCurrentDirectoryInExePath", "1")

MAX_ENV_FILE_BYTES = 1024 * 1024
MAX_ENV_FILE_ENTRIES = 1000
MAX_VALUE_CHARS = 32767  # what Windows allows for one variable

# A variable name as an env file or --pass-env writes it. --pass-env may end it in "*".
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,255}")
_PASS_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,255}\*?")

# Words that, as a whole part of a variable's (or a header's) name, say that its value is a
# secret (or, for SSH_AUTH_SOCK, a way to use one): GITHUB_TOKEN, OPENAI_API_KEY,
# AWS_SECRET_ACCESS_KEY, GITHUB_PAT, SENTRY_DSN, Authorization, MYSQL_PWD. One list for the
# proxy's report and for `doctor`, so that the two never disagree about a name. SESSION is not
# one: XDG_SESSION_TYPE and the like are everywhere and hold nothing secret.
_SECRET_WORDS = frozenset((
    "TOKEN", "TOKENS", "SECRET", "SECRETS", "CREDENTIAL", "CREDENTIALS", "KEY", "KEYS", "APIKEY", "PAT", "AUTH",
    "AUTHORIZATION", "BEARER", "COOKIE", "COOKIES", "DSN", "PWD",
))
# These mean a secret even inside a longer word, as in PGPASSWORD.
_SECRET_INSIDE_WORDS = ("PASSWORD", "PASSWD", "PASSPHRASE")
# PWD on its own is the current folder (POSIX shells set it); only as part of a longer name,
# as in MYSQL_PWD, is it a password.
_NOT_SECRET_NAMES = frozenset(("PWD",))
# The words of a name: a capitalised word, a run of capitals, or a run of digits (TOKEN2 is TOKEN and 2).
_NAME_PARTS = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|[0-9]+")
MAX_NAME_CHARS_READ = 200  # a name chosen by someone else is read this far


class EnvFileError(ValueError):
    """An env file that cannot be used. The message says where, and never shows a value."""


def check_pass_name(text: str) -> str:
    """A --pass-env argument: a variable name, or a name prefix ending in "*". Raises ValueError otherwise."""
    if not _PASS_NAME.fullmatch(text):
        if text.strip() == "*":
            raise ValueError("'*' would pass every variable; leave out --clean-env instead")
        raise ValueError("write a variable name (letters, digits and _, not starting with a digit), "
                         "optionally ending in * to pass every variable that starts with it")
    return text


def read_env_file(path: str | Path) -> dict[str, str]:
    """Read NAME=VALUE lines. Raises EnvFileError (or OSError if the file cannot be read).

    * Blank lines and lines whose first non-space character is "#" are skipped.
    * NAME is letters, digits and "_", not starting with a digit, with nothing
      around it. Each name may be set once.
    * VALUE is everything after the first "=", as written; a value wrapped in a
      matching pair of double or single quotes loses them. Nothing else is
      interpreted: no escapes, no "${...}", no "export" in front.
    * The file is UTF-8, at most MAX_ENV_FILE_BYTES; a value has no NUL
      character and at most MAX_VALUE_CHARS characters.
    Errors give the line number, never the line, since it may hold a secret.
    """
    path = Path(path)
    if path.stat().st_size > MAX_ENV_FILE_BYTES:
        raise EnvFileError(f"{path}: the env file is larger than {MAX_ENV_FILE_BYTES} bytes")
    try:
        text = path.read_bytes().decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise EnvFileError(f"{path}: the env file is not UTF-8 text") from exc
    values: dict[str, str] = {}
    first_line: dict[str, int] = {}
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        name, equals, value = line.partition("=")
        where = f"{path}, line {number}"
        if not equals:
            raise EnvFileError(f"{where}: expected NAME=VALUE")
        if not _NAME.fullmatch(name):
            raise EnvFileError(f"{where}: the text before '=' is not a variable name (letters, digits and _, "
                               "not starting with a digit, with no spaces or 'export' around it)")
        if name in first_line:
            raise EnvFileError(f"{where}: {name} is already set on line {first_line[name]}")
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if "\x00" in value or len(value) > MAX_VALUE_CHARS:
            raise EnvFileError(f"{where}: the value of {name} has a NUL character or is too long")
        if len(values) >= MAX_ENV_FILE_ENTRIES:
            raise EnvFileError(f"{where}: an env file may set at most {MAX_ENV_FILE_ENTRIES} variables")
        values[name] = value
        first_line[name] = number
    return values


def server_environment(
    inherited: Mapping[str, str],
    clean: bool,
    pass_names: Iterable[str] = (),
    added: Mapping[str, str] | None = None,
    windows: bool = sys.platform == "win32",
) -> dict[str, str]:
    """The environment to start the server with.

    inherited:  the proxy's own environment (os.environ).
    clean:      True for --clean-env: keep only the minimal variables and those pass_names name.
    pass_names: --pass-env names or "PREFIX*" patterns; without `clean` they change nothing.
    added:      the variables of an env file; they win over inherited ones of the same name.
    windows:    names are compared ignoring case, as Windows does.
    """
    if clean:
        wanted = [*(MINIMAL_WINDOWS if windows else MINIMAL_POSIX), *pass_names]
        environment = {name: value for name, value in inherited.items() if _named(name, wanted, windows)}
    else:
        environment = dict(inherited)
    for name, value in (added or {}).items():
        _put(environment, name, value, windows)
    if windows:
        _put(environment, *NO_CURRENT_FOLDER_LOOKUP, windows)
    return environment


def missing_names(inherited: Mapping[str, str], pass_names: Iterable[str], windows: bool = sys.platform == "win32"
                  ) -> list[str]:
    """The --pass-env names (not patterns) that the proxy's own environment does not have."""
    return [
        name for name in pass_names
        if not name.endswith("*") and not any(_named(have, [name], windows) for have in inherited)
    ]


def looks_secret(name: str) -> bool:
    """Whether a variable's (or a header's) name says that its value is a secret: one of its words is TOKEN,
    KEY, AUTH, PWD, ..., or it has PASSWORD, PASSWD or PASSPHRASE anywhere in it.

    Names are split into words at "_", "-", where lower case turns to upper
    case, and around digits, so GITHUB_TOKEN, githubToken, X-Auth-Token,
    OPENAI_API_KEY, GITHUB_TOKEN2, apiKey2, MYSQL_PWD and PGPASSWORD look
    secret; KEYBOARD_LAYOUT, TOKENIZERS_PARALLELISM, GIT_AUTHOR_NAME, PWD
    and PATH do not. The one test for both the proxy's startup report and
    `doctor`.
    """
    name = name[:MAX_NAME_CHARS_READ]
    upper = name.upper()
    if upper in _NOT_SECRET_NAMES:
        return False
    if any(word in upper for word in _SECRET_INSIDE_WORDS):
        return True
    return any(part.upper() in _SECRET_WORDS for part in _NAME_PARTS.findall(name))


# The secret guard also guards, with no name in the policy, the values of the variables whose names say
# that the value is the secret itself (guarded_by_name), when the value looks generated (secret_values).
# Words that, anywhere in a name, say that the value is meant to be seen: NEXT_PUBLIC_..._KEY,
# STRIPE_PUBLISHABLE_KEY.
_PUBLIC_WORDS = frozenset(("PUBLIC", "PUBLISHABLE"))
# Words that, as the last word of a name (digits aside), say that the value is where a secret is kept:
# POSTGRES_PASSWORD_FILE (the Docker images' way of passing a secret), SSL_KEY_PATH.
_PLACE_WORDS = frozenset(("FILE", "PATH"))
# A GPG key's fingerprint (40 hex digits) is public: the python Docker images set GPG_KEY to that of the
# release manager's key. A bare fingerprint is not guarded under a name with one of these words in it.
_FINGERPRINT_WORDS = frozenset(("GPG", "PGP", "GNUPG", "FINGERPRINT"))
_FINGERPRINT = re.compile(r"[0-9A-Fa-f]{40}")
MIN_GUARDED_CHARS = 16  # shorter values are guarded only when the policy names them
MAX_GUARDED_CHARS = 4096
MAX_GUARDED_VARIABLES = 100  # the first, by name
MIN_GUARDED_ENTROPY = 3.0  # bits per character: "aaaaaaaaaaaaaaaaaaaa" and "true-true-true-true" are not secrets
# A value that names a file or folder ("/run/secrets/db", "~/.ssh/id_ed25519", "C:\\keys\\a.pem", "./key.pem")
# or holds a URL says where a secret is, and is written in harmless commands and documents. It starts like
# a path, and has a "." or a second separator and no "+" (a key in base64 can start with "/" too).
_PATH_START = re.compile(r"[/\\~]|\.\.?[/\\]|[A-Za-z]:[/\\]")
# A relative path or a file name ("certs/server.key", "service-account.json") is a place too: parts of
# letters, digits and "._-" between separators, the last a file name with one of these endings, and nothing
# before the ending that looks generated (_GENERATED_RUN). A generated key can have "/" in it (base64, or a
# prefix and "/"), and someone can give one a file's ending; neither is taken for a place.
_PATH_PART = re.compile(r"[A-Za-z0-9_.-]+")
_PATH_SEPARATOR = re.compile(r"[/\\]")
# A run of letters and digits this long that mixes the two looks generated ("a1b2c3d4e5f6g7h8"); words,
# dates and version numbers in file names do not.
_GENERATED_RUN = re.compile(r"[A-Za-z0-9]{16,}")
_FILE_EXTENSIONS = frozenset((
    "key", "pem", "crt", "cer", "der", "csr", "p8", "p12", "pfx", "jks", "keystore", "pub", "ppk", "gpg", "asc",
    "pgp", "kdbx", "json", "txt", "env", "yaml", "yml", "toml", "ini", "cfg", "conf", "xml", "properties", "enc",
))


def guarded_by_name(name: str) -> bool:
    """Whether a variable's name says that its value is a secret itself, so that the guard guards it unasked.

    Narrower than looks_secret: the name's last word (digits aside) is one of
    its words (GITHUB_TOKEN, OPENAI_API_KEY, AWS_SECRET_ACCESS_KEY, MYSQL_PWD,
    apiKey2), or it has PASSWORD, PASSWD or PASSPHRASE in it (PGPASSWORD); and
    no word of it is PUBLIC or PUBLISHABLE, and its last word is not FILE or
    PATH. AWS_ACCESS_KEY_ID, TOKEN_URL, API_KEY_FILE, POSTGRES_PASSWORD_FILE,
    SSH_AUTH_SOCK and NEXT_PUBLIC_API_KEY are not.
    """
    if not looks_secret(name):
        return False
    words = [part.upper() for part in _NAME_PARTS.findall(name[:MAX_NAME_CHARS_READ])]
    if _PUBLIC_WORDS.intersection(words):
        return False
    named = [word for word in words if not word.isdigit()]
    if named and named[-1] in _PLACE_WORDS:
        return False
    upper = name[:MAX_NAME_CHARS_READ].upper()
    if any(word in upper for word in _SECRET_INSIDE_WORDS):
        return True
    return bool(named) and named[-1] in _SECRET_WORDS


def _names_a_place(value: str) -> bool:
    """Whether a value is a path or a file name, or holds a URL (see _PATH_START and _PATH_PART).

    A value that starts like a path needs a "." or a second separator and no
    "+"; a relative one must be a file name with a known ending and hold no
    run of letters and digits that looks generated.
    """
    if "://" in value:
        return True
    if _PATH_START.match(value) and "+" not in value:
        return "." in value or sum(value.count(separator) for separator in "/\\") >= 2 or value.startswith("~")
    parts = _PATH_SEPARATOR.split(value)
    if not all(_PATH_PART.fullmatch(part) for part in parts):
        return False
    name, dot, extension = parts[-1].rpartition(".")
    if not (name and dot and extension.lower() in _FILE_EXTENSIONS):
        return False
    return not any(_mixes_letters_and_digits(run.group()) for run in _GENERATED_RUN.finditer(value))


def _mixes_letters_and_digits(text: str) -> bool:
    """Whether `text` has both letters and digits in it, as a generated token has."""
    return any(character.isdigit() for character in text) and any(character.isalpha() for character in text)


def _a_public_fingerprint(name: str, value: str) -> bool:
    """Whether a value is a bare GPG key fingerprint under a name that says it is one (see _FINGERPRINT_WORDS).

    Not under a name with PASSWORD, PASSWD or PASSPHRASE in it: a passphrase
    can be written in hex too.
    """
    upper = name[:MAX_NAME_CHARS_READ].upper()
    if any(word in upper for word in _SECRET_INSIDE_WORDS) or not _FINGERPRINT.fullmatch(value):
        return False
    return not _FINGERPRINT_WORDS.isdisjoint(part.upper() for part in _NAME_PARTS.findall(name[:MAX_NAME_CHARS_READ]))


def _entropy(text: str) -> float:
    """Shannon entropy of the characters of `text`, in bits per character."""
    counts: dict[str, int] = {}
    for character in text:
        counts[character] = counts.get(character, 0) + 1
    return -sum(count / len(text) * math.log2(count / len(text)) for count in counts.values())


def secret_values(environ: Mapping[str, str], skip: Iterable[str] = (), windows: bool = sys.platform == "win32"
                  ) -> dict[str, str]:
    """The variables of `environ` whose values the secret guard guards unasked: name -> value (without
    surrounding spaces).

    A variable counts when guarded_by_name says so of its name, and its value
    has MIN_GUARDED_CHARS to MAX_GUARDED_CHARS characters, at least
    MIN_GUARDED_ENTROPY bits of entropy per character, and does not name a file,
    a folder or a URL, nor is a GPG key's public fingerprint under a name that
    says so (GPG_KEY). Names in `skip` (those the policy names already) are
    left out, and so is a value already taken. At most MAX_GUARDED_VARIABLES
    variables, the first by name, so that the same environment always gives
    the same ones.
    """
    skipped = {name.upper() if windows else name for name in skip}
    values: dict[str, str] = {}
    taken: set[str] = set()
    for name in sorted(name for name in environ if isinstance(name, str)):
        if len(values) >= MAX_GUARDED_VARIABLES:
            break
        value = environ[name]
        if (name.upper() if windows else name) in skipped or not isinstance(value, str) or not guarded_by_name(name):
            continue
        value = value.strip()
        if not MIN_GUARDED_CHARS <= len(value) <= MAX_GUARDED_CHARS or value in taken:
            continue
        if _names_a_place(value) or _a_public_fingerprint(name, value) or _entropy(value) < MIN_GUARDED_ENTROPY:
            continue
        values[name] = value
        taken.add(value)
    return values


# A value of a server entry's "env" or "headers" that is only a reference the client fills in when it starts
# the server: ${VAR}, ${env:VAR}, ${input:name}, and "Bearer " before one.
_REFERENCE = re.compile(r"(?:Bearer )?\$\{(?:env:|input:)?[A-Za-z_][A-Za-z0-9_.-]{0,127}\}")


def only_a_reference(value: object) -> bool:
    """Whether a configured value is only a reference the client fills in, and so holds no secret itself.

    A value with a default (${VAR:-text}), or with any other text beside the
    reference, is not one: that text is in the file. The one test for both
    `doctor` and `scan-repo`.
    """
    return isinstance(value, str) and _REFERENCE.fullmatch(value) is not None


def named_variables(
    environment: Mapping[str, str], pass_names: Iterable[str] = (), added: Iterable[str] = (),
    windows: bool = sys.platform == "win32",
) -> list[str]:
    """The names in `environment` that --pass-env or the env file named, sorted."""
    named = [*pass_names, *added]
    return sorted(name for name in environment if _named(name, named, windows))


def unnamed_secrets(
    environment: Mapping[str, str], pass_names: Iterable[str] = (), added: Iterable[str] = (),
    windows: bool = sys.platform == "win32",
) -> list[str]:
    """The names in `environment` that look secret and were not named by --pass-env or the env file, sorted."""
    named = [*pass_names, *added]
    return sorted(name for name in environment if looks_secret(name) and not _named(name, named, windows))


def _named(name: str, patterns: Iterable[str], windows: bool) -> bool:
    """Whether a variable's name is one of `patterns` (a name, or a prefix ending in "*")."""
    if windows:
        name = name.upper()
    for pattern in patterns:
        if windows:
            pattern = pattern.upper()
        if (pattern.endswith("*") and name.startswith(pattern[:-1])) or name == pattern:
            return True
    return False


def _put(environment: dict[str, str], name: str, value: str, windows: bool) -> None:
    """Set a variable, replacing one whose name differs only in case on Windows (the OS would see two)."""
    if windows:
        for existing in [key for key in environment if key.upper() == name.upper()]:
            del environment[existing]
    environment[name] = value
