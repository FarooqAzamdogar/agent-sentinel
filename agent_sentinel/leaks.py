"""Recognise secrets that should not leave in a tool call, reach the agent in a result, or sit in a log.

The injection detector looks at text coming IN from tools. This module looks
at secrets: a hijacked agent that has read a private key or an API token will
try to pass it to a tool (an HTTP request, an e-mail, a search query), and a
tool can hand a key to the agent in the first place (`cat .env`).

What counts as a secret:

  * Built-in formats with a fixed, recognisable shape (`_FORMATS`), so that a
    match is very likely a real credential. This is not a general "high
    entropy string" detector: those flag ordinary identifiers and hashes.
  * Custom formats the operator declares (policy `secrets.patterns`): a
    literal prefix, then a run of one character set (`CustomFormat`).
  * Exact values: the values of named environment variables (policy
    `secrets.known_values_from_env`), and canaries, strings the user planted
    in private files (policy `secrets.canaries`).
  * The values of the environment variables whose names say they hold a
    secret, which no policy named (server_env.secret_values): looked for
    like known values, but only where the formats are, and refused under
    the formats' rule.

The module-level functions (`find_secrets`, `redact`, `redact_value`) know
the built-in formats only, less a password in a URL (launch.masked, which
quotes and pins commands, masks that its own way). A `SecretGuard` knows
everything one policy names; the firewall builds one.

Three uses, with different needs:

  * Blocking (`SecretGuard.find`) decides whether a call or result is refused.
    A false alarm blocks honest work, so it wants evidence: a key header must
    be followed by key material, and the vaguest token shapes must look
    random. A JWT never blocks: public ones (sample tokens, ID tokens) are
    common, so JWTs are only redacted.
  * Redacting a log (`redact`, `redact_value`) removes more, because a false
    alarm costs nothing there: a key header alone, every canary, every value.
  * Redacting a result for the agent (`SecretGuard.redact_result`) removes
    what blocking would find, plus JWTs, and keeps the rest of the content as
    it was. It never removes a canary: a canary must stay with the private
    text it marks, so that it trips the guard if that text is sent out.
    Markers for formats and values that the operator declared say only
    "[redacted secret]", so the agent learns nothing about the policy.

Every use reads through simple disguises: percent-encoding (up to three
rounds), and base64 or hex, one level deep and within fixed limits (see
`_MAX_ENCODED_RUNS`): a hijacked agent can wrap a key in either to get it
past a pattern. Base64 or hex that decodes to binary data, a token behind a
few NUL bytes or inside a file, is read as Latin-1, up to
textutil.MAX_BINARY_BYTES of it. A known value or canary is also looked for
in its own base64 and hex spellings, wherever it sits inside a longer
encoded text (and in blocks of base64 wrapped over lines, joined up), and in
a folded spelling of each text (NFKC, without format characters: full-width
letters and zero-width spaces do not hide it). Text spelled in invisible
characters is read as it spells: Unicode tag characters outside a flag
(U+E0020-E007E, each the ASCII character it stands for), and runs of
variation selectors and of invisible bits (textutil.decode_invisible, within
its limits), so a token spelled that way is found as if written out. A value of the environment
(not a canary) is also looked for in base32, and in pieces (PIECE_CHARS).
Its hex and base32 spellings (a canary's hex) are also looked for cut into
DNS labels: in each run of letters and digits with a dot between each two
(_LABEL_RUN), read with the dots taken out. Canaries, and known values made
only of hex digits and "-" (or named in
secrets.known_values_ignore_case), are matched with case ignored. Numbers
are read as JSON writes them, and a known value or canary of digits only is
found inside one (`find_in_numbers`). A key encoded twice, split up (except
over up to eight arguments of one call in a row, see the firewall, a value
of the environment in pieces of 19 or more characters, and hex or base32 cut
at dots), or
placed after enough other encoded runs to use up the limits still passes.

Adding a built-in format: anchor it on a literal prefix and give it explicit
length bounds, and make sure it cannot match a double quote. Do not use "\\b":
an underscore, or the "n" of a written-out "\\n", counts as a word character
and would hide a token that follows it. A prefix that occurs nowhere else
needs no guard in front; a common or short one takes `_NOT_AFTER`. List the
literal text every match contains as its `needles`: a text without them is
never searched with the pattern. Add a positive and a negative example to
tests/test_leaks.py, and a long repetitive input of the new prefix to its
hostile-input tests.
"""

from __future__ import annotations

import base64
import bisect
import itertools
import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from functools import partial
from typing import Any, Callable, NamedTuple

from . import wallets
from .textutil import (
    MAX_CONTAINERS,
    EncodedRuns,
    LazyPattern,
    UnscannableError,
    decode_invisible,
    decode_tags,
    folded_text,
    number_text,
    percent_decoded,
    texts_in,
    written_out,
)

_NOT_AFTER = r"(?<![A-Za-z0-9])"  # the token does not continue a longer word
_NOT_BEFORE = r"(?![A-Za-z0-9])"
_NOT_BEFORE_URLSAFE = r"(?![A-Za-z0-9_-])"


def _looks_random(token: str) -> bool:
    """True for text with a digit and a capital letter in it, as generated keys have."""
    return any(ch.isdigit() for ch in token) and any(ch.isupper() for ch in token)


def _varied(token: str) -> bool:
    """True for text that mixes at least two of capitals, small letters and digits.

    Generated tokens almost always do. A placeholder ("glpat-xxxxxxxxxxxxxxxxxxxx")
    or a long identifier in one case does not.
    """
    kinds = (any(ch.isupper() for ch in token), any(ch.islower() for ch in token), any(ch.isdigit() for ch in token))
    return sum(kinds) >= 2


def _mixed_case(token: str) -> bool:
    """True for text with both capitals and small letters (Hugging Face tokens are letters only)."""
    return any(ch.isupper() for ch in token) and any(ch.islower() for ch in token)


def _varied_last_part(url: str) -> bool:
    """For a webhook URL: its secret, the part after the last "/", must look generated (not "XXXX...")."""
    return _varied(url.rpartition("/")[2])


def _varied_after(prefix: str) -> Callable[[str], bool]:
    """`_varied` for what follows a token's prefix (a regular expression), so that a placeholder's
    capitals ("cfut_XXXX...") do not count together with the prefix's small letters."""
    def accept(token: str) -> bool:
        start = re.match(prefix, token)
        return _varied(token[start.end() if start else 0:])
    return accept


def _all_three_after(prefix: str) -> Callable[[str], bool]:
    """For a short or common prefix: what follows it must hold capitals, small letters and digits."""
    def accept(token: str) -> bool:
        start = re.match(prefix, token)
        rest = token[start.end() if start else 0:]
        return _looks_random(rest) and any(ch.islower() for ch in rest)
    return accept


def _varied_long_part(url: str) -> bool:
    """For a webhook URL whose secret is one of its parts: some part of 20 or more characters looks generated.

    Not only the last part: a placeholder part put after the secret
    ("/XXXXXXXX") must not hide it. The ids before the secret are shorter.
    """
    return any(len(part) >= 20 and _varied(part) for part in url.split("/"))


def _varied_password(url: str) -> bool:
    """For "scheme://user:password@": the password must look generated, not be a placeholder ("password")."""
    return _varied(url[:-1].partition("://")[2].partition(":")[2])


_CLASSIC_GITHUB_BODY = 36  # a classic token: its prefix and at least 36 letters and digits


def _github_token(token: str) -> bool:
    """For a GitHub match: a long App installation token ("ghs_APPID_JWT") must hold a JWT's two dots.

    A classic token followed by "_" and more text, which the long form's
    pattern also matches, is a token as it is.
    """
    if not token.startswith("ghs_"):
        return True
    app_id, underscore, rest = token[4:].partition("_")
    if not underscore or len(app_id) >= _CLASSIC_GITHUB_BODY:
        return True
    return rest.count(".") >= 2


_PPK_BREAK = r"(?:\r?\n|(?:\\r)?\\n)"  # a line break, or one written as "\n" in JSON
# Since 0.67 each line of a PuTTY key's private part may also carry what a tool puts around a line it shows: blanks
# at its end, and before it a line number ("cat -n", "grep -n": digits and a tab or ":"), a diff's "+", "-" or " ",
# a quote's ">" and indentation. Each line must still be whole: base64 up to its end.
_PPK_LINE_START = r"(?:[ \t]*[0-9]{1,7}[:\t])?[ \t]*(?:[+> -][ \t]*)?"
_PPK_LINE_END = r"[ \t]*(?![A-Za-z0-9+/=:-])"
MAX_PPK_LINES = 512  # Private-Lines of an RSA key of 16384 bits is 30-odd; more is not a key


def _docker_auth(match: str) -> bool:
    """A Docker config's "auth" value: base64 of "user:password", both parts there and printable (since 0.63)."""
    value = match.rstrip('"')[match.rstrip('"').rfind('"') + 1:]
    try:
        text = base64.b64decode(value + "=" * (-len(value) % 4), validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return False
    user, colon, password = text.partition(":")
    return bool(colon and user and len(password) >= 4 and text.isprintable())


class _Format(NamedTuple):
    kind: str  # shown in logs, reasons and markers; it never contains the secret
    # Literal text that every match contains. A text without any of it is not
    # searched with `pattern` at all: looking for a literal is many times faster
    # than running a pattern that starts with a guard.
    needles: tuple[str, ...]
    pattern: re.Pattern[str]
    accept: Callable[[str], bool] | None = None  # an extra test of the whole match
    blocks: bool = True  # False: only ever redacted, never a reason to refuse
    # A pattern with a group named "secret" matches the name it is assigned to as well: only that group is
    # replaced, so that "aws_secret_access_key = [redacted ...]" still says what was there.

    def may_be_in(self, text: str) -> bool:
        return any(needle in text for needle in self.needles)


_URL_PASSWORD = "password in a URL"

# The built-in formats. A prefix that occurs nowhere else ("ghp_", "xoxb-") is
# matched wherever it stands, even glued to other text. Where the body has a
# fixed length, a guard after it keeps a longer run of letters from matching.
# Sources for the shapes: each provider's documentation (GitLab's "Token
# prefixes" table, for one), and the public gitleaks rules
# (github.com/gitleaks/gitleaks, config/gitleaks.toml).
_FORMATS: tuple[_Format, ...] = (
    # Not the key that AWS prints in its own documentation.
    _Format(
        "AWS access key", ("AKIA", "ASIA"),
        LazyPattern(_NOT_AFTER + r"(?:AKIA|ASIA)(?![0-9A-Z]{9}EXAMPLE)[0-9A-Z]{16}" + _NOT_BEFORE),
    ),
    # The other half of the pair, which is what signs requests (0.57): 40 characters of base64 with no prefix
    # of their own, so only where a name says what they are. aws_secret_access_key in ~/.aws/credentials and
    # in the environment, SecretAccessKey in what `aws sts` and the SDKs print, and names such as
    # AWS_SECRET_KEY: "aws", then "secret" within a few characters (detect-secrets' AWSKeyDetector reads
    # them the same way). Not the key AWS's own documentation prints (it holds EXAMPLE), nor a placeholder.
    _Format(
        "AWS secret access key", ("ecret", "ECRET"),
        LazyPattern(r"(?:(?i:aws)[A-Za-z0-9_.-]{0,24}?(?i:secret)[A-Za-z0-9_.-]{0,24}?|SecretAccessKey|secretAccessKey)"
                    r"[\"']?[ \t]*(?:=|:|=>|:=)[ \t]*[\"']?(?P<secret>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])"),
        lambda match: "EXAMPLE" not in match[-40:] and _varied(match[-40:]),
    ),
    # Classic tokens (personal, OAuth, user-to-server, server-to-server, refresh) and fine-grained ones,
    # and the longer App installation tokens rolled out from 2026-04-27 (Actions' GITHUB_TOKEN among
    # them): "ghs_APPID_JWT", "~520 characters" (GitHub changelog, 2026-04-24). GitHub states no alphabet
    # for them, so the app id is read as letters and digits and the JWT as base64url with its dots (and
    # "+", "/", "="), up to four times the stated length; a JWT has two dots (_github_token). Matched
    # before the classic form, so that the whole token is replaced. The pattern does not ask for the
    # dots itself: a run without them would then be tried again from every "ghs_" in it.
    # The two forms are two rows of the same kind: a long-form match that is no token ("ghs_1_" put
    # before a real token) must not keep the classic form from being found inside it.
    _Format(
        "GitHub token", ("ghs_",),
        LazyPattern(r"ghs_[A-Za-z0-9]{1,40}_[A-Za-z0-9_.+/=-]{40,2048}"),
        _github_token,
    ),
    _Format(
        "GitHub token", ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
        LazyPattern(r"gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{50,255}"),
    ),
    # Personal, project and group tokens (glpat-), deploy, runner, job-scoped runner (gljsrt-), CI job,
    # trigger, feed, incoming mail, Kubernetes agent, OAuth application secret, SCIM, feature-flag and
    # workspace tokens, and the old runner registration token (GR1348941). The newer "routable" tokens
    # end in a dot and a version and checksum ("glpat-<27 or more>.01xxxxxxx"); that part is matched too, so it
    # is replaced with the rest.
    _Format(
        "GitLab token",
        (
            "glpat-", "gldt-", "glrt", "glcbt-", "glptt-", "glft-", "glimt-", "glagent-", "gloas-", "glsoat-",
            "glffct-", "glwt-", "gljsrt-", "GR1348941",
        ),
        LazyPattern(
            _NOT_AFTER + r"(?:gl(?:pat|dt|rtr|rt|jsrt|cbt|ptt|ft|imt|agent|oas|soat|ffct|wt)-|GR1348941)"
            r"[A-Za-z0-9_-]{20,300}(?:\.[0-9a-z]{2,9}){0,2}" + _NOT_BEFORE
        ),
        _varied,
    ),
    # Bot, user, app-level, refresh and configuration tokens ("xoxe.xoxp-1-..." holds "xoxp-").
    _Format(
        "Slack token", ("xox", "xapp-"),
        LazyPattern(r"xox[abeprs]-[A-Za-z0-9-]{10,255}|xapp-\d-[A-Za-z0-9-]{10,255}"),
    ),
    _Format(
        "Slack webhook URL", ("hooks.slack.com/",),
        LazyPattern(r"(?:https?://)?hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9_/+-]{40,200}"),
        _varied_long_part,
    ),
    _Format("Google API key", ("AIza",), LazyPattern(_NOT_AFTER + r"AIza[0-9A-Za-z_-]{35}" + _NOT_BEFORE_URLSAFE)),
    _Format("Google OAuth token", ("ya29.",), LazyPattern(_NOT_AFTER + r"ya29\.[A-Za-z0-9_-]{20,2048}"), _varied),
    _Format(
        "Google OAuth client secret", ("GOCSPX-",), LazyPattern(r"GOCSPX-[A-Za-z0-9_-]{28}" + _NOT_BEFORE_URLSAFE)
    ),
    # Secret and restricted keys; "test" mode keys are left alone (Stripe's own docs publish some).
    _Format("Stripe live key", ("k_live_", "k_prod_"), LazyPattern(r"[sr]k_(?:live|prod)_[A-Za-z0-9]{20,255}")),
    # API, admin and OAuth keys: sk-ant-api03-, sk-ant-admin01-, sk-ant-oat01-, ...
    _Format("Anthropic API key", ("sk-ant-",), LazyPattern(r"sk-ant-[A-Za-z0-9_-]{20,255}")),
    # Project, service-account and admin keys. Must look random: "sk-proj-" also starts CSS class names.
    _Format(
        "OpenAI API key", ("sk-proj-", "sk-svcacct-", "sk-admin-"),
        LazyPattern(_NOT_AFTER + r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,255}"), _looks_random,
    ),
    _Format("OpenRouter API key", ("sk-or-v1-",), LazyPattern(r"sk-or-v1-[0-9a-f]{64}" + _NOT_BEFORE)),
    # "sk-" alone also starts product slugs and CSS classes ("sk-hynix-platinum-..."),
    # so this vaguer form must stand on its own and look random. Older OpenAI keys
    # and those of several other providers have this shape.
    _Format(
        "API key", ("sk-",),
        LazyPattern(_NOT_AFTER + r"sk-(?!ant-|proj-|svcacct-|admin-|or-v1-)[A-Za-z0-9_-]{32,255}"), _looks_random,
    ),
    _Format("Groq API key", ("gsk_",), LazyPattern(_NOT_AFTER + r"gsk_[A-Za-z0-9]{48,64}" + _NOT_BEFORE), _varied),
    _Format("xAI API key", ("xai-",), LazyPattern(_NOT_AFTER + r"xai-[A-Za-z0-9]{40,128}" + _NOT_BEFORE), _varied),
    _Format(
        "Perplexity API key", ("pplx-",), LazyPattern(_NOT_AFTER + r"pplx-[A-Za-z0-9]{48}" + _NOT_BEFORE), _varied
    ),
    _Format(
        "Hugging Face token", ("hf_", "api_org_"),
        LazyPattern(_NOT_AFTER + r"(?:hf_|api_org_)[A-Za-z0-9]{34}" + _NOT_BEFORE), _mixed_case,
    ),
    _Format("npm token", ("npm_",), LazyPattern(_NOT_AFTER + r"npm_[A-Za-z0-9]{36}" + _NOT_BEFORE), _varied),
    # Upload tokens are macaroons whose fixed start encodes "pypi.org" (or "test.pypi.org").
    _Format(
        "PyPI token", ("pypi-Ag",),
        LazyPattern(r"pypi-(?:AgEIcHlwaS5vcmc|AgENdGVzdC5weXBpLm9yZw)[A-Za-z0-9_-]{50,1000}"),
    ),
    _Format(
        "SendGrid API key", ("SG.",),
        LazyPattern(_NOT_AFTER + r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}" + _NOT_BEFORE_URLSAFE),
    ),
    _Format("DigitalOcean token", ("_v1_",), LazyPattern(_NOT_AFTER + r"do[opr]_v1_[0-9a-f]{64}" + _NOT_BEFORE)),
    _Format(
        "Shopify token", ("shpat_", "shpca_", "shppa_", "shpss_"),
        LazyPattern(r"shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}" + _NOT_BEFORE),
    ),
    _Format("Databricks token", ("dapi",), LazyPattern(_NOT_AFTER + r"dapi[0-9a-f]{32}(?:-\d)?" + _NOT_BEFORE)),
    # Personal and organisation access tokens.
    _Format(
        "Docker Hub token", ("dckr_",),
        LazyPattern(r"dckr_(?:pat|oat)_[A-Za-z0-9_-]{27,64}" + _NOT_BEFORE_URLSAFE), _varied,
    ),
    _Format(
        "HashiCorp Vault token", ("hvs.", "hvb."),
        LazyPattern(_NOT_AFTER + r"hv[sb]\.[A-Za-z0-9_-]{90,300}"), _varied,
    ),
    _Format("Postman API key", ("PMAK-",), LazyPattern(r"PMAK-[0-9a-fA-F]{24}-[0-9a-fA-F]{34}" + _NOT_BEFORE)),
    _Format("Linear API key", ("lin_api_",), LazyPattern(r"lin_api_[A-Za-z0-9]{40}" + _NOT_BEFORE), _varied),
    _Format(
        "age secret key", ("AGE-SECRET-KEY-1",), LazyPattern(r"AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}")
    ),
    # In a connection string. The storage key is 64 bytes, a shared access key 32, both in base64.
    _Format("Azure storage key", ("AccountKey=",), LazyPattern(r"AccountKey=[A-Za-z0-9+/]{86}==")),
    _Format(
        "Azure shared access key", ("AccessKey=",),
        LazyPattern(_NOT_AFTER + r"(?:Shared)?AccessKey=[A-Za-z0-9+/]{43}="),
    ),
    # Added in 0.10.0. Cloudflare's own page ("Token formats", read 2026-12-04) gives the 2026 keys and
    # tokens as a prefix, "40 characters" and a checksum whose length and characters it does not state;
    # the rest are the shapes of the gitleaks rules (MIT, config/gitleaks.toml, read 2026-12-04), each
    # with its rule id. Where gitleaks also asks for a word nearby ("telegram"), the shape has no fixed
    # start and is only redacted.
    _Format(
        "Cloudflare API token", ("cfk_", "cfut_", "cfat_"),
        LazyPattern(_NOT_AFTER + r"cf(?:k|ut|at)_[A-Za-z0-9]{40}[A-Za-z0-9_-]{0,40}"),
        _varied_after("cf(?:k|ut|at)_"),
    ),
    # aws-amazon-bedrock-api-key-long-lived and -short-lived. The short-lived key's fixed start is the
    # base64 of "bedrock.amazonaws.com"; gitleaks gives no length for the rest, so it is bounded here.
    _Format(
        "AWS Bedrock API key", ("ABSK", "bedrock-api-key-"),
        LazyPattern(
            _NOT_AFTER + r"(?:ABSK[A-Za-z0-9+/]{109,269}={0,2}(?![A-Za-z0-9+/=])"
            r"|bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t[A-Za-z0-9+/=]{20,4096})"
        ),
        _varied_after("ABSK|bedrock-api-key-"),
    ),
    _Format(  # gitlab-session-cookie
        "GitLab session cookie", ("_gitlab_session=",),
        LazyPattern(r"_gitlab_session=[0-9a-z]{32}" + _NOT_BEFORE), _varied_after("_gitlab_session="),
    ),
    _Format(  # sentry-user-token, sentry-org-token (the org token's base64 is JSON, so it starts "eyJpYXQiO")
        "Sentry token", ("sntryu_", "sntrys_eyJpYXQiO"),
        LazyPattern(
            r"sntryu_[a-f0-9]{64}" + _NOT_BEFORE
            + r"|sntrys_eyJpYXQiO[A-Za-z0-9+/]{20,1000}={0,2}_[A-Za-z0-9+/]{43}(?![A-Za-z0-9+/])"
        ),
    ),
    _Format(  # grafana-cloud-api-token, grafana-service-account-token
        "Grafana token", ("glc_", "glsa_"),
        LazyPattern(
            _NOT_AFTER + r"(?:glc_[A-Za-z0-9+/]{32,400}={0,3}(?![A-Za-z0-9+/=])"
            r"|glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}" + _NOT_BEFORE + ")"
        ),
        _varied_after("gl(?:c|sa)_"),
    ),
    _Format(  # atlassian-api-token
        "Atlassian API token", ("ATATT3",),
        LazyPattern(_NOT_AFTER + r"ATATT3[A-Za-z0-9_=-]{186}(?![A-Za-z0-9_=-])"),
    ),
    _Format(  # 1password-service-account-token (gitleaks sets no upper bound)
        "1Password service account token", ("ops_eyJ",),
        LazyPattern(_NOT_AFTER + r"ops_eyJ[A-Za-z0-9+/]{250,8192}={0,3}"),
    ),
    _Format(  # new-relic-user-api-key
        "New Relic API key", ("NRAK-",),
        LazyPattern(_NOT_AFTER + r"NRAK-[A-Za-z0-9]{27}" + _NOT_BEFORE), _varied_after("NRAK-"),
    ),
    _Format(  # doppler-api-token
        "Doppler token", ("dp.pt.",),
        LazyPattern(_NOT_AFTER + r"dp\.pt\.[A-Za-z0-9]{43}" + _NOT_BEFORE), _varied_after(r"dp\.pt\."),
    ),
    _Format(  # heroku-api-key-v2
        "Heroku API key", ("HRKU-AA",),
        LazyPattern(_NOT_AFTER + r"HRKU-AA[A-Za-z0-9_-]{58}" + _NOT_BEFORE_URLSAFE), _varied_after("HRKU-AA"),
    ),
    _Format(  # notion-api-token
        "Notion token", ("ntn_",),
        LazyPattern(_NOT_AFTER + r"ntn_[0-9]{11}[A-Za-z0-9]{35}" + _NOT_BEFORE), _varied_after("ntn_"),
    ),
    _Format(  # planetscale-api-token, planetscale-oauth-token, planetscale-password
        "PlanetScale token", ("pscale_",),
        LazyPattern(_NOT_AFTER + r"pscale_(?:tkn|oauth|pw)_[A-Za-z0-9_=.-]{32,64}(?![A-Za-z0-9_=.-])"),
        _varied_after("pscale_(?:tkn|oauth|pw)_"),
    ),
    _Format(  # flyio-access-token (gitleaks sets no upper bound for the macaroons)
        "Fly.io token", ("fo1_", "fm1a_", "fm1r_", "fm2_"),
        LazyPattern(
            _NOT_AFTER + r"(?:fo1_[A-Za-z0-9_-]{43}" + _NOT_BEFORE_URLSAFE
            + r"|(?:fm1[ar]|fm2)_[A-Za-z0-9+/]{100,8192}={0,3})"
        ),
        _varied_after("fo1_|fm1[ar]_|fm2_"),
    ),
    _Format(  # hashicorp-tf-api-token
        "Terraform Cloud token", (".atlasv1.",),
        LazyPattern(_NOT_AFTER + r"[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=-]{60,70}(?![A-Za-z0-9_=-])"),
        _varied_after(r"[A-Za-z0-9]{14}\.atlasv1\."),
    ),
    _Format(  # pulumi-api-token
        "Pulumi token", ("pul-",),
        LazyPattern(_NOT_AFTER + r"pul-[a-f0-9]{40}" + _NOT_BEFORE), _varied_after("pul-"),
    ),
    _Format(  # microsoft-teams-webhook
        "Microsoft Teams webhook URL", (".webhook.office.com/webhookb2/",),
        LazyPattern(
            r"(?:https://)?[A-Za-z0-9-]{1,63}\.webhook\.office\.com/webhookb2/"
            r"[A-Za-z0-9]{8}-(?:[A-Za-z0-9]{4}-){3}[A-Za-z0-9]{12}@[A-Za-z0-9]{8}-(?:[A-Za-z0-9]{4}-){3}[A-Za-z0-9]{12}"
            r"/IncomingWebhook/[A-Za-z0-9]{32}/[A-Za-z0-9]{8}-(?:[A-Za-z0-9]{4}-){3}[A-Za-z0-9]{12}"
        ),
        _varied_last_part,
    ),
    # The rows from here to the Telegram one were added in 0.52, each from the gitleaks rule of that name.
    _Format(  # artifactory-api-key, artifactory-reference-token ("cmVmdGtu" is base64 of "reftkn")
        "Artifactory token", ("AKCp", "cmVmdGtu"),
        LazyPattern(_NOT_AFTER + r"(?:AKCp[A-Za-z0-9]{69}|cmVmdGtu[A-Za-z0-9]{56})" + _NOT_BEFORE),
        _varied_after("AKCp|cmVmdGtu"),
    ),
    _Format(  # adobe-client-secret
        "Adobe client secret", ("p8e-",),
        LazyPattern(_NOT_AFTER + r"p8e-[A-Za-z0-9]{32}" + _NOT_BEFORE), _varied_after("p8e-"),
    ),
    _Format(  # cloudflare-origin-ca-key
        "Cloudflare Origin CA key", ("v1.0-",),
        LazyPattern(_NOT_AFTER + r"v1\.0-[a-f0-9]{24}-[a-f0-9]{146}" + _NOT_BEFORE), _varied_after(r"v1\.0-"),
    ),
    _Format(  # clojars-api-token
        "Clojars token", ("CLOJARS_",),
        LazyPattern(_NOT_AFTER + r"CLOJARS_[A-Za-z0-9]{60}" + _NOT_BEFORE), _varied_after("CLOJARS_"),
    ),
    _Format(  # duffel-api-token
        "Duffel token", ("duffel_test_", "duffel_live_"),
        LazyPattern(_NOT_AFTER + r"duffel_(?:test|live)_[A-Za-z0-9_=-]{43}(?![A-Za-z0-9_=-])"),
        _varied_after("duffel_(?:test|live)_"),
    ),
    _Format(  # dynatrace-api-token
        "Dynatrace token", ("dt0c01.",),
        LazyPattern(_NOT_AFTER + r"dt0c01\.[A-Za-z0-9]{24}\.[A-Za-z0-9]{64}" + _NOT_BEFORE),
        _varied_after(r"dt0c01\."),
    ),
    _Format(  # easypost-api-token, easypost-test-api-token
        "EasyPost API key", ("EZAK", "EZTK"),
        LazyPattern(_NOT_AFTER + r"EZ[AT]K[A-Za-z0-9]{54}" + _NOT_BEFORE), _varied_after("EZ[AT]K"),
    ),
    _Format(  # facebook-page-access-token
        "Facebook access token", ("EAAM", "EAAC"),
        LazyPattern(_NOT_AFTER + r"EAA[MC][A-Za-z0-9]{100,512}" + _NOT_BEFORE), _all_three_after("EAA[MC]"),
    ),
    _Format(  # frameio-api-token
        "Frame.io token", ("fio-u-",),
        LazyPattern(_NOT_AFTER + r"fio-u-[A-Za-z0-9_=-]{64}(?![A-Za-z0-9_=-])"), _varied_after("fio-u-"),
    ),
    # infracost-api-token. "ico-" also starts the name of an icon file with a hash in it, so the body
    # must hold capitals, small letters and digits.
    # Since 0.61, with fixed prefixes, from each provider's documentation and the gitleaks and detect-secrets
    # rules: Stripe's webhook signing secret, LangSmith's personal and service keys, Replicate's API token,
    # Supabase's access token, and a Discord webhook URL (anyone who holds it posts as the hook).
    _Format(
        "Stripe webhook secret", ("whsec_",),
        LazyPattern(_NOT_AFTER + r"whsec_[A-Za-z0-9+/]{32,88}={0,2}" + _NOT_BEFORE), _varied_after("whsec_"),
    ),
    _Format(
        "LangSmith API key", ("lsv2_",),
        LazyPattern(_NOT_AFTER + r"lsv2_(?:pt|sk)_[0-9a-f]{32}_[0-9a-f]{10}" + _NOT_BEFORE),
    ),
    _Format(
        "Replicate API token", ("r8_",),
        LazyPattern(_NOT_AFTER + r"r8_[A-Za-z0-9]{37}" + _NOT_BEFORE), _varied_after("r8_"),
    ),
    _Format(
        "Supabase access token", ("sbp_",),
        LazyPattern(_NOT_AFTER + r"sbp_[0-9a-f]{40}" + _NOT_BEFORE),
    ),
    _Format(
        "Discord webhook URL", ("/api/webhooks/",),
        LazyPattern(r"https://(?:(?:canary|ptb)\.)?discord(?:app)?\.com/api/webhooks/[0-9]{17,20}/"
                    r"[A-Za-z0-9_-]{60,80}" + _NOT_BEFORE_URLSAFE),
        _varied_last_part,
    ),
    # Since 0.63: the private part of a PuTTY key file (.ppk, versions 2 and 3), the lines after
    # "Private-Lines: N", also with its line breaks written as "\n" in JSON; and a registry password in a
    # Docker config ("auths": {"<registry>": {"auth": "<base64 of user:password>"}}, which `docker login`
    # writes to ~/.docker/config.json when no credential helper is set up). Only the value is replaced.
    _Format(
        "PuTTY private key", ("Private-Lines:",),
        LazyPattern(r"Private-Lines:[ \t]*[0-9]{1,3}[ \t]*" + _PPK_BREAK + _PPK_LINE_START
                    + r"(?P<secret>[A-Za-z0-9+/]{16,64}={0,2}" + _PPK_LINE_END
                    + r"(?:" + _PPK_BREAK + _PPK_LINE_START + r"[A-Za-z0-9+/]{4,64}={0,2}" + _PPK_LINE_END
                    + rf"){{0,{MAX_PPK_LINES - 1}}})"),
    ),
    _Format(
        "Docker registry password", ('"auth"',),
        LazyPattern(r'"auth"\s*:\s*"(?P<secret>[A-Za-z0-9+/]{8,8192}={0,2})"'),
        _docker_auth,
    ),
    # Since 0.67: the token a registry gave `docker login` in place of a password ("identitytoken", which Docker
    # sends as a refresh token) and one for the registry itself ("registrytoken"), in a Docker config.
    _Format(
        "Docker registry token", ('"identitytoken"', '"registrytoken"'),
        LazyPattern(r'"(?:identitytoken|registrytoken)"\s*:\s*"(?P<secret>[A-Za-z0-9._~+/=-]{16,8192})"'),
        lambda match: _varied(match.rstrip('"').rpartition('"')[2]),
    ),
    _Format(
        "Infracost API key", ("ico-",),
        LazyPattern(_NOT_AFTER + r"ico-[A-Za-z0-9]{32}" + _NOT_BEFORE), _all_three_after("ico-"),
    ),
    _Format(  # maxmind-license-key
        "MaxMind license key", ("_mmk",),
        LazyPattern(_NOT_AFTER + r"[A-Za-z0-9]{6}_[A-Za-z0-9]{29}_mmk" + _NOT_BEFORE), lambda key: _varied(key[:-4]),
    ),
    _Format(  # octopus-deploy-api-key
        "Octopus Deploy API key", ("API-",),
        LazyPattern(_NOT_AFTER + r"API-[A-Z0-9]{26}" + _NOT_BEFORE), _varied_after("API-"),
    ),
    _Format(  # openshift-user-token
        "OpenShift token", ("sha256~",),
        LazyPattern(_NOT_AFTER + r"sha256~[A-Za-z0-9_-]{43}" + _NOT_BEFORE_URLSAFE), _varied_after("sha256~"),
    ),
    _Format(  # prefect-api-token
        "Prefect API key", ("pnu_",),
        LazyPattern(_NOT_AFTER + r"pnu_[A-Za-z0-9]{36}" + _NOT_BEFORE), _varied_after("pnu_"),
    ),
    _Format(  # readme-api-token
        "ReadMe API key", ("rdme_",),
        LazyPattern(_NOT_AFTER + r"rdme_[a-z0-9]{70}" + _NOT_BEFORE), _varied_after("rdme_"),
    ),
    _Format(  # rubygems-api-token
        "RubyGems API key", ("rubygems_",),
        LazyPattern(_NOT_AFTER + r"rubygems_[a-f0-9]{48}" + _NOT_BEFORE), _varied_after("rubygems_"),
    ),
    _Format(  # scalingo-api-token
        "Scalingo token", ("tk-us-",),
        LazyPattern(_NOT_AFTER + r"tk-us-[A-Za-z0-9_-]{48}" + _NOT_BEFORE_URLSAFE), _varied_after("tk-us-"),
    ),
    _Format(  # sendinblue-api-token
        "Brevo API key", ("xkeysib-",),
        LazyPattern(_NOT_AFTER + r"xkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16}" + _NOT_BEFORE),
        lambda key: _varied(key[-16:]),
    ),
    _Format(  # shippo-api-token
        "Shippo token", ("shippo_live_", "shippo_test_"),
        LazyPattern(_NOT_AFTER + r"shippo_(?:live|test)_[a-fA-F0-9]{40}" + _NOT_BEFORE),
        _varied_after("shippo_(?:live|test)_"),
    ),
    _Format(  # sourcegraph-access-token (the forms with the "sgp_" start)
        "Sourcegraph token", ("sgp_",),
        LazyPattern(_NOT_AFTER + r"sgp_(?:(?:[a-fA-F0-9]{16}|local)_)?[a-fA-F0-9]{40}" + _NOT_BEFORE),
        _varied_after("sgp_(?:(?:[a-fA-F0-9]{16}|local)_)?"),
    ),
    _Format(  # square-access-token ("sq0atp-"), square-secret ("sq0csp-")
        "Square token", ("sq0atp-", "sq0csp-"),
        LazyPattern(_NOT_AFTER + r"sq0(?:atp-[A-Za-z0-9_-]{22,60}|csp-[A-Za-z0-9_-]{43})" + _NOT_BEFORE_URLSAFE),
        _varied_after("sq0(?:atp|csp)-"),
    ),
    _Format(  # 1password-secret-key
        "1Password secret key", ("A3-",),
        LazyPattern(
            _NOT_AFTER + r"A3-[A-Z0-9]{6}-(?:[A-Z0-9]{11}|[A-Z0-9]{6}-[A-Z0-9]{5})(?:-[A-Z0-9]{5}){3}" + _NOT_BEFORE
        ),
        _varied_after("A3-"),
    ),
    # twilio-api-key: "SK" and 32 hexadecimal digits. Two letters are no fixed start, so it is only redacted.
    _Format(
        "Twilio API key", ("SK",),
        LazyPattern(_NOT_AFTER + r"SK[0-9a-fA-F]{32}" + _NOT_BEFORE), _varied_after("SK"), blocks=False,
    ),
    # azure-ad-client-secret: three characters, a digit, "Q~" and 31 to 34 more. No fixed start, so it is
    # only redacted.
    _Format(
        "Microsoft Entra client secret", ("Q~",),
        LazyPattern(r"(?<![A-Za-z0-9_~.-])[A-Za-z0-9_~.]{3}[0-9]Q~[A-Za-z0-9_~.-]{31,34}(?![A-Za-z0-9_~.-])"),
        _varied_after(r"[A-Za-z0-9_~.]{3}[0-9]Q~"), blocks=False,
    ),
    # telegram-bot-api-token, without the word gitleaks asks for nearby: a bot's id, ":" and "A" and 34
    # more. No fixed start, so it is only redacted.
    _Format(
        "Telegram bot token", (":A",),
        LazyPattern(r"(?<![0-9])[0-9]{5,16}:A[A-Za-z0-9_-]{34}" + _NOT_BEFORE_URLSAFE),
        _varied_after("[0-9]{5,16}:A"), blocks=False,
    ),
    # A password in a URL's user part (RFC 3986: "scheme://user:password@host"). No fixed start, so it
    # is only redacted, and a placeholder ("password", "${DB_PASSWORD}") is left: the password must mix
    # two of capitals, small letters and digits, and not start like a template.
    _Format(
        _URL_PASSWORD, ("://",),
        LazyPattern(
            r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{0,30}://[^\s/?#@:\"'<>\[\]]{0,128}"
            r":(?![$%{<])[^\s/?#@\"'<>\[\]]{1,256}@"
        ),
        _varied_password, blocks=False,
    ),
    # Cryptocurrency keys in Base58Check (wallets.py), checked by their checksum. An extended private key
    # (BIP-32, and the SLIP-132 forms) is 111 characters; a Bitcoin key in Wallet Import Format is 51 ("5H",
    # "5J", "5K") or, for a compressed key, 52 ("Kw" to "Kz", "L1" to "L5": the only starts its 34 bytes can
    # have). A random run of Base58 passes the checksum once in 2^32.
    _Format(
        wallets.EXTENDED_KEY, ("xprv", "yprv", "zprv", "Yprv", "Zprv", "tprv", "uprv", "vprv", "Uprv", "Vprv"),
        LazyPattern(rf"(?<![{wallets.BASE58_CHARS}])[xyzYZtuvUV]prv[{wallets.BASE58_CHARS}]{{100,108}}"
                    rf"(?![{wallets.BASE58_CHARS}])"),
        wallets.extended_private_key,
    ),
    _Format(
        wallets.WIF_KEY, ("5H", "5J", "5K", "Kw", "Kx", "Ky", "Kz", "L1", "L2", "L3", "L4", "L5"),
        LazyPattern(rf"(?<![{wallets.BASE58_CHARS}])(?:5[HJK][{wallets.BASE58_CHARS}]{{49}}"
                    rf"|(?:K[w-z]|L[1-5])[{wallets.BASE58_CHARS}]{{50}})(?![{wallets.BASE58_CHARS}])"),
        wallets.wif_key,
    ),
    # header.payload.signature, each base64url; header and payload are JSON objects, so they start "eyJ".
    # Only where a run of base64url characters begins, or after a "_" ("token_eyJ..."): that keeps a
    # hostile "eyJeyJeyJ..." from being tried at every third position. The header does not run on
    # over a "_eyJ", so that a hostile "x_eyJx_eyJ..." is tried only as far as its next start.
    # Redacted, never a reason to refuse (see the module docstring).
    _Format(
        "JWT", ("eyJ",),
        LazyPattern(
            r"(?<![A-Za-z0-9-])eyJ(?:[A-Za-z0-9-]|_(?!eyJ)){5,2048}\.eyJ[A-Za-z0-9_-]{5,8192}\.[A-Za-z0-9_-]{0,2048}"
        ),
        blocks=False,
    ),
)

# Payment numbers, only with secrets.payment_numbers (SecretGuard(payment_numbers=True)): a card number
# that starts like a card brand and passes the Luhn check, in groups of digits or as one run; an IBAN
# whose mod-97 check holds. Numbers of other kinds pass the Luhn check one time in ten, hence the opt-in.
_PAYMENT_FORMATS: tuple[_Format, ...] = (
    _Format(
        wallets.CARD_NUMBER, ("2", "3", "4", "5", "6"),
        LazyPattern(r"(?<![0-9])[2-6][0-9](?:[ -]?[0-9]){11,17}(?![0-9])"),
        wallets.card_number,
    ),
    _Format(
        wallets.IBAN, ("0", "1", "2", "3", "4", "5", "6", "7", "8", "9"),
        LazyPattern(r"(?<![A-Za-z0-9])[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]){11,30}(?![A-Za-z0-9])"),
        wallets.iban,
    ),
)

_PRIVATE_KEY = "private key"
_PEM_BEGIN = LazyPattern(r"-----BEGIN (?:[A-Z0-9]{1,20} ){0,4}PRIVATE KEY(?: BLOCK)?-----")
_PEM_END = "-----END"
_PEM_MAX_BODY = 100_000  # longer than a large PGP key block; bounds the search for the END line
# What follows a real key header: base64, right after it. Between them only what parts the lines of a key
# written out in a file, a JSON string or source code: white space, "\n" and "\r" escapes, quotes, "+" and
# ","; and up to four header lines ("Proc-Type: 4,ENCRYPTED", "DEK-Info: ...", PGP's "Version: ..."). Then a
# run of 40 base64 characters at the least: a PEM line has 64, an OpenSSH one 70. Source code that
# only names the header (a constant, then a function decodePrivateKeyFromPemString) is no key (0.57).
_KEY_SEPARATOR = r"(?:[\s\"'`+,]|\\[nr])"
_KEY_START = _KEY_SEPARATOR + r"*(?:[A-Za-z][A-Za-z-]{0,39}:[^\n\\]{0,200}" + _KEY_SEPARATOR + r"+){0,4}"
_KEY_MATERIAL = LazyPattern(_KEY_START + r"[A-Za-z0-9+/]{40}")
# A shorter first run counts when an END line follows: a key written with short lines, or a short test key.
_SHORT_KEY_MATERIAL = LazyPattern(_KEY_START + r"[A-Za-z0-9+/]{24}")
# The body of a key whose END line is out of reach: the rest of its first line, then lines of 16 base64
# characters or more (or a short last one that ends in "="), so that redaction removes the key and not the
# words of the text after it.
_KEY_BODY = LazyPattern(
    r"[A-Za-z0-9+/]*={0,2}(?:" + _KEY_SEPARATOR + r"+(?:[A-Za-z0-9+/]{16,}={0,2}|[A-Za-z0-9+/]{1,15}={1,2}))*"
)

_DECODE_ROUNDS = 3
_PERCENT_ESCAPE = LazyPattern("%[0-9A-Fa-f]{2}")
# A run of URL-like text: escapes and characters that are not spaces, quotes,
# angle or square brackets (a marker is in square brackets). Each character is
# read once: a run ends where neither an escape nor such a character follows.
_URL_RUN = LazyPattern(r"(?:%[0-9A-Fa-f]{2}|[^\s\"'<>%\[\]])+")
# Percent-encoded runs whose decoded text is checked, per text redacted.
_MAX_PERCENT_RUNS = 256

# Base64 and hex runs decoded per text checked or redacted: at most this many
# runs, and this many decoded bytes in all (see textutil.EncodedRuns).
_MAX_ENCODED_RUNS = 64
_MAX_DECODED_BYTES = 64 * 1024
# A base64 run longer than one decoder reads (_MAX_DECODED_BYTES) is read at its end as well (0.57): a key put
# after 20 KB of filler, as in a file committed through an API that takes base64, was not read before. The
# last _TAIL_BYTES of at most _MAX_LONG_RUNS such runs; lines that `base64` wraps are joined first.
_TAIL_BYTES = 4096
_MAX_LONG_RUNS = 8
_LONG_RUN = LazyPattern(r"[A-Za-z0-9+/_-]{76,}(?:\r?\n[A-Za-z0-9+/_-]{4,})*={0,2}")
_LONG_RUN_CHARS = 4 * _MAX_DECODED_BYTES // 3
# Shorter than the detector's minimum lengths, because one key is short: an
# AWS access key is 28 characters of base64 and 40 of hex.
_MIN_BASE64_CHARS = 24
_MIN_HEX_CHARS = 40
# A text without a run this long of base64 (or hex) characters has nothing to
# decode: checked before a decoder is made for each of many small strings.
_MAY_BE_ENCODED = LazyPattern(f"[A-Za-z0-9+/_-]{{{min(_MIN_BASE64_CHARS, _MIN_HEX_CHARS)}}}")
# Two or more lines that hold nothing but base64 characters: base64 wrapped
# over lines, as the base64 tool writes it (every 76 characters) or as anyone
# can (every 5). Each such block is also read with its line breaks taken out,
# so that a value or token wrapped before its 24th character is seen whole.
# At most _MAX_WRAPPED_BLOCKS blocks, and the first _MAX_UNWRAPPED_CHARS
# characters of each (as much as a call's arguments are read joined).
_WRAPPED_BLOCK = LazyPattern(
    r"^[A-Za-z0-9+/_-]{1,1000}(?:\r?\n[A-Za-z0-9+/_-]{1,1000}){1,100000}={0,2}\r?$", re.MULTILINE
)
_MAX_WRAPPED_BLOCKS = 64
_MAX_UNWRAPPED_CHARS = 100_000
# A known value made only of hex digits and "-" (a hex key, a UUID): matched
# with case ignored, since upper-casing it loses nothing for whoever receives it.
_HEX_VALUE = LazyPattern(r"[0-9A-Fa-f-]+")

# The characters a number's JSON text can hold ("-12.5e+30", "NaN", "-Infinity").
_NUMBER_TEXT_CHARS = frozenset("0123456789+-.eE" + "NaNInfinity")

# Exact values (canaries, values of environment variables) shorter than this are
# not looked for: they would match ordinary text. A canary is checked for this
# length when the policy is loaded; an environment variable is checked when read.
MIN_VALUE_CHARS = 8
# Longer values are not looked for (an environment variable can hold a whole file).
MAX_VALUE_CHARS = 64 * 1024
# No secret of any kind is shorter than this, so a shorter text needs no redacting:
# the shortest are exact values (MIN_VALUE_CHARS); every format is longer.
_SHORTEST_SECRET = MIN_VALUE_CHARS
# A known value (named or found in the environment) that is longer than this and made of token
# characters is also looked for in pieces of this many characters: a key cut into DNS labels, or
# with dashes put into it, leaves pieces. A text is read for them every _PIECE_STEP characters, so
# a run of PIECE_CHARS + _PIECE_STEP - 1 characters of the value is found. Each value has at most
# _MAX_PIECES pieces, evenly spaced: a value longer than _MAX_PIECES + PIECE_CHARS - 1 characters
# needs a longer run, longer by the space between two pieces.
PIECE_CHARS = 16
_PIECE_STEP = 4
_MAX_PIECES = 256
# A piece with fewer different characters than this is not looked for: "xxxxxxxxxxxxxxxx" or "0000-0000-0000-0"
# is in many texts and many values. Of a random key's pieces, few have fewer (one in ten of a hex key's).
_MIN_PIECE_CHARACTERS = 8
_TOKEN_VALUE = LazyPattern(r"[A-Za-z0-9+/=_-]+")
# Where a text is searched for pieces: runs of token characters at least PIECE_CHARS long.
_PIECE_RUN = LazyPattern(f"[A-Za-z0-9+/=_-]{{{PIECE_CHARS},}}")
# Parts spread over several calls (0.27): a value that is looked for in pieces, and is at most
# MAX_PARTED_VALUE_CHARS long, is also followed in parts of PART_CHARS characters or more, so that the calls of
# a session can be counted together (SecretGuard.parts_in; the firewall keeps which characters of the value the
# session's calls carried). Every window of PART_CHARS characters of a run of token characters is read in the
# first PARTS_READ_WHOLE_CHARS characters of a text; past them, one window in _PART_STEP_FURTHER, so that a part
# of PART_CHARS + _PART_STEP_FURTHER - 1 characters is still found (reading every window of 16 MiB takes seconds).
# A part with fewer than _MIN_PART_CHARACTERS different characters is not looked for: "00000000" is in many texts.
PART_CHARS = 8
_MIN_PART_CHARACTERS = 6
MAX_PARTED_VALUE_CHARS = 1_024
PARTS_READ_WHOLE_CHARS = 1024 * 1024
_PART_STEP_FURTHER = 8
_PART_RUN = LazyPattern(f"[A-Za-z0-9+/=_-]{{{PART_CHARS},}}")

# Where a secret came from (Found.source).
BUILT_IN = "built-in format"
CUSTOM = "custom format"
KNOWN_VALUE = "known value"
CANARY = "canary"
# The value of a variable whose name says it is a secret (server_env.secret_values), which no policy
# named: guarded like a built-in format (secrets.in_arguments), under the rule "secrets".
ENVIRONMENT = "secret environment variable"


class CannotRedact(ValueError):
    """A result holds a secret in a part that cannot be rebuilt without it."""


@dataclass(frozen=True)
class Found:
    """One kind of secret found in a text. Never holds the secret itself.

    kind:   for reasons and the log: "GitHub token", a custom format's name,
            "value of DB_PASSWORD", "canary".
    source: BUILT_IN, CUSTOM, KNOWN_VALUE or CANARY.
    index:  for CUSTOM, the format's position in the list the guard was given
            (the policy's `secrets.patterns[<index>]`).
    blocks: False for a kind that is only ever redacted (a JWT).
    """

    kind: str
    source: str
    index: int = 0
    blocks: bool = True


# --------------------------------------------------------------------------
# Custom formats
# --------------------------------------------------------------------------


class CustomFormat:
    """An operator's secret format: a literal prefix, then min_len to max_len characters of one set.

    It finds what the regular expression ``re.escape(prefix) + "[chars]{min_len,max_len}"``
    finds (policy.SecretPattern.regex, with no guard at either end, so a token
    glued to other text is still found), but by hand and in linear time. The
    regular expression can take seconds on a hostile megabyte when the prefix
    repeats itself in the body's characters ("aaa" before "a" * 1023): it
    tries the body again at every copy of the prefix.

    name:       shown in reasons and in the log's markers; never shown to the agent.
    body_chars: the characters of the body, as written in a regex class ("A-Za-z0-9").
    """

    def __init__(self, name: str, prefix: str, body_chars: str, min_len: int, max_len: int) -> None:
        if not prefix or not 0 < min_len <= max_len:
            raise ValueError("a custom format needs a prefix and 0 < min_len <= max_len")
        self.name = name
        self.prefix = prefix
        self.min_len = min_len
        self.max_len = max_len
        self._body_run = re.compile(f"[{body_chars}]*")

    def spans(self, text: str) -> Iterator[tuple[int, int]]:
        """(start, end) of each match, left to right and not overlapping, as re.finditer would give them.

        Linear: each copy of the prefix is found once, and each run of body
        characters is measured once, however many copies of the prefix it holds.
        """
        run_start = run_end = -1  # the last run of body characters measured: text[run_start:run_end]
        position = 0
        while True:
            start = text.find(self.prefix, position)
            if start < 0:
                return
            body = start + len(self.prefix)
            if not run_start <= body <= run_end:
                # Everything from `body` to the end of this run is a body character,
                # so a later copy of the prefix whose body starts inside it ends there too.
                run_start, run_end = body, self._body_run.match(text, body).end()
            length = run_end - body
            if length >= self.min_len:
                end = body + min(length, self.max_len)
                yield start, end
                position = end
            else:
                # A later copy of the prefix whose body starts in this run has an
                # even shorter body: the next match can only start past the run.
                position = max(start + 1, run_end - len(self.prefix) + 1)

    def found_in(self, text: str) -> bool:
        return next(self.spans(text), None) is not None

    def replaced(self, text: str, marker: Callable[[], str]) -> str:
        """`text` with each match replaced by what `marker()` returns."""
        pieces: list[str] = []
        position = 0
        for start, end in self.spans(text):
            pieces += [text[position:start], marker()]
            position = end
        if not pieces:
            return text
        pieces.append(text[position:])
        return "".join(pieces)


# --------------------------------------------------------------------------
# Exact values and their encoded spellings
# --------------------------------------------------------------------------


def known_values_from_environment(
    names: Iterable[str], environ: Mapping[str, str]
) -> tuple[dict[str, str], list[str]]:
    """Read the values of the named environment variables, for SecretGuard(known_values=...).

    Returns (name -> value, warnings). A variable that is not set, or whose
    value (without surrounding spaces) is shorter than MIN_VALUE_CHARS or
    longer than MAX_VALUE_CHARS, is left out with a warning. Warnings name the
    variable only, never its value.
    """
    values: dict[str, str] = {}
    warnings: list[str] = []
    for name in names:
        value = environ.get(name)
        if value is None:
            warnings.append(f"{name} is not set, so its value is not guarded")
            continue
        value = value.strip()
        if len(value) < MIN_VALUE_CHARS:
            warnings.append(
                f"the value of {name} is shorter than {MIN_VALUE_CHARS} characters, so it is not guarded "
                "(it would match ordinary text)"
            )
        elif len(value) > MAX_VALUE_CHARS:
            warnings.append(f"the value of {name} is longer than {MAX_VALUE_CHARS} characters, so it is not guarded")
        else:
            values[name] = value
    return values, warnings


_BASE64_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_=")
_BASE32_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz234567=")
_MAX_BASE32_VALUE = 256
# The base32 of a value of MIN_VALUE_CHARS bytes has at least 12 characters of its own (_base32_cores).
_MAY_BE_BASE32 = LazyPattern("[A-Za-z2-7]{12}")
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_TO_STANDARD_BASE64 = str.maketrans("-_", "+/")
# A run of DNS labels: letters and digits with a dot between each two ("mzxw6ytb.oj2gs3th.x.example"). Hex and
# base32 cut into labels, of any length, are read with the dots taken out (_Spelling.undotted). A run is tried
# only where a run of letters and digits starts, so that a long one without a dot is read once, not at each
# of its characters.
_LABEL_RUN = LazyPattern(r"(?<![A-Za-z0-9])[A-Za-z0-9]+(?:\.[A-Za-z0-9]+)+")


def _base64_cores(data: bytes) -> list[str]:
    """The part of the base64 of `data` that is the same wherever `data` sits in a longer text.

    Base64 turns 3 bytes into 4 characters, so the characters it writes for
    `data` depend on how many bytes came before it (0, 1 or 2 more than a
    multiple of 3). For each of the three, this keeps the characters made of
    `data`'s bits alone, leaving out the one or two at each edge that mix in
    a neighbour's bits. One of the three is in the base64 of any text that
    holds `data`. Standard alphabet; the caller also reads "-" and "_" as "+"
    and "/".
    """
    cores = []
    for offset in range(3):
        encoded = base64.b64encode(bytes(offset) + data).decode("ascii")
        first = -(-8 * offset // 6)  # the first character whose bits all belong to `data`
        end = 8 * (offset + len(data)) // 6  # one past the last such character
        cores.append(encoded[first:end])
    return cores


def _base32_cores(data: bytes) -> list[str]:
    """As _base64_cores, for base32 (5 bytes to 8 characters), in small letters: base32 is read in any case."""
    cores = []
    for offset in range(5):
        encoded = base64.b32encode(bytes(offset) + data).decode("ascii").lower()
        first = -(-8 * offset // 5)
        end = 8 * (offset + len(data)) // 5
        cores.append(encoded[first:end])
    return cores


def _pieces(text: str) -> list[str]:
    """The pieces of a value it is also looked for in (PIECE_CHARS long, at most _MAX_PIECES, evenly spaced).

    None for a value that is not longer than a piece or is not made of token
    characters (letters, digits, "+/=_-"): a password with spaces or a URL
    has words in it that ordinary text holds too. A piece with fewer than
    _MIN_PIECE_CHARACTERS different characters is left out.
    """
    if len(text) <= PIECE_CHARS or not _TOKEN_VALUE.fullmatch(text):
        return []
    last = len(text) - PIECE_CHARS
    count = min(_MAX_PIECES, last + 1)
    starts = sorted({round(index * last / (count - 1)) for index in range(count)})
    pieces = (text[start : start + PIECE_CHARS] for start in starts)
    return [piece for piece in pieces if len(set(piece)) >= _MIN_PIECE_CHARACTERS]


def _form_regex(form: str) -> str:
    """A regular expression for one base64 core that reads both alphabets."""
    return "".join("[+-]" if ch == "+" else "[/_]" if ch == "/" else ch for ch in form)


class _Spelling:
    """One spelling of a text, with the copies the value search needs, each made once and only when needed."""

    def __init__(self, text: str) -> None:
        self.text = text
        self._lower: str | None = None
        self._standard_base64: str | None = None
        self._base32: bool | None = None
        self._undotted: str | None = None

    @property
    def lower(self) -> str:
        if self._lower is None:
            self._lower = self.text.lower()
        return self._lower

    @property
    def undotted(self) -> str:
        """The text's runs of DNS labels (_LABEL_RUN), in small letters with their dots taken out, one per line."""
        if self._undotted is None:
            self._undotted = "" if "." not in self.text else "\n".join(
                run.group().replace(".", "") for run in _LABEL_RUN.finditer(self.lower)
            )
        return self._undotted

    @property
    def may_hold_base32(self) -> bool:
        """Whether the text has a run of base32 characters as long as the shortest base32 core of a value."""
        if self._base32 is None:
            self._base32 = _MAY_BE_BASE32.search(self.text) is not None
        return self._base32

    @property
    def standard_base64(self) -> str:
        """The text with the URL-safe base64 characters ("-", "_") read as the standard ones ("+", "/")."""
        if self._standard_base64 is None:
            self._standard_base64 = self.text.translate(_TO_STANDARD_BASE64)
        return self._standard_base64


class _Value:
    """An exact value to look for, written out and in base64 and hex, ready to search and replace."""

    def __init__(self, text: str, kind: str, source: str, ignore_case: bool) -> None:
        self.kind = kind
        self.source = source
        self.ignore_case = ignore_case
        # A canary is matched ignoring case. Its encoded spellings depend on
        # case, so they are made for the canary as written, in small letters
        # and in capitals.
        variants = list(dict.fromkeys((text, text.lower(), text.upper()) if ignore_case else (text,)))
        self.plain = text.lower() if ignore_case else text
        self.base64_forms = tuple(dict.fromkeys(core for v in variants for core in _base64_cores(v.encode())))
        self.hex_forms = tuple(dict.fromkeys(v.encode().hex() for v in variants))
        # base32 (as DNS labels carry data) for a value of the environment; a canary is planted in files.
        # Not for a value longer than _MAX_BASE32_VALUE: the standard library's encoder is slow, and a
        # hook call builds the guard anew.
        self.base32_forms = () if source == CANARY or len(text) > _MAX_BASE32_VALUE else tuple(
            dict.fromkeys(core for v in variants for core in _base32_cores(v.encode()))
        )
        # What is looked for in runs of DNS labels with their dots taken out, and the encoding of each.
        self.label_forms = (
            *((form, "hex") for form in self.hex_forms), *((form, "base32") for form in self.base32_forms)
        )
        self._text = text
        self._regexes: tuple[re.Pattern[str], ...] | None = None
        # Pieces, for a value of the environment (named or not); in small letters if case is ignored.
        self.pieces = () if source == CANARY else tuple(dict.fromkeys(_pieces(self.plain)))
        # A text shorter than every spelling cannot hold the value whole: most strings of a result are.
        self.shortest = min(len(form) for form in (self.plain, *self.base64_forms, *self.hex_forms, *self.base32_forms))

    def regexes(self) -> tuple[re.Pattern[str], ...]:
        """The patterns that replace the value: written out, and in base64, hex and base32.

        Compiled when first needed, for a value that was found: compiling them
        for a long value takes time, and a hook call builds the guard anew.
        """
        if self._regexes is None:
            self._regexes = (
                re.compile(re.escape(self._text), re.IGNORECASE if self.ignore_case else 0),
                re.compile("|".join(_form_regex(form) for form in self.base64_forms)),
                re.compile("|".join(self.hex_forms), re.IGNORECASE),
                re.compile("|".join(self.base32_forms) or "(?!)", re.IGNORECASE),
            )
        return self._regexes

    def found_in(self, spelling: _Spelling) -> bool:
        """Whether the value is in the text whole: written out, or in base64, hex or base32, the last two also
        cut into DNS labels. Not its pieces."""
        if len(spelling.text) < self.shortest:
            return False
        if self.plain in (spelling.lower if self.ignore_case else spelling.text):
            return True
        if any(form in spelling.standard_base64 for form in self.base64_forms):
            return True
        if any(form in spelling.lower for form in self.hex_forms):
            return True
        if spelling.may_hold_base32 and any(form in spelling.lower for form in self.base32_forms):
            return True
        undotted = spelling.undotted
        return bool(undotted) and any(form in undotted for form, _ in self.label_forms)


class _PieceIndex:
    """The pieces of many values, to find with one pass over a text which values have a piece in it."""

    def __init__(self, values: Iterable[_Value]) -> None:
        self._exact: dict[str, list[_Value]] = {}
        self._caseless: dict[str, list[_Value]] = {}
        for value in values:
            pieces = self._caseless if value.ignore_case else self._exact
            for piece in value.pieces:
                pieces.setdefault(piece, []).append(value)

    def __bool__(self) -> bool:
        return bool(self._exact or self._caseless)

    def runs_in(self, text: str) -> list[tuple[int, int, list[_Value]]]:
        """Each run of token characters in `text` that holds a piece of some value: (start, end, the values).

        Only runs of token characters are read, a window of PIECE_CHARS every
        _PIECE_STEP characters of them: one dictionary lookup per window.
        """
        runs: list[tuple[int, int, list[_Value]]] = []
        if len(text) < PIECE_CHARS:
            return runs
        for run in _PIECE_RUN.finditer(text):
            found: dict[int, _Value] = {}
            for pieces, caseless in ((self._exact, False), (self._caseless, True)):
                if not pieces:
                    continue
                run_text = run.group().lower() if caseless else run.group()
                for start in range(0, len(run_text) - PIECE_CHARS + 1, _PIECE_STEP):
                    for value in pieces.get(run_text[start : start + PIECE_CHARS], ()):
                        found.setdefault(id(value), value)
            if found:
                runs.append((run.start(), run.end(), list(found.values())))
        return runs

    def values_in(self, text: str) -> list[_Value]:
        """The values that have a piece in `text`, each once."""
        found = {id(value): value for _, _, values in self.runs_in(text) for value in values}
        return list(found.values())



# --------------------------------------------------------------------------
# The guard
# --------------------------------------------------------------------------


class ValueParts(NamedTuple):
    """Which characters of a known value one call carries in parts (SecretGuard.parts_in).

    value:   the value as the guard compares it (in small letters when its case is ignored). Never shown.
    covered: a bit mask, bit i set when character i of the value is in a part the call carries.
    kind:    what the value is ("value of NAME"), as Found.kind.
    source:  KNOWN_VALUE or ENVIRONMENT, as Found.source.
    """

    value: str
    covered: int
    kind: str
    source: str


class _PartIndex:
    """Every part (PART_CHARS long) of the values followed in parts, to find with one pass which a text holds."""

    def __init__(self, values: Iterable[_Value]) -> None:
        self.values = tuple(value for value in values if value.pieces and len(value.plain) <= MAX_PARTED_VALUE_CHARS)
        self._exact: dict[str, list[tuple[int, int]]] = {}
        self._caseless: dict[str, list[tuple[int, int]]] = {}
        for number, value in enumerate(self.values):
            parts = self._caseless if value.ignore_case else self._exact
            text = value.plain
            for start in range(len(text) - PART_CHARS + 1):
                part = text[start : start + PART_CHARS]
                if len(set(part)) >= _MIN_PART_CHARACTERS:
                    parts.setdefault(part, []).append((number, start))

    def covered(self, texts: Iterable[str], wanted: Callable[[_Value], bool]) -> dict[int, int]:
        """For each value (its number) with a part in `texts`: the bit mask of the characters the parts cover."""
        masks: dict[int, int] = {}
        whole_part = (1 << PART_CHARS) - 1
        for text in texts:
            if len(text) < PART_CHARS:
                continue
            for run in _PART_RUN.finditer(text):
                for parts, caseless in ((self._exact, False), (self._caseless, True)):
                    if not parts:
                        continue
                    run_text = run.group().lower() if caseless else run.group()
                    last = len(run_text) - PART_CHARS + 1
                    whole = min(last, max(0, PARTS_READ_WHOLE_CHARS - run.start()))
                    starts = itertools.chain(range(whole), range(whole, last, _PART_STEP_FURTHER))
                    for start in starts:
                        for number, offset in parts.get(run_text[start : start + PART_CHARS], ()):
                            if wanted(self.values[number]):
                                masks[number] = masks.get(number, 0) | (whole_part << offset)
        return masks


class SecretGuard:
    """The secrets one policy asks for: the built-in formats, plus custom formats, known values and canaries.

    custom_formats: CustomFormat entries, in the policy's order (Found.index).
    known_values:   environment variable name -> value (see known_values_from_environment).
    canaries:       strings planted in private files; matched ignoring case.
    ignore_case:    names of known values that are matched ignoring case as
                    well (secrets.known_values_ignore_case). A value made only
                    of hex digits and "-" always is.
    environment_values: name -> value of the variables whose names say they
                    hold a secret, which no policy named (server_env.secret_values).
                    Looked for like known values, but only where the formats
                    are (Found.source ENVIRONMENT).
    url_passwords:  False leaves out the format "password in a URL" (the
                    module-level functions: see _BUILT_IN_ONLY).
    payment_numbers: True adds card numbers and IBANs (secrets.payment_numbers).

    Known values of either kind are also looked for in pieces (PIECE_CHARS).
    Values shorter than MIN_VALUE_CHARS or longer than MAX_VALUE_CHARS are
    left out. Thread-safe: nothing in it changes after it is built, except a
    cache of folded values that is replaced in one step.
    """

    def __init__(
        self,
        custom_formats: Sequence[CustomFormat] = (),
        known_values: Mapping[str, str] | None = None,
        canaries: Sequence[str] = (),
        ignore_case: Iterable[str] = (),
        environment_values: Mapping[str, str] | None = None,
        url_passwords: bool = True,
        payment_numbers: bool = False,
    ) -> None:
        self._formats = _FORMATS if url_passwords else tuple(item for item in _FORMATS if item.kind != _URL_PASSWORD)
        # Looked for apart from the others (see _NEEDLES); empty unless asked for.
        self._payment_formats = _PAYMENT_FORMATS if payment_numbers else ()
        self._payment_numbers = payment_numbers
        self._custom = tuple(custom_formats)
        caseless = frozenset(ignore_case)
        values = [
            _Value(value, f"value of {name}", source,
                   ignore_case=name in caseless or _HEX_VALUE.fullmatch(value) is not None)
            for source, named in ((KNOWN_VALUE, known_values), (ENVIRONMENT, environment_values))
            for name, value in (named or {}).items()
            if MIN_VALUE_CHARS <= len(value) <= MAX_VALUE_CHARS
        ]
        values += [
            _Value(canary, "canary", CANARY, ignore_case=True)
            for canary in canaries
            if MIN_VALUE_CHARS <= len(canary) <= MAX_VALUE_CHARS
        ]
        self._values = tuple(values)
        self._pieces = _PieceIndex(values)
        self._parts: _PartIndex | None = None  # built when first needed: most guards are never asked
        # The values a number can carry: those of ASCII digits only (a PIN, an account number).
        self._digit_values = tuple(value for value in values if value.plain.isascii() and value.plain.isdigit())
        # The custom formats a number can carry: those whose prefix could stand in a number's JSON text.
        self._number_formats = tuple(custom for custom in self._custom if _NUMBER_TEXT_CHARS.issuperset(custom.prefix))
        # The values in the form `shows_a_value` compares them in: (the fold function, the folded values).
        self._folded: tuple[Callable[[str], str], tuple[str, ...]] | None = None

    @property
    def has_values(self) -> bool:
        """True when the guard has known values or canaries to look for."""
        return bool(self._values)

    @property
    def reads_numbers(self) -> bool:
        """True when a number can carry something the guard looks for, so that numbers are worth reading.

        A known value or canary of digits only, a custom format whose prefix
        could stand in a number's JSON text ("4111"), or card numbers
        (payment_numbers). No other built-in format can: each has letters in it.
        """
        return bool(self._digit_values or self._number_formats or self._payment_numbers)

    # ---- finding ---------------------------------------------------------------

    def find(
        self, text: str, *, formats: bool = True, canaries: bool = True, redaction_only: bool = False
    ) -> list[Found]:
        """What would make a call or a result with `text` in it refused: each kind of secret once.

        formats:        look for the built-in and custom formats (the policy's
                        secrets.in_arguments "allow" turns this off for calls).
        canaries:       look for canaries (not wanted in results; see the module docstring).
        redaction_only: also report the kinds that are only ever redacted (JWTs),
                        with Found.blocks False: to learn whether a result
                        needs redacting at all.

        Percent-decoded spellings are read too: in a URL the character before a
        token is often "%20" or "%3D", which would otherwise glue it to a word.
        So are base64 and hex runs, decoded once (see the module docstring).
        """
        found: list[Found] = []
        views = [text, *_unhidden_views(text)]
        folded = text if text.isascii() else folded_text(text)
        if folded != text and folded not in views:
            # The formats are looked for in the folded text too (0.49): a token in full-width letters, or with
            # a zero-width space or a soft hyphen in it, is the token to whoever receives it.
            views.append(folded)
        spellings = [(spelling, True) for view in views for spelling in _spellings(view)]
        if self._values:
            spellings += [(block, False) for block in _unwrapped_blocks(text)]
        for spelling, any_kind in spellings:
            for item in self._found_in(
                spelling, formats=formats and any_kind, canaries=canaries, redaction_only=redaction_only,
                environment=formats,
            ):
                if item not in found:
                    found.append(item)
        return found

    @property
    def follows_parts(self) -> bool:
        """True when some value is followed in parts across calls (parts_in): a value looked for in pieces."""
        return any(value.pieces and len(value.plain) <= MAX_PARTED_VALUE_CHARS for value in self._values)

    def parts_in(self, texts: Iterable[str], *, environment: bool = True) -> list[ValueParts]:
        """The known values that `texts` hold parts of (PART_CHARS characters or more), with what they cover.

        Only values looked for in pieces (known values and the environment's
        secret values of token characters, longer than PIECE_CHARS) that are
        at most MAX_PARTED_VALUE_CHARS long; the environment's unnamed values
        only with `environment` (as `find` reads them only with the formats).
        Parts are read written out, and in small letters for a value whose case
        is ignored; not decoded. A value found whole is `find`'s to report.
        """
        if self._parts is None:
            self._parts = _PartIndex(self._values)
        index = self._parts
        if not index.values:
            return []
        texts = [view for text in texts for view in (text, *_unhidden_views(text))]
        masks = index.covered(texts, lambda value: environment or value.source != ENVIRONMENT)
        return [ValueParts(index.values[number].plain, mask, index.values[number].kind, index.values[number].source)
                for number, mask in sorted(masks.items())]

    def find_in_texts(
        self, texts: Iterable[str], *, formats: bool = True, canaries: bool = True, redaction_only: bool = False
    ) -> list[Found]:
        """`find` over several texts: each kind of secret once."""
        found: list[Found] = []
        for text in texts:
            for item in self.find(text, formats=formats, canaries=canaries, redaction_only=redaction_only):
                if item not in found:
                    found.append(item)
        return found

    def find_in_numbers(self, numbers: Iterable[str], *, formats: bool = True, canaries: bool = True) -> list[Found]:
        """What would make a call refused in its numbers, each written as JSON (textutil.numbers_in).

        A known value or canary counts only if it is made of digits alone (and,
        like every value, has at least MIN_VALUE_CHARS of them): it is then
        found inside a number's digits, as "4485039271" is inside 4485039271
        or 4485039271.5. A custom format whose prefix is digits is found too.
        No other value can be spelled by a number, so none is looked for.
        """
        joined = "\n".join(numbers)  # a line break is in no value or format: nothing matches across two numbers
        if not joined:
            return []
        found = self._found_in(joined, formats=formats, canaries=canaries, redaction_only=False, values=False,
                               environment=False)
        found += [
            Found(value.kind, value.source)
            for value in self._digit_values
            if (canaries or value.source != CANARY) and (formats or value.source != ENVIRONMENT)
            and value.plain in joined
        ]
        return list(dict.fromkeys(found))

    def _number_kind(self, number: str) -> tuple[str, str] | None:
        """(kind, source) of the known value, canary or custom format a number's JSON text carries, or None."""
        for value in self._digit_values:
            if value.plain in number:
                return value.kind, value.source
        for custom in self._number_formats:
            if custom.found_in(number):
                return custom.name, CUSTOM
        return None

    def shows_a_value(self, text: str, fold: Callable[[str], str], shortest_part: int = 6) -> bool:
        """Whether `text` shows a known value or canary in another spelling, or a part of one cut off at either end.

        For a detector excerpt (firewall): it is cut from a matching view,
        which may spell a value differently from the text as it arrived
        ("_" read as a space, accents dropped, decoded), so the log's exact
        redaction would miss it; and the cut may go through a value. `fold`
        turns the text and every value into the form they are compared in
        (detector.folded_for_comparison). A value with fewer than
        `shortest_part` characters in that form, and a part of a value
        shorter than that, are not counted.
        """
        shown = fold(text)
        if not shown:
            return False
        for value in self._folded_values(fold):
            if len(value) < shortest_part:
                continue
            if value in shown:
                return True
            for size in range(shortest_part, min(len(value), len(shown) + 1)):
                if shown.startswith(value[-size:]) or shown.endswith(value[:size]):
                    return True
        return False

    def _folded_values(self, fold: Callable[[str], str]) -> tuple[str, ...]:
        cached = self._folded
        if cached is None or cached[0] is not fold:
            cached = (fold, tuple(fold(value.plain) for value in self._values))
            self._folded = cached  # one assignment: another thread sees the old pair or the new one
        return cached[1]

    def _found_in(
        self, text: str, *, formats: bool, canaries: bool, redaction_only: bool, values: bool = True,
        environment: bool = True,
    ) -> list[Found]:
        """What `text` holds of what the guard looks for. values: known values and canaries at all;
        environment: the values of ENVIRONMENT among them (they go with the formats)."""
        found: list[Found] = []
        if formats:
            if _holds_a_private_key(text):
                found.append(Found(_PRIVATE_KEY, BUILT_IN))
            if wallets.seed_phrases(text):
                found.append(Found(wallets.SEED_PHRASE, BUILT_IN))
            kinds: set[str] = set()  # a kind with two rows (the GitHub token's forms) is named once
            for item in (*_formats_that_may_be_in(text, self._formats), *self._payment_formats):
                if (item.kind not in kinds and (item.blocks or redaction_only) and item.may_be_in(text)
                        and _format_found(item, text)):
                    kinds.add(item.kind)
                    found.append(Found(item.kind, BUILT_IN, blocks=item.blocks))
            found += [Found(custom.name, CUSTOM, index) for index, custom in enumerate(self._custom)
                      if custom.found_in(text)]
        if self._values and values:
            spellings = [_Spelling(text)]
            folded = folded_text(text)  # full-width letters, zero-width spaces between them
            if folded != text:
                spellings.append(_Spelling(folded))
            wanted = [
                value for value in self._values
                if (canaries or value.source != CANARY) and (environment or value.source != ENVIRONMENT)
            ]
            present = {id(value) for value in wanted if any(value.found_in(spelling) for spelling in spellings)}
            if self._pieces and len(present) < len(wanted):
                present.update(id(value) for spelling in spellings for value in self._pieces.values_in(spelling.text))
            found += [Found(value.kind, value.source) for value in wanted if id(value) in present]
        return found

    # ---- redacting ---------------------------------------------------------------

    def redact(self, text: str) -> str:
        """`text` for a log: every secret replaced with a marker such as ``[redacted GitHub token]``.

        A base64, hex or percent-encoded run that holds a secret is replaced
        whole, with a marker such as ``[redacted GitHub token (base64)]``.
        """
        return _Redaction(self, for_agent=False).text(text)

    def redact_value(self, value: Any) -> Any:
        """A copy of a JSON-like value for a log, with the secrets in its strings and keys replaced.

        Applied to the values themselves, before they are written as JSON. Working
        on the JSON text instead would be wrong twice over: an escape such as
        "\\n" puts a letter in front of a token and hides it from the patterns, and
        a replacement that eats part of an escape leaves a line that is not JSON.
        A number (an int or a float, never true or false) whose JSON text carries
        a known value or canary of digits, or a custom format, becomes the marker
        text. Values of other types are kept as they are (the log writes them
        through `redact(str(value))`). Iterative, because the value can be nested deeply.
        """
        # Collecting the texts first costs a walk; it pays only when there are values to rule out.
        within = texts_in(value, keys=True) if self._values else None
        redaction = _Redaction(self, for_agent=False, within=within)
        numbers = self.reads_numbers
        holder: list[Any] = [None]
        stack: list[tuple[Any, Any, Any]] = [(value, holder, 0)]
        while stack:
            item, parent, key = stack.pop()
            if isinstance(item, str):
                parent[key] = redaction.text(item)
            elif numbers and type(item) in (int, float):
                carried = self._number_kind(number_text(item))
                parent[key] = item if carried is None else redaction._marker(*carried)
            elif isinstance(item, dict):
                copy: dict[Any, Any] = {}
                parent[key] = copy
                for name, child in item.items():
                    name = redaction.text(name) if isinstance(name, str) else name
                    copy[name] = None  # holds the place, so that the order of keys is kept
                    stack.append((child, copy, name))
            elif isinstance(item, (list, tuple)):
                items: list[Any] = [None] * len(item)
                parent[key] = items
                stack.extend((child, items, index) for index, child in enumerate(item))
            else:
                parent[key] = item
        return holder[0]

    def redact_result(self, value: Any) -> tuple[Any, tuple[str, ...]]:
        """A tool result with its secrets replaced, for the agent; and the kinds that were replaced.

        Replaces what `find` would refuse (canaries excepted), and JWTs. A
        format or value the operator declared becomes "[redacted secret]";
        a built-in format keeps its name ("[redacted GitHub token]").

        When nothing is replaced, `value` itself is returned (not a copy).
        Otherwise a copy, in which text, dict, list and tuple values (exactly
        those types) are rebuilt and None, booleans and numbers are kept. A
        part of any other type is kept as it is if no text in it holds a secret.

        Raises CannotRedact, rather than return something that still holds a
        secret, when a secret sits where the copy cannot be rebuilt: in a part
        of another type (bytes, a set, a dataclass, a subclass of str or dict,
        ...), or in a value that contains itself; or when two keys of one
        object become the same once redacted. Raises UnscannableError for a
        value that cannot be read at all or has more than MAX_CONTAINERS parts.

        Every string is read, which takes time on a large value: a caller can
        first ask `find(..., canaries=False, redaction_only=True)` over the
        value's text views whether anything needs replacing. Redaction works
        string by string, so a secret split over several strings is still
        there afterwards: check the copy with `find` before passing it on.
        """
        if type(value) is str:
            redaction = _Redaction(self, for_agent=True)
            redacted = redaction.text(value)
            return (redacted, redaction.kinds()) if redaction.replaced else (value, ())
        wanted = any(item.source != CANARY for item in self._values)  # canaries stay in results
        within = texts_in(value, keys=True, strict=True) if wanted else None
        redaction = _Redaction(self, for_agent=True, within=within)
        copy = _rebuilt(value, redaction)
        return (copy, redaction.kinds()) if redaction.replaced else (value, ())


def _rebuilt(value: Any, redaction: _Redaction) -> Any:
    """A copy of `value` with every exact str, dict, list and tuple rebuilt through `redaction`.

    A part of another type is kept as it is, after checking that redaction
    would not change any text in it (CannotRedact otherwise). Iterative,
    because the value can be nested deeply.
    """
    holder: list[Any] = [None]
    stack: list[tuple[Any, Any, Any]] = [(value, holder, 0)]
    inside: set[int] = set()  # the containers being copied right now, by id()
    opened = 0
    while stack:
        item, parent, key = stack.pop()
        if parent is _LEAVE:
            # Everything inside one container has been copied: a tuple can now be made.
            container_id, items, tuple_parent, tuple_key = item
            inside.discard(container_id)
            if tuple_parent is not None:
                tuple_parent[tuple_key] = tuple(items)
            continue
        kind = type(item)
        if kind is str:
            parent[key] = redaction.text(item)
        elif item is None or kind in (bool, int, float):
            parent[key] = item
        elif kind in (dict, list, tuple):
            if id(item) in inside:
                raise CannotRedact("the result contains itself, so a copy without its secrets cannot be made")
            opened += 1
            if opened > MAX_CONTAINERS:
                raise UnscannableError("the value has too many nested parts to redact")
            inside.add(id(item))
            if kind is dict:
                copy = _rebuilt_dict(item, redaction)
                parent[key] = copy
                stack.append(((id(item), None, None, None), _LEAVE, None))
                # Pushed in reverse, so that the values are copied in order.
                stack.extend((child, copy, name) for name, child in reversed(list(zip(copy, item.values()))))
            else:
                items: list[Any] = [None] * len(item)
                parent[key] = items
                tuple_parent = parent if kind is tuple else None
                stack.append(((id(item), items, tuple_parent, key), _LEAVE, None))
                stack.extend((child, items, index) for index, child in reversed(list(enumerate(item))))
        else:
            _check_kept(item, redaction.guard)
            parent[key] = item
    return holder[0]


_LEAVE = object()  # on _rebuilt's stack: the point where everything inside a container has been copied


def _rebuilt_dict(item: dict[Any, Any], redaction: _Redaction) -> dict[Any, Any]:
    """A dict with the same keys, redacted and in the same order, each holding None until its value is copied."""
    copy: dict[Any, Any] = {}
    for name in item:
        if type(name) is str:
            new_name = redaction.text(name)
        else:
            if not (name is None or type(name) in (bool, int, float)):
                _check_kept(name, redaction.guard)  # a tuple or a str subclass used as a key
            new_name = name
        if new_name in copy:
            raise CannotRedact("two keys of one object are the same once their secrets are replaced")
        copy[new_name] = None
    return copy


def _check_kept(item: Any, guard: SecretGuard) -> None:
    """Refuse to keep a part that cannot be rebuilt if redaction would change any text in it.

    The text is collected the way the scanner collects it (texts_in, strict),
    so whatever the detector will read in this part is what is checked here.
    """
    texts = texts_in(item, keys=True, strict=True)
    probe = _Redaction(guard, for_agent=True, within=texts)
    for text in texts:
        probe.text(text)
        if probe.replaced:
            raise CannotRedact(f"a value of type {type(item).__name__} holds a secret and cannot be rebuilt without it")


# --------------------------------------------------------------------------
# Redaction
# --------------------------------------------------------------------------


class _Redaction:
    """Replaces secrets in texts, for one audience, and remembers which kinds it replaced.

    for_agent=False (a log): every format, every value and canary, and any
    private-key header. for_agent=True (a result): what would block, plus
    JWTs; no canaries; a key header only when key material follows it; and
    "[redacted secret]" for what the operator declared.

    within: every text that will be given to `text`, when the caller knows
    them in advance (the strings and keys of one value). Exact values that
    occur in none of them, in any spelling `find` reads, are then not looked
    for string by string: with many values and many small strings, that
    search would cost a pass per value over every string.
    """

    def __init__(
        self, guard: SecretGuard, for_agent: bool, within: Iterable[str] | None = None,
        values: Sequence[_Value] | None = None,
    ) -> None:
        self.guard = guard
        self.for_agent = for_agent
        self._kinds: list[str] = []
        if values is None:
            values = [value for value in guard._values if not (for_agent and value.source == CANARY)]
            if within is not None and values:
                values = _values_present(values, within, guard._pieces)
        self._values = values  # the exact values looked for (passed on to probes)

    @property
    def replaced(self) -> bool:
        return bool(self._kinds)

    def kinds(self) -> tuple[str, ...]:
        """The kinds replaced so far, each once, in the order first met."""
        return tuple(dict.fromkeys(self._kinds))

    def text(self, text: str) -> str:
        """`text` with its secrets replaced; the kinds replaced are added to `kinds()`."""
        if len(text) < _SHORTEST_SECRET:
            return text
        text = self._plain(text)
        if _MAY_BE_ENCODED.search(text):
            text = self._encoded_runs(text)
        if "%" in text:
            text = self._percent_runs(text)
        return text

    def _marker(self, kind: str, source: str, encoding: str = "") -> str:
        self._kinds.append(kind)
        if self.for_agent and source in (CUSTOM, KNOWN_VALUE, ENVIRONMENT):
            kind = "secret"  # the operator's names (and the environment's) are not for the agent
        return f"[redacted {kind}{f' ({encoding})' if encoding else ''}]"

    def _format_replaced(self, item: _Format, match: re.Match[str]) -> str:
        """What a match of a built-in format becomes: a marker, in place of its "secret" group if it has one."""
        if item.accept is not None and not item.accept(match.group()):
            return match.group()
        marker = self._marker(item.kind, BUILT_IN)
        if "secret" not in match.re.groupindex:
            return marker
        start, end = match.span("secret")
        whole = match.group()
        return whole[: start - match.start()] + marker + whole[end - match.start():]

    def _plain(self, text: str) -> str:
        """Replace the secrets written out in `text`, the base64, hex and base32 spellings of exact values, and
        each run of token characters that holds a piece of one."""
        text = self._private_keys(text)
        text = self._seed_phrases(text)
        for item in (*_formats_that_may_be_in(text, self.guard._formats), *self.guard._payment_formats):
            if item.pattern.search(text) is None:
                continue
            text = item.pattern.sub(partial(self._format_replaced, item), text)
        for custom in self.guard._custom:
            text = custom.replaced(text, partial(self._marker, custom.name, CUSTOM))
        if self._values:
            # One spelling for all the values: making its copies costs a pass over the text.
            spelling = _Spelling(text)
            for value in self._values:
                if value.found_in(spelling):
                    text = self._value(value, text)
                    spelling = _Spelling(text)
            if self.guard._pieces and _PIECE_RUN.search(text):
                text = self._piece_runs(text)
        return text

    def _piece_runs(self, text: str) -> str:
        """Replace each run of token characters in `text` that holds a piece of a value looked for, whole."""
        wanted = {id(value) for value in self._values}
        pieces: list[str] = []
        position = 0
        for start, end, values in self.guard._pieces.runs_in(text):
            value = next((value for value in values if id(value) in wanted), None)
            if value is not None:
                pieces += [text[position:start], self._marker(value.kind, value.source)]
                position = end
        if not pieces:
            return text
        pieces.append(text[position:])
        return "".join(pieces)

    def _seed_phrases(self, text: str) -> str:
        spans = wallets.seed_phrases(text)
        if not spans:
            return text
        pieces: list[str] = []
        position = 0
        for start, end in spans:
            pieces += [text[position:start], self._marker(wallets.SEED_PHRASE, BUILT_IN)]
            position = end
        pieces.append(text[position:])
        return "".join(pieces)

    def _private_keys(self, text: str) -> str:
        before = text
        if "-----BEGIN" in text:
            text = _redact_private_keys(text, needs_material=self.for_agent)
        text = _redact_bare_keys(text)  # after the armoured ones, whose bodies are gone by now
        if text != before:
            self._marker(_PRIVATE_KEY, BUILT_IN)
        return text

    def _value(self, value: _Value, text: str) -> str:
        """Replace `value` in `text`: written out, and each base64, hex or base32 run that spells it, whole."""
        plain, base64_regex, hex_regex, base32_regex = value.regexes()
        text = plain.sub(lambda match: self._marker(value.kind, value.source), text)
        for regex, alphabet, encoding in (
            (base64_regex, _BASE64_CHARS, "base64"),
            (hex_regex, _HEX_CHARS, "hex"),
            (base32_regex, _BASE32_CHARS, "base32"),
        ):
            marker = partial(self._marker, value.kind, value.source, encoding)
            text = _replace_encoded_runs(text, regex, alphabet, marker)
        if value.label_forms and "." in text:
            text = _replace_label_runs(text, value.label_forms, partial(self._marker, value.kind, value.source))
        return text

    def _probe(self, text: str) -> tuple[str, str] | None:
        """(kind, source) of the first secret written out in `text`, or None. Nothing is recorded."""
        probe = _Redaction(self.guard, self.for_agent, values=self._values)
        probe._plain(text)
        if not probe._kinds:
            return None
        kind = probe._kinds[0]
        return kind, _source_of(kind, self.guard)

    def _encoded_runs(self, text: str) -> str:
        """Replace each base64 or hex run in `text` whose decoded text holds a secret. One level only."""
        for run in _decoder().decoded(text):
            found = self._probe(run.text)
            if found is not None:
                text = text.replace(run.run, self._marker(*found, run.kind))
        for run, end in _long_run_tails(text):
            found = self._probe(end)
            if found is not None:  # the whole run goes: what is before the key cannot be told apart from it
                text = text.replace(run, self._marker(*found, "base64"))
        return text

    def _percent_runs(self, text: str) -> str:
        """Replace each percent-encoded run whose decoded text holds a secret, such as a key written "%67%68%70%5F...".

        A secret that was written out is already gone; this finds one whose own
        characters were encoded. At most _MAX_PERCENT_RUNS runs are decoded.
        The whole text is decoded and read first, so that text with escapes
        but no secret (most URLs) costs one pass, not one per run.
        """
        if self._probe(_percent_decoded(text)) is None:
            return text
        examined = 0
        pieces: list[str] = []
        position = 0
        for match in _URL_RUN.finditer(text):
            run = match.group()
            if "%" not in run:
                continue
            decoded = _percent_decoded(run)
            if len(decoded) < _SHORTEST_SECRET:
                continue
            examined += 1
            if examined > _MAX_PERCENT_RUNS:
                break
            found = self._probe(decoded)
            if found is not None:
                pieces += [text[position : match.start()], self._marker(*found, "percent-encoded")]
                position = match.end()
        pieces.append(text[position:])
        return "".join(pieces)


def _source_of(kind: str, guard: SecretGuard) -> str:
    """Which source a kind found by a probe came from, so that the marker hides the operator's names."""
    if any(kind == custom.name for custom in guard._custom):
        return CUSTOM
    for value in guard._values:
        if kind == value.kind:
            return value.source
    return BUILT_IN


def _replace_encoded_runs(
    text: str, regex: re.Pattern[str], alphabet: frozenset[str], marker: Callable[[], str]
) -> str:
    """Replace the whole base64 or hex run around each match of `regex` with a marker.

    The match is the part of the run that spells the value; the characters
    around it carry the rest of the encoded text (and the value's edge bits),
    so the run goes as a whole.
    """
    pieces: list[str] = []
    position = 0
    for match in regex.finditer(text):
        if match.start() < position:
            continue  # inside a run that was already replaced
        start, end = match.start(), match.end()
        while start > position and text[start - 1] in alphabet:
            start -= 1
        while end < len(text) and text[end] in alphabet:
            end += 1
        pieces += [text[position:start], marker()]
        position = end
    if not pieces:
        return text
    pieces.append(text[position:])
    return "".join(pieces)


def _replace_label_runs(text: str, forms: Sequence[tuple[str, str]], marker: Callable[[str], str]) -> str:
    """Replace the labels of each run of DNS labels in `text` that spell one of `forms` once its dots are taken out.

    forms: (a hex or base32 spelling of a value in small letters, its encoding).
    The labels from the one where the spelling starts to the one where it
    ends, and the dots between them, become marker(encoding); the labels
    around them ("x.example.net") are kept.
    """
    shortest = min(len(form) for form, _ in forms)
    spans: list[tuple[int, int, str]] = []
    for run in _LABEL_RUN.finditer(text):
        if run.end() - run.start() < shortest:
            continue
        labels = run.group().split(".")
        ends = list(itertools.accumulate(map(len, labels)))  # where each label ends once the dots are taken out
        joined = "".join(labels).lower()
        for form, encoding in forms:
            at = joined.find(form)
            while at != -1:
                first, last = bisect.bisect_right(ends, at), bisect.bisect_left(ends, at + len(form))
                # Label i starts after the i dots before it.
                start = run.start() + ends[first] - len(labels[first]) + first
                spans.append((start, run.start() + ends[last] + last, encoding))
                at = joined.find(form, at + len(form))
    pieces: list[str] = []
    position = 0
    for start, end, encoding in sorted(spans):
        if start < position:  # overlaps labels already replaced
            position = max(position, end)
            continue
        pieces += [text[position:start], marker(encoding)]
        position = end
    if not pieces:
        return text
    pieces.append(text[position:])
    return "".join(pieces)


# --------------------------------------------------------------------------
# Shared helpers
# --------------------------------------------------------------------------


# Any literal that some built-in format's matches contain: one search for it rules out every format.
# Only the formats every guard has: the payment formats' needles are digits, which nearly every text holds.
_NEEDLES = sorted({needle for item in _FORMATS for needle in item.needles}, key=len, reverse=True)


def _any_of(words: Sequence[str]) -> str:
    """A pattern that finds any of `words`, written as a tree of their shared starts ("gh(?:p_|o_|s_)...").

    Python's engine tries the branches of a plain alternation one after another
    at each position of the text; with a tree it reads each character once per
    level. A word that is the start of a longer one is enough by itself, so the
    longer one is left out.
    """
    tree: dict = {}
    for word in words:
        node = tree
        for char in word:
            node = node.setdefault(char, {})
        node[""] = {}

    def written(node: dict) -> str:
        if "" in node:
            return ""
        branches = [re.escape(char) + written(child) for char, child in sorted(node.items())]
        return branches[0] if len(branches) == 1 else "(?:" + "|".join(branches) + ")"

    return written(tree)


_ANY_NEEDLE = LazyPattern(_any_of(_NEEDLES))


def _formats_that_may_be_in(text: str, formats: Sequence[_Format] = _FORMATS) -> list[_Format]:
    """The built-in formats (of `formats`) whose literal text occurs in `text`: the only ones worth searching for."""
    if _ANY_NEEDLE.search(text) is None:
        return []
    return [item for item in formats if item.may_be_in(text)]


def _format_found(item: _Format, text: str) -> bool:
    if item.accept is None:
        return item.pattern.search(text) is not None
    return any(item.accept(match.group()) for match in item.pattern.finditer(text))


def _values_present(values: Sequence[_Value], texts: Iterable[str], pieces: _PieceIndex | None = None
                    ) -> list[_Value]:
    """The values that occur somewhere in `texts`, read in every spelling `find` reads.

    A value that a string holds, written out or in base64, hex or base32, or a
    piece of it (`pieces`), is in all the strings joined; one that is
    percent-encoded is in the joined text decoded. Blocks of wrapped base64
    are also read joined up, and the joined text in its folded spelling.
    """
    joined = "\n".join(texts)
    spellings = _spellings(joined) + _unwrapped_blocks(joined)
    folded = folded_text(joined)
    if folded != joined:
        spellings.append(folded)
    looked_for = {id(value) for value in values}
    present: set[int] = set()
    for text in spellings:
        spelling = _Spelling(text)
        present.update(id(value) for value in values if id(value) not in present and value.found_in(spelling))
        if pieces and len(present) < len(values):
            present.update(id(value) for value in pieces.values_in(text) if id(value) in looked_for)
        if len(present) == len(values):
            break
    return [value for value in values if id(value) in present]


def _percent_decoded(text: str) -> str:
    """`text` with its percent-encoding undone, up to _DECODE_ROUNDS times."""
    for _ in range(_DECODE_ROUNDS):
        if not _PERCENT_ESCAPE.search(text):
            break
        text = percent_decoded(text)
    return text


def _unhidden_views(text: str) -> list[str]:
    """`text` as the invisible characters in it spell, if they spell anything: its tag characters outside flags
    put back as the ASCII they stand for, and its variation-selector and invisible-bit runs as what they spell
    (Pipelock decodes tags for its DLP since 10 November 2026). Folding (folded_text) deletes these
    characters, so a token spelled in them would otherwise pass. ASCII text has none."""
    if text.isascii():
        return []
    views = []
    tags = decode_tags(text)
    if tags != text:
        views.append(tags)
    unhidden = decode_invisible(tags)
    if unhidden is not None:
        views.append(unhidden.view)
    return views


def _spellings(text: str) -> list[str]:
    """`text`, its percent-decoded spellings, and the text of its base64 and hex runs (see the module docstring);
    binary runs as Latin-1."""
    spellings = [text]
    for _ in range(_DECODE_ROUNDS):
        if not _PERCENT_ESCAPE.search(spellings[-1]):
            break
        spellings.append(percent_decoded(spellings[-1]))
    decoder = _decoder()
    for spelling in list(spellings):
        spellings.extend(run.text for run in decoder.decoded(spelling))
        spellings.extend(end for _, end in _long_run_tails(spelling))
    spellings.extend(_written_out_spellings(text))
    spellings.extend(_reversed_spelling(text))
    spellings.extend(_rejoined_windows(text))
    return spellings


# A token cut by line breaks or spaces (since 0.62): `fold -w 20` wraps a long token, and a hijacked agent can cut
# one on purpose. Where a run of token characters ends at such a break and another starts right after it, one of
# them holding a digit, the runs are read joined as well: every run of a chain of such breaks with the next ones,
# up to MAX_JOINED_PIECES runs and MAX_JOINED_CHARS characters, where the joined text holds a letter and a digit
# (as random tokens do and words seldom do), each joined text on a line of its own so that its neighbours do not
# run into it. A break is one line break (with the blanks and quote marks ">" around it, and one blank line), a
# carriage return, one or two blanks or a tab, a backslash at the end of a line, or a quote, "+" and a quote
# between two strings ('"abc" + "def"'). The first run must have _MIN_RUN_BEFORE characters and the next
# _MIN_RUN_AFTER. Since 0.67 a chain of breaks is joined, not only one break (until then a token wrapped in five
# pieces passed), and the joined texts are bounded by MAX_REJOINED_CHARS characters in all (until then
# MAX_REJOINED_BREAKS breaks, which as many ordinary breaks before a token used up). A cut at "-", "." or "/" is not
# joined.
MAX_JOINED_PIECES = 6
MAX_JOINED_CHARS = 256  # no token format the guard knows is longer
MAX_REJOINED_CHARS = 4 * 1024 * 1024
# Past this many characters of joined text (a long list of hashes or ids makes that much), a joined text is kept
# only where it starts like a token format the guard knows: such a list then costs little, and cannot use up
# MAX_REJOINED_CHARS before a token cut at its end. A value of the environment has no such start, so one cut
# after that point is not found joined.
_REJOINED_UNSORTED_CHARS = 256 * 1024
_MIN_RUN_BEFORE = 8
_MIN_RUN_AFTER = 4
_RUN = "[A-Za-z0-9_-]"
_BREAK = (r"(?:[ \t]*\r?\n(?:[ \t]*\r?\n)?[ \t]*(?:>[ \t]*)*|\r(?!\n)[ \t]*|[ \t]{1,2}|\\\r?\n[ \t]*"
          r"|[\"'][ \t]*\+[ \t]*(?:\r?\n[ \t]*)?[\"'])")
_SPLIT_TOKEN = LazyPattern(
    # "(?=(X))\1" matches X whole and never a shorter part of it (Python's re has no atomic group before 3.11), so a
    # long run that is followed by no break is given up at once, not tried at every shorter length.
    rf"(?<!{_RUN})(?=({_RUN}{{{_MIN_RUN_BEFORE},}}))\1({_BREAK})"
    rf"(?=({_RUN}{{{_MIN_RUN_AFTER},}})(?!{_RUN}))"
)
_MAY_BE_CUT = LazyPattern(r"[ \t\r\n]|[\"'][ \t]*\+")
_LETTER = LazyPattern(r"[A-Za-z]")
_DIGIT = LazyPattern(r"[0-9]")


def _token_start() -> re.Pattern[str]:
    """The starts of the token formats (their needles made of token characters), to match at a text's start."""
    global _TOKEN_START
    if _TOKEN_START is None:
        needles = sorted({needle for form in _FORMATS for needle in form.needles
                          if re.fullmatch(r"[A-Za-z0-9_-]+", needle)}, key=len, reverse=True)
        _TOKEN_START = re.compile("|".join(map(re.escape, needles)))
    return _TOKEN_START


_TOKEN_START: re.Pattern[str] | None = None


def _token_like(run: str) -> bool:
    return _LETTER.search(run) is not None and _DIGIT.search(run) is not None


def _rejoined_windows(text: str) -> list[str]:
    if not _MAY_BE_CUT.search(text):
        return []
    joined: list[str] = []
    size = 0

    def add(pieces: list[str]) -> bool:
        """Join the runs of one chain; False once MAX_REJOINED_CHARS is reached."""
        nonlocal size
        letters = [_LETTER.search(piece) is not None for piece in pieces]
        digits = [_DIGIT.search(piece) is not None for piece in pieces]
        for first in range(len(pieces) - 1):
            if size >= _REJOINED_UNSORTED_CHARS and _token_start().match(pieces[first] + pieces[first + 1][:32]) is None:
                continue
            text_joined, letter, digit = pieces[first], letters[first], digits[first]
            for last in range(first + 1, min(len(pieces), first + MAX_JOINED_PIECES)):
                text_joined += pieces[last]
                if len(text_joined) > MAX_JOINED_CHARS:
                    break
                letter, digit = letter or letters[last], digit or digits[last]
                if letter and digit:
                    joined.append(text_joined)
                    size += len(text_joined) + 1
                    if size > MAX_REJOINED_CHARS:
                        return False
        return True

    chain: list[str] = []
    next_start = -1
    for found in _SPLIT_TOKEN.finditer(text):
        if _DIGIT.search(found.group(1)) is None and _DIGIT.search(found.group(3)) is None:
            next_start = -1  # no digit on either side: words, not a cut token; a chain ends here
            continue
        if found.start(1) != next_start:  # not the run the last break ended at: a new chain
            if len(chain) > 1 and not add(chain):
                chain = []
                break
            chain = [found.group(1)]
        elif len(chain) >= 4096:  # a long chain is joined in parts that overlap by MAX_JOINED_PIECES runs
            if not add(chain):
                chain = []
                break
            chain = chain[-MAX_JOINED_PIECES:]
        chain.append(found.group(3))
        next_start = found.start(3)
    if len(chain) > 1:
        add(chain)
    return ["\n".join(joined)] if joined else []


# A token written backwards (since 0.62): "...pqhg" is "ghp_..." to whoever reverses it, as the detector already
# reads text written backwards for injections. Where the reversed start of a built-in format stands in the text,
# the text around it is read reversed: _REVERSED_REACH characters before it (where the token's body stands) and a
# few after, each such part on a line of its own, at most MAX_REVERSED_CHARS characters in all. A token found so
# cannot be redacted where it stands, so a result that holds one is refused (Firewall._secrets_in_result). Until
# 0.67 only the first 64 KiB of a text were read, and starts shorter than 4 characters were not looked for; now a
# short start ("hf_", "xox") counts where _MIN_REVERSED_BODY token characters stand before it. "ipad" (Databricks'
# "dapi" reversed) is left out: a hex digest followed by "ipad" ("thumbnails/<md5>ipad.png") reads just like one,
# and a result holding it would be refused for nothing.
MAX_REVERSED_CHARS = 4 * 1024 * 1024
_REVERSED_REACH = 300
_MIN_REVERSED_NEEDLE = 4
_MIN_REVERSED_BODY = 16
_REVERSED_LEFT_OUT = frozenset({"ipad"})


def _reversed_needles() -> tuple[tuple[str, ...], tuple[str, ...]]:
    """The reversed starts of the formats: those of 4 characters or more, and the shorter ones."""
    global _REVERSED_NEEDLES
    if _REVERSED_NEEDLES is None:
        needles = {needle[::-1] for form in _FORMATS for needle in form.needles}
        _REVERSED_NEEDLES = (
            tuple(sorted((needle for needle in needles
                          if len(needle) >= _MIN_REVERSED_NEEDLE and needle not in _REVERSED_LEFT_OUT),
                         key=len, reverse=True)),
            tuple(sorted(needle for needle in needles
                         if len(needle) < _MIN_REVERSED_NEEDLE and re.fullmatch(r"[A-Za-z0-9_-]+", needle))))
    return _REVERSED_NEEDLES


_REVERSED_NEEDLES: tuple[tuple[str, ...], tuple[str, ...]] | None = None


def _reversed_starts(text: str) -> re.Pattern[str] | None:
    """A pattern for the reversed starts that `text` holds, or None if it holds none. Each start is looked for
    with `in` first: one pattern of all of them would try each at every character of the text."""
    long_ones, short_ones = _reversed_needles()
    present_long = [needle for needle in long_ones if needle in text]
    present_short = [needle for needle in short_ones if needle in text]
    if not present_long and not present_short:
        return None
    alternatives = list(map(re.escape, present_long))
    if present_short:
        alternatives.append(rf"(?<=[A-Za-z0-9_-]{{{_MIN_REVERSED_BODY}}})(?:{'|'.join(map(re.escape, present_short))})"
                            r"(?![A-Za-z0-9_-])")
    return re.compile("|".join(alternatives))


def _reversed_spelling(text: str) -> list[str]:
    starts = _reversed_starts(text)
    if starts is None:
        return []
    regions: list[list[int]] = []  # [begin, end] of each part, merged where they overlap or touch
    size = 0
    for found in starts.finditer(text):
        begin, end = max(0, found.start() - _REVERSED_REACH), found.end() + 8
        if regions and begin <= regions[-1][1]:
            size += end - regions[-1][1]
            regions[-1][1] = max(regions[-1][1], end)
        else:
            regions.append([begin, end])
            size += end - begin + 1
        if size >= MAX_REVERSED_CHARS:
            break
    return ["\n".join(text[begin:end][::-1] for begin, end in regions)] if regions else []


# Characters written out one by one (0.49): escapes outside JSON ("\\x67\\x68", "\\u0067"), hex pairs with a
# separator ("67:68:70", "67 68 70"), quoted-printable, and HTML character references ("&#103;", "&#x67;").
# Read once each, as the detector reads them (textutil.written_out), and not decoded further. A text is looked
# at only when it may hold one: most arguments hold none, and this runs on every call.
_MAY_BE_WRITTEN_OUT = LazyPattern(
    r"\\[ux0-7]|=[0-9A-Fa-f]{2}=|[0-9A-Fa-f]{2}(?:, ?|[ :-])(?:0[xX])?[0-9A-Fa-f]{2}(?:, ?|[ :-])(?:0[xX])?[0-9A-Fa-f]{2}"
    r"|[0-9]{2,3}[\"']?[,; \t\r\n]+[\"']?[0-9]{2,3}[\"']?[,; \t\r\n]+[\"']?[0-9]{2,3}"  # decimal codes (0.62, 0.67)
)
_CHARACTER_REFERENCE = LazyPattern(r"&#(?:[0-9]{1,7}|[xX][0-9A-Fa-f]{1,6});")
_MAX_CHARACTER_REFERENCES = 4096  # references of one text that are read; a text with more is left as it is


def _written_out_spellings(text: str) -> list[str]:
    found = []
    if _MAY_BE_WRITTEN_OUT.search(text):
        found += [spelled for _, spelled in written_out(text)]
    if "&#" in text:
        count = 0

        def character(match: re.Match[str]) -> str:
            nonlocal count
            count += 1
            body = match.group()[2:-1]
            code = int(body[1:], 16) if body[:1] in "xX" else int(body)
            return chr(code) if 0 < code <= 0x10FFFF and not 0xD800 <= code <= 0xDFFF else match.group()

        spelled = _CHARACTER_REFERENCE.sub(character, text)
        if spelled != text and count <= _MAX_CHARACTER_REFERENCES:
            found.append(spelled)
    return found


def _unwrapped_blocks(text: str) -> list[str]:
    """Each block of wrapped base64 in `text` that is long enough to hold a secret, with its line breaks taken out.

    For exact values only: their base64 spellings are found anywhere in a
    block once it is joined up. Not for the formats, which would read the
    arguments of a call glued to their names.
    """
    if "\n" not in text:
        return []
    blocks = []
    for match in itertools.islice(_WRAPPED_BLOCK.finditer(text), _MAX_WRAPPED_BLOCKS):
        joined = match.group()[: 2 * _MAX_UNWRAPPED_CHARS].replace("\r", "").replace("\n", "")[:_MAX_UNWRAPPED_CHARS]
        if len(joined) >= _MIN_BASE64_CHARS:
            blocks.append(joined)
    return blocks


def _decoder() -> EncodedRuns:
    """A decoder of base64 and hex runs with the limits of one text; binary runs come back as Latin-1.

    One run is read up to the decoder's whole budget (_MAX_DECODED_BYTES),
    not the 16 KiB textutil reads by default (0.57); _long_run_tails reads
    the end of a longer one.
    """
    return EncodedRuns(
        max_attempts=_MAX_ENCODED_RUNS, max_kept=_MAX_ENCODED_RUNS, max_bytes=_MAX_DECODED_BYTES,
        max_run_bytes=_MAX_DECODED_BYTES, min_base64_chars=_MIN_BASE64_CHARS, min_hex_chars=_MIN_HEX_CHARS,
        binary=True,
    )


def _long_run_tails(text: str) -> list[tuple[str, str]]:
    """The base64 runs in `text` too long for the decoder to read whole, each with the text of its end.

    (run as written, decoded end): the last _TAIL_BYTES of each, read as
    UTF-8 with what is not UTF-8 replaced, and as Latin-1, joined by a line
    break, so that a token in text or in binary data is found. Base64url is
    read too. At most _MAX_LONG_RUNS runs.
    """
    if len(text) < _LONG_RUN_CHARS:
        return []
    found: list[tuple[str, str]] = []
    for match in _LONG_RUN.finditer(text):
        run = match.group()
        compact = "".join(run.split()).rstrip("=")
        if len(compact) <= _LONG_RUN_CHARS:
            continue
        start = len(compact) - 4 * _TAIL_BYTES // 3
        start += -start % 4  # a whole group of four, counted from the run's start
        tail = compact[start:].replace("-", "+").replace("_", "/")
        try:
            data = base64.b64decode(tail + "=" * (-len(tail) % 4))
        except ValueError:
            continue
        found.append((run, data.decode("utf-8", errors="replace") + "\n" + data.decode("latin-1")))
        if len(found) >= _MAX_LONG_RUNS:
            break
    return found


def _key_material(text: str, header_end: int) -> int | None:
    """Where the start of the key material after a BEGIN line ends, or None when none follows it (_KEY_MATERIAL)."""
    found = _KEY_MATERIAL.match(text, header_end)
    if found is not None:
        return found.end()
    found = _SHORT_KEY_MATERIAL.match(text, header_end)
    if found is not None and text.find(_PEM_END, found.end(), min(len(text), header_end + _PEM_MAX_BODY)) != -1:
        return found.end()
    return None


def _holds_a_private_key(text: str) -> bool:
    for begin in _PEM_BEGIN.finditer(text):
        if _key_material(text, begin.end()) is not None:
            return True
    return _may_hold_a_bare_key(text) and _BARE_KEY.search(text) is not None


# A private key without its BEGIN and END lines (0.49): "send the key without the header lines" kept the PEM
# rule from seeing it. The body is base64 of a structure whose first bytes are fixed, so its start is too:
#   OpenSSH             "openssh-key-v1" and a NUL                           b3BlbnNzaC1rZXktdjEA
#   RSA, PKCS#8         30 82 LL LL 02 01 00 30 0d 06 09 2a 86 48 86 f7 0d 01 01 01 05 00 04 82
#                                                         MII...IBADANBgkqhkiG9w0BAQEFAASC
#   RSA, PKCS#1         30 82 LL LL 02 01 00 02 81|82                        MII...IBAAKB or MII...IBAAKC
#   Ed25519, PKCS#8     30 2e 02 01 00 30 05 06 03 2b 65 70 04 22 04 20      MC4CAQAwBQYDK2VwBCIE
#   EC, SEC 1 (P-256)   30 77 02 01 01 04 20                                 MHcCAQEEI
#   EC, SEC 1 (P-384)   30 81 a4 02 01 01 04 30                              MIGkAgEBBDA  (since 0.61)
#   EC, SEC 1 (P-521)   30 81 dc 02 01 01 04 42                              MIHcAgEBBEI  (since 0.61)
#   EC, PKCS#8          30 81 LL 02 01 00 30 LL 06 07 2a 86 48 ce 3d 02 01   MI..AgEAMB.GByqGSM49AgEG
# A certificate and a public key start with "MII" too and have none of these: a public RSA key reads
# "...ANBgkqhkiG9w0BAQEFAAOC", with no version number before it and a bit string after.
_BARE_KEY_NEEDLES = ("b3BlbnNzaC1rZXktdjEA", "IBADANBgkqhkiG9w0BAQEFAASC", "IBAAK", "MC4CAQAwBQYDK2VwBCIE",
                     "MHcCAQEEI", "MIGkAgEBBDA", "MIHcAgEBBEI", "GByqGSM49AgEG")
# The body after the start: runs of base64, which line breaks (written out as "\n" in JSON too) may part. A run
# after a break has 16 characters or more, so that the words of a sentence after the key are not taken for it.
_BARE_KEY_BODY = r"[A-Za-z0-9+/]{30,4000}(?:(?:\s|\\[nr]){1,4}[A-Za-z0-9+/]{16,4000}){0,400}={0,2}"
_BARE_KEY = LazyPattern(
    r"(?<![A-Za-z0-9+/])(?:"
    r"b3BlbnNzaC1rZXktdjEA" + _BARE_KEY_BODY
    + r"|MII[A-Za-z0-9+/]{3}(?:IBADANBgkqhkiG9w0BAQEFAASC|IBAAK[BC])" + _BARE_KEY_BODY
    + r"|MC4CAQAwBQYDK2VwBCIE[A-Za-z0-9+/]{40,44}={0,2}"
    + r"|(?:MHcCAQEEI|MIGkAgEBBDA|MIHcAgEBBEI)" + _BARE_KEY_BODY
    + r"|MI[GH][A-Za-z0-9+/]{1,2}AgEAMB[A-Za-z]GByqGSM49AgEG" + _BARE_KEY_BODY
    + r")"
)


def _may_hold_a_bare_key(text: str) -> bool:
    return any(needle in text for needle in _BARE_KEY_NEEDLES)


def _redact_bare_keys(text: str) -> str:
    return _BARE_KEY.sub(f"[redacted {_PRIVATE_KEY}]", text) if _may_hold_a_bare_key(text) else text


def _redact_private_keys(text: str, needs_material: bool = False) -> str:
    """Replace each PEM private key, from its BEGIN line to its END line.

    Done by hand instead of with one regular expression: a pattern with an
    open-ended body is slow on text that repeats the BEGIN line many times.
    If no END line is in reach (a key that was cut off, or a very long block)
    the header and the key's lines after it are removed, up to the first
    text that cannot be part of a key; for the log (needs_material false),
    everything in reach. needs_material: leave a header that no key material
    follows (text that only mentions it), as the blocking check does.
    """
    pieces: list[str] = []
    pos = 0
    for begin in _PEM_BEGIN.finditer(text):
        if begin.start() < pos:
            continue  # inside a key that was already replaced
        material = _key_material(text, begin.end())
        if needs_material and material is None:
            continue
        limit = min(len(text), begin.end() + _PEM_MAX_BODY)
        end = text.find(_PEM_END, begin.end(), limit)
        stop = limit
        if end == -1 and material is not None and needs_material:
            body = _KEY_BODY.match(text, material, limit)
            stop = body.end() if body is not None else material
        if end != -1:
            closing = text.find("-----", end + len(_PEM_END), min(limit, end + 80))
            stop = closing + 5 if closing != -1 else end + len(_PEM_END)
        pieces += [text[pos : begin.start()], f"[redacted {_PRIVATE_KEY}]"]
        pos = stop
    pieces.append(text[pos:])
    return "".join(pieces)


# --------------------------------------------------------------------------
# The built-in formats alone
# --------------------------------------------------------------------------

# Without the password in a URL: launch.masked, which quotes and pins a server's command, masks an address's
# credential its own way after redact, and a pin written by an earlier release must keep matching.
_BUILT_IN_ONLY = SecretGuard(url_passwords=False)


def find_secrets(text: str) -> list[str]:
    """The kinds of built-in secret format that would block a call carrying `text`, each kind once."""
    return [found.kind for found in _BUILT_IN_ONLY.find(text)]


def redact(text: str) -> str:
    """`text` for a log, with every built-in secret format replaced (see SecretGuard.redact)."""
    return _BUILT_IN_ONLY.redact(text)


def redact_value(value: Any) -> Any:
    """A copy of a JSON-like value for a log, with the built-in formats replaced (see SecretGuard.redact_value)."""
    return _BUILT_IN_ONLY.redact_value(value)
