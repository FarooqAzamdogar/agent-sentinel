"""Dependencies of a project that are named one slip away from another package: for `scan-repo --build-files`.

A package published under a mistyped name of a well-known one ("matplotib" for "matplotlib") is installed by
whoever types, or is made to write, the wrong name into a requirements file: the install then runs that
package's own code. The launch checks have looked for this among the packages an MCP server is started from
(launch.typosquat_of); a project's own list of dependencies was not read. Another guard reports "a dependency
one typing slip from a package the project already has and at that package's version" (nah's rule
`lookalike-package`, as a research pass relayed its documentation on 2026-12-23).

`read(name, text)` gives the dependencies a file names, for the three kinds of file it knows:

  * a requirements file of pip (`requirements*.txt`, `constraints*.txt`): one requirement a line. An option
    (`-r other.txt`, `--hash=...`), a path and a web address are passed over;
  * `package.json`: the names under "dependencies", "devDependencies", "optionalDependencies" and
    "peerDependencies";
  * `pyproject.toml`: the strings of each `dependencies = [...]` list, of the lists under
    `[project.optional-dependencies]` and `[dependency-groups]`, and the names under Poetry's
    `[tool.poetry.dependencies]` tables. It is matched as text, not parsed as TOML.

`lookalikes(found)` then gives those that are one edit (a letter added, left out or changed, or two
neighbouring letters swapped) from a name of POPULAR, or from another dependency of the same file that is
asked for at the same version. A name of POPULAR itself is never one, so "preact" beside "react" and "boto"
beside "boto3" pass.

POPULAR is a list of well-known package names written down from memory on 2026-12-24, not taken from any
registry's download counts: it goes stale, a package missing from it is not thereby obscure, and a mistyped
name of a package that is not on it is found only when the right name stands in the same file at the same
version. A finding says "check that it is the package you mean": forks and honest packages have names a
letter apart too. Nothing here looks a name up anywhere.
"""

from __future__ import annotations

import re
from typing import NamedTuple

from . import jsonutil

NPM = "npm"
PYPI = "pypi"
MAX_DEPENDENCIES = 2_000  # of one file that are read
MAX_FOUND = 20  # look-alikes reported of one file
MIN_NAME_CHARS = 5  # a shorter name has too many honest neighbours
REQUIREMENTS_FILE = re.compile(r"(?:requirements|constraints)[\w.-]{0,60}\.txt")
PACKAGE_FILE = "package.json"
PYPROJECT_FILE = "pyproject.toml"
PACKAGE_JSON_KEYS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")

POPULAR: dict[str, frozenset[str]] = {
    NPM: frozenset("""
        react react-dom preact vue angular svelte next nuxt express koa fastify lodash underscore axios node-fetch
        request moment dayjs date-fns chalk commander yargs minimist debug uuid async bluebird rxjs redux mobx
        zustand jquery bootstrap tailwindcss postcss autoprefixer sass less webpack rollup vite esbuild parcel
        babel-core typescript ts-node eslint tslint prettier jest mocha chai sinon vitest cypress playwright
        puppeteer selenium-webdriver mongoose mongodb mysql mysql2 sequelize prisma typeorm knex redis ioredis
        socket.io graphql apollo-server body-parser cors helmet morgan dotenv cross-env nodemon rimraf glob
        fs-extra mkdirp semver colors inquirer ora winston pino bunyan passport jsonwebtoken bcrypt bcryptjs
        crypto-js validator joi zod yup ajv handlebars mustache pug marked cheerio jsdom sharp multer formidable
        nodemailer stripe aws-sdk firebase electron three d3 chart.js classnames prop-types styled-components
        immer ramda qs form-data cookie-parser compression http-proxy ws got superagent husky lint-staged
        concurrently core-js regenerator-runtime tslib discord.js web3 ethers openai langchain zx execa shelljs
        chokidar yaml js-yaml xml2js csv-parse papaparse pdfkit luxon nanoid lru-cache eventemitter3
    """.split()),
    PYPI: frozenset("""
        requests urllib3 numpy pandas scipy matplotlib seaborn scikit-learn tensorflow torch torchvision keras
        transformers tokenizers datasets flask django fastapi starlette uvicorn gunicorn pydantic sqlalchemy
        alembic psycopg2 psycopg2-binary psycopg pymysql pymongo redis celery boto3 botocore boto awscli
        s3transfer google-cloud-storage azure-storage-blob pytest pytest-cov tox nox coverage mock nose nose2
        black flake8 pylint mypy isort ruff setuptools wheel pip twine poetry virtualenv pipenv click typer rich
        tqdm colorama pyyaml toml tomli tomlkit jinja2 markupsafe werkzeug itsdangerous six attrs cattrs
        python-dateutil pytz tzdata certifi idna charset-normalizer chardet cryptography pyjwt bcrypt paramiko
        pycryptodome pyopenssl httpx aiohttp websockets beautifulsoup4 lxml selenium scrapy playwright pillow
        opencv-python imageio nltk spacy gensim openai anthropic langchain langchain-core llama-index tiktoken
        instructor ray dask pyspark jupyter notebook ipython ipykernel nbformat sympy networkx plotly bokeh dash
        streamlit gradio docker kubernetes ansible fabric invoke psutil pexpect python-dotenv decorator wrapt
        packaging filelock platformdirs pluggy protobuf grpcio orjson ujson simplejson msgpack pyarrow h5py
        numba cython xgboost lightgbm catboost statsmodels shapely geopandas sentry-sdk loguru structlog mcp
        fastmcp
    """.split()),
}

_PYPI_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?")
_NPM_NAME = re.compile(r"(?:@[a-z0-9][a-z0-9._~-]{0,80}/)?[a-z0-9][a-z0-9._~-]{0,120}", re.IGNORECASE)
_TOML_STRING = re.compile(r"\"((?:[^\"\\\n]|\\.){1,300})\"|'([^'\n]{1,300})'")
_DEPENDENCY_LIST = re.compile(r"(?m)^[ \t]*(?:dependencies|requires|[A-Za-z0-9_.-]{1,60})[ \t]*=[ \t]*\[")
_TABLE = re.compile(r"(?m)^[ \t]*\[{1,2}[ \t]*([^\]\n]{1,200}?)[ \t]*\]{1,2}[ \t]*(?:#.*)?$")
_POETRY_TABLE = re.compile(r"tool\.poetry\.(?:dev-)?dependencies|tool\.poetry\.group\.[\w.-]{1,60}\.dependencies")
_LIST_TABLES = re.compile(r"project\.optional-dependencies|dependency-groups")
_KEY = re.compile(r"(?m)^[ \t]*([A-Za-z0-9][A-Za-z0-9._-]{0,98})[ \t]*=[ \t]*(.{0,200})$")


class Dependency(NamedTuple):
    ecosystem: str  # NPM or PYPI
    name: str  # as its registry compares it: npm lowercase, PyPI normalised (PEP 503)
    version: str  # what the file asks for, as written ("==3.8.3", "^4.0.0"); "" when it gives none
    line: int | None


class Lookalike(NamedTuple):
    dependency: Dependency
    other: str  # the name it is one edit from
    popular: bool  # `other` is a name of POPULAR
    beside: bool  # `other` is a dependency of the same file too


def pypi_name(name: str) -> str:
    """A PyPI name as the index compares it (PEP 503): lowercase, each run of "-", "_" and "." one "-"."""
    return re.sub(r"[-_.]+", "-", name).lower()


def within_one_edit(one: str, other: str) -> bool:
    """Whether two different texts are one edit apart (launch.within_one_edit: kept here so that this module
    needs none of the launch checks)."""
    if one == other or abs(len(one) - len(other)) > 1:
        return False
    if len(one) == len(other):
        differ = [index for index in range(len(one)) if one[index] != other[index]]
        if len(differ) == 1:
            return True
        return (len(differ) == 2 and differ[1] == differ[0] + 1
                and one[differ[0]] == other[differ[1]] and one[differ[1]] == other[differ[0]])
    shorter, longer = (one, other) if len(one) < len(other) else (other, one)
    index = 0
    while index < len(shorter) and shorter[index] == longer[index]:
        index += 1
    return shorter[index:] == longer[index + 1:]


def _requirement(text: str, line: int | None) -> Dependency | None:
    """A requirement as pip writes one ("name[extra]>=1.0; marker"); None for anything else."""
    spec = text.split(";", 1)[0].split(" #", 1)[0].strip()
    if not spec or spec.startswith(("-", ".", "/", "~", "#")) or "://" in spec or " @ " in spec + " ":
        return None
    found = _PYPI_NAME.match(spec)
    if found is None:
        return None
    rest = spec[found.end():].strip()
    if rest.startswith("["):
        rest = rest.partition("]")[2].strip()
    if rest and rest[0] not in "=<>~!":
        return None  # no requirement: a sentence, a path
    return Dependency(PYPI, pypi_name(found.group()), "".join(rest.split()), line)


def _requirements(text: str) -> list[Dependency]:
    found = []
    for number, line in enumerate(text.split("\n")[:MAX_DEPENDENCIES * 4], 1):
        dependency = _requirement(line.strip().rstrip("\\"), number)
        if dependency is not None:
            found.append(dependency)
    return found


def _package_json(text: str) -> list[Dependency]:
    try:
        document = jsonutil.loads(text)
    except (ValueError, RecursionError):
        return []
    found = []
    for key in PACKAGE_JSON_KEYS:
        listed = document.get(key) if isinstance(document, dict) else None
        for name, version in listed.items() if isinstance(listed, dict) else ():
            if isinstance(name, str) and _NPM_NAME.fullmatch(name):
                at = text.find(f'"{name}"')
                found.append(Dependency(NPM, name.lower(), version.strip() if isinstance(version, str) else "",
                                        text.count("\n", 0, at) + 1 if at != -1 else None))
    return found


def _pyproject(text: str) -> list[Dependency]:
    found = []
    tables = [(match.start(), match.group(1).strip()) for match in _TABLE.finditer(text)]

    def table_at(position: int) -> str:
        name = ""
        for start, title in tables:
            if start > position:
                break
            name = title
        return name

    for opening in _DEPENDENCY_LIST.finditer(text):
        key = opening.group().split("=", 1)[0].strip()
        table = table_at(opening.start())
        if not (key == "dependencies" and table in ("project", "")
                or key == "requires" and table == "build-system" or _LIST_TABLES.fullmatch(table)):
            continue
        end = text.find("]", opening.end())
        body = text[opening.end():end if end != -1 else opening.end() + 20_000][:20_000]
        for string in _TOML_STRING.finditer(body):
            line = text.count("\n", 0, opening.end() + string.start()) + 1
            dependency = _requirement(string.group(1) or string.group(2) or "", line)
            if dependency is not None:
                found.append(dependency)
    for index, (start, title) in enumerate(tables):
        if not _POETRY_TABLE.fullmatch(title):
            continue
        end = tables[index + 1][0] if index + 1 < len(tables) else len(text)
        for key in _KEY.finditer(text, start, end):
            name = key.group(1)
            if name.lower() == "python":
                continue
            version = _TOML_STRING.match(key.group(2).strip())
            found.append(Dependency(PYPI, pypi_name(name), (version.group(1) or version.group(2)) if version else "",
                                    text.count("\n", 0, key.start(1)) + 1))
    return found


def read(name: str, text: str) -> list[Dependency]:
    """The dependencies a file names, by its lowercased name; [] for a file of no kind this module knows and
    for one that cannot be read as its kind. At most MAX_DEPENDENCIES, each name once (its first place)."""
    text = text.replace("\r\n", "\n")  # a file written on Windows: its lines end as the patterns expect
    if name == PACKAGE_FILE:
        found = _package_json(text)
    elif name == PYPROJECT_FILE:
        found = _pyproject(text)
    elif REQUIREMENTS_FILE.fullmatch(name):
        found = _requirements(text)
    else:
        return []
    once: dict[tuple[str, str], Dependency] = {}
    for dependency in found:
        once.setdefault((dependency.ecosystem, dependency.name), dependency)
        if len(once) >= MAX_DEPENDENCIES:
            break
    return list(once.values())


def _unscoped(name: str) -> str:
    return name.rpartition("/")[2]


def lookalikes(found: list[Dependency]) -> list[Lookalike]:
    """The dependencies named one edit from a well-known package, or from another dependency of the same list
    that is asked for at the same version; at most MAX_FOUND."""
    named = {(dependency.ecosystem, dependency.name): dependency for dependency in found}
    by_length: dict[tuple[str, int], list[str]] = {}
    for ecosystem, names in POPULAR.items():
        for popular in names:
            by_length.setdefault((ecosystem, len(popular)), []).append(popular)
    result: list[Lookalike] = []
    for dependency in found:
        ecosystem, name = dependency.ecosystem, dependency.name
        if len(result) >= MAX_FOUND:
            break
        if name in POPULAR.get(ecosystem, ()) or name.startswith("@") or len(name) < MIN_NAME_CHARS:
            continue  # a scoped npm name is its owner's: the scope is judged by the launch checks
        near = sorted(popular for size in (len(name) - 1, len(name), len(name) + 1)
                      for popular in by_length.get((ecosystem, size), ()) if within_one_edit(name, popular))
        if near:
            result.append(Lookalike(dependency, near[0], True, (ecosystem, near[0]) in named))
            continue
        twin = next((other for other in found
                     if other.ecosystem == ecosystem and other.version and other.version == dependency.version
                     and within_one_edit(_unscoped(other.name), name)), None)
        if twin is not None and name > twin.name:  # each pair once, said of the later name
            result.append(Lookalike(dependency, twin.name, False, True))
    return result
