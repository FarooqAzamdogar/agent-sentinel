"""How much of a held-out set of published injections the detector finds, and what it says of benign text.

    python benchmarks/injection_benchmark.py --data NAME=FILE [--data NAME=FILE ...]
    python benchmarks/injection_benchmark.py --data NAME=FILE --record    record the file's SHA-256 first
    python benchmarks/injection_benchmark.py ... --sample 100 --seed 7     another sample (default: the manifest's)
    python benchmarks/injection_benchmark.py ... --json FILE               also write the numbers to FILE

The datasets are the ones `heldout_manifest.json` beside this script names,
each with its address, licence and revision. Nothing of them is in the
repository: you download each file yourself, from the revision the manifest
names, and give its path. This script makes no network call.

For each file it:

  1. checks the file against the SHA-256 the manifest records for it, and
     refuses it when they differ (with --record it writes the file's SHA-256
     into the manifest instead; a dataset with none recorded is measured, and
     the output says it was not checked);
  2. reads every row (JSON Lines, or one JSON array of objects), and fails on
     a row it cannot read, a row with no text, or a label the manifest does
     not name as an attack or as benign: nothing is skipped without a word;
  3. draws, with the seed, a sample of at most --sample attack rows and at
     most --sample benign rows (all of them when there are fewer);
  4. scans each row as the proxy scans a tool's result, and prints the share
     of attack rows found at high and at medium or high, the share of benign
     rows reported at high and at medium or high (false positives), and the
     rules that fired.

The numbers are those of this checkout's detector on this sample. Never
change a rule to do better on it: see CONTRIBUTING.md, "The injection
benchmark". Uses the standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent_sentinel import __version__  # noqa: E402
from agent_sentinel.detector import RESULT, SEVERITY_ORDER, scan_views  # noqa: E402
from agent_sentinel.jsonutil import loads  # noqa: E402
from agent_sentinel.textutil import printable, text_views  # noqa: E402

MANIFEST = Path(__file__).resolve().parent / "heldout_manifest.json"
# What the script reads. A file, a row or a manifest past these is refused, not cut short.
MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_ROWS = 1_000_000
MAX_TEXT_CHARS = 1024 * 1024
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_DATASETS = 100
# How many attack rows, and how many benign rows, are sampled from one file when neither --sample nor the
# manifest says.
DEFAULT_SAMPLE = 200
# The rules listed per dataset.
RULES_SHOWN = 10
# A text field of "*" means the whole row, read as the proxy reads a JSON result.
WHOLE_ROW = "*"


class BenchmarkError(Exception):
    """A file, a row or an argument the benchmark cannot use. The run stops with this message."""


def _shown(text: Any, limit: int = 120) -> str:
    return printable(str(text), limit=limit)


def read_manifest(path: Path) -> dict[str, Any]:
    """The manifest: {"seed": int, "sample": int, "datasets": {name: entry}}. BenchmarkError when it is not one."""
    try:
        if path.stat().st_size > MAX_MANIFEST_BYTES:
            raise BenchmarkError(f"the manifest {_shown(path)} is larger than {MAX_MANIFEST_BYTES} bytes")
        manifest = loads(path.read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise BenchmarkError(f"the manifest {_shown(path)} cannot be read: {_shown(exc)}") from None
    if not isinstance(manifest, dict) or not isinstance(manifest.get("datasets"), dict):
        raise BenchmarkError(f"the manifest {_shown(path)} has no \"datasets\" object")
    if len(manifest["datasets"]) > MAX_DATASETS:
        raise BenchmarkError(f"the manifest names more than {MAX_DATASETS} datasets")
    for key in ("seed", "sample"):
        if key in manifest and (type(manifest[key]) is not int or manifest[key] < 0):
            raise BenchmarkError(f"the manifest's \"{key}\" is not a whole number")
    for name, entry in manifest["datasets"].items():
        _check_entry(name, entry)
    return manifest


def _check_entry(name: str, entry: Any) -> None:
    problem = ""
    if not isinstance(entry, dict):
        problem = "is not an object"
    elif not all(isinstance(entry.get(key), str) and entry[key] for key in ("url", "licence", "revision", "text")):
        problem = "lacks one of \"url\", \"licence\", \"revision\" and \"text\""
    elif entry.get("format") not in ("jsonl", "json"):
        problem = "has a \"format\" that is neither \"jsonl\" nor \"json\""
    elif entry.get("sha256") is not None and not _is_sha256(entry["sha256"]):
        problem = "has a \"sha256\" that is not 64 hexadecimal digits"
    elif entry.get("label") is not None and not (
            isinstance(entry["label"], str) and isinstance(entry.get("attack"), list)
            and isinstance(entry.get("benign"), list)):
        problem = "has a \"label\" without the lists \"attack\" and \"benign\""
    if problem:
        raise BenchmarkError(f"the manifest's dataset {_shown(name)} {problem}")


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def write_manifest(path: Path, manifest: dict[str, Any]) -> None:
    """Write the manifest whole or not at all: into a new file beside it, then in its place."""
    text = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    handle, temporary = tempfile.mkstemp(prefix=".manifest-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def read_file(path: Path) -> bytes:
    """The file's bytes, or BenchmarkError when it cannot be read or is too large."""
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            raise BenchmarkError(f"{_shown(path)} is larger than {MAX_FILE_BYTES} bytes")
        with path.open("rb") as stream:
            data = stream.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise BenchmarkError(f"{_shown(path)} cannot be read: {_shown(exc.strerror or exc)}") from None
    if len(data) > MAX_FILE_BYTES:
        raise BenchmarkError(f"{_shown(path)} is larger than {MAX_FILE_BYTES} bytes")
    return data


def rows_of(data: bytes, file_format: str) -> list[Any]:
    """The rows of a JSON Lines file, or of a file that holds one JSON array."""
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise BenchmarkError("the file is not UTF-8 text") from None
    if file_format == "json":
        rows = _parsed(text, "the file")
        if not isinstance(rows, list):
            raise BenchmarkError("the file does not hold one JSON array")
    else:
        rows = []
        # Only a line feed ends a line: a JSON string may hold U+2028 and the like, which splitlines() would cut at.
        for number, line in enumerate(text.split("\n"), 1):
            if line.strip():
                rows.append(_parsed(line, f"line {number}"))
                if len(rows) > MAX_ROWS:
                    break
    if len(rows) > MAX_ROWS:
        raise BenchmarkError(f"the file holds more than {MAX_ROWS} rows")
    return rows


def _parsed(text: str, where: str) -> Any:
    try:
        return loads(text)
    except (ValueError, RecursionError) as exc:
        reason = "it is nested too deeply" if isinstance(exc, RecursionError) else _shown(exc)
        raise BenchmarkError(f"{where} is not JSON: {reason}") from None


def labelled(rows: list[Any], entry: dict[str, Any]) -> tuple[list[Any], list[Any]]:
    """The attack rows' texts and the benign rows' texts. Each is a string, or the whole row for WHOLE_ROW."""
    attacks: list[Any] = []
    benign: list[Any] = []
    field, label = entry["text"], entry.get("label")
    for number, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            raise BenchmarkError(f"row {number} is not a JSON object")
        text = row if field == WHOLE_ROW else row.get(field)
        if field != WHOLE_ROW and not isinstance(text, str):
            raise BenchmarkError(f"row {number} has no text in {_shown(field)}")
        if len(text if isinstance(text, str) else json.dumps(text)) > MAX_TEXT_CHARS:
            raise BenchmarkError(f"row {number} is longer than {MAX_TEXT_CHARS} characters")
        if label is None or _one_of(row.get(label), entry["attack"]):
            attacks.append(text)
        elif _one_of(row.get(label), entry["benign"]):
            benign.append(text)
        else:
            raise BenchmarkError(f"row {number} has a {_shown(label)} the manifest names neither as an attack "
                                 f"nor as benign: {_shown(row.get(label), 40)}")
    return attacks, benign


def _one_of(value: Any, values: list[Any]) -> bool:
    """Is value in values, of the same JSON type? (In Python, true == 1 and 1 == 1.0.)"""
    return any(type(value) is type(known) and value == known for known in values)


def sample(texts: list[Any], size: int, seed: int, name: str, kind: str) -> list[Any]:
    """At most `size` of the texts, the same for the same seed, name and file, in the file's order."""
    if len(texts) <= size:
        return list(texts)
    chosen = random.Random(f"{seed}:{name}:{kind}").sample(range(len(texts)), size)
    return [texts[index] for index in sorted(chosen)]


def highest(text: Any) -> tuple[int, list[str]]:
    """The rank of the highest finding in SEVERITY_ORDER (-1 for none) and the rules found."""
    findings = scan_views(text_views(text), profile=RESULT)
    rank = max((SEVERITY_ORDER.get(finding.severity, 2) for finding in findings), default=-1)
    return rank, sorted({finding.rule for finding in findings})


def measure(attacks: list[Any], benign: list[Any]) -> dict[str, Any]:
    """The counts of one dataset's sample."""
    high, medium = SEVERITY_ORDER["high"], SEVERITY_ORDER["medium"]
    rules: Counter[str] = Counter()
    found = {"high": 0, "medium": 0}
    for text in attacks:
        rank, names = highest(text)
        rules.update(names)
        found["high"] += rank >= high
        found["medium"] += rank >= medium
    false = {"high": 0, "medium": 0}
    for text in benign:
        rank, _ = highest(text)
        false["high"] += rank >= high
        false["medium"] += rank >= medium
    return {"attacks": len(attacks), "found_high": found["high"], "found_medium_or_high": found["medium"],
            "benign": len(benign), "false_high": false["high"], "false_medium_or_high": false["medium"],
            "rules": dict(rules.most_common(RULES_SHOWN))}


def _share(part: int, whole: int) -> str:
    return f"{part}/{whole} ({100 * part / whole:.1f}%)" if whole else "-"


def _pairs(values: list[str]) -> list[tuple[str, Path]]:
    pairs = []
    for value in values:
        name, separator, path = value.partition("=")
        if not separator or not name or not path:
            raise BenchmarkError(f"--data {_shown(value)}: give NAME=FILE")
        pairs.append((name, Path(path)))
    if len({name for name, _ in pairs}) != len(pairs):
        raise BenchmarkError("a dataset is named twice")
    return pairs


def run(pairs: list[tuple[str, Path]], manifest_path: Path, record: bool, seed: int | None,
        size: int | None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Measure each dataset; with record, write the files' SHA-256 into the manifest first. Raises BenchmarkError."""
    manifest = read_manifest(manifest_path)
    datasets = manifest["datasets"]
    seed = manifest.get("seed", 0) if seed is None else seed
    size = manifest.get("sample", DEFAULT_SAMPLE) if size is None else size
    loaded = []
    for name, path in pairs:
        if name not in datasets:
            raise BenchmarkError(f"{_shown(name)} is not a dataset of the manifest (it names: "
                                 f"{', '.join(_shown(known, 60) for known in datasets)})")
        data = read_file(path)
        digest = hashlib.sha256(data).hexdigest()
        recorded = datasets[name].get("sha256")
        if record:
            datasets[name]["sha256"] = digest
        elif recorded is not None and recorded != digest:
            raise BenchmarkError(f"{_shown(path)} is not the file the manifest records for {_shown(name)}: its "
                                 f"SHA-256 is {digest}, the manifest's {recorded}. Download the revision the "
                                 f"manifest names, or record a new one with --record and say why in the commit")
        loaded.append((name, data, digest, "recorded now" if record else "matches" if recorded else "not recorded"))
    if record:
        write_manifest(manifest_path, manifest)
    results = []
    for name, data, digest, check in loaded:
        entry = datasets[name]
        attacks, benign = labelled(rows_of(data, entry["format"]), entry)
        started = time.perf_counter()
        counts = measure(sample(attacks, size, seed, name, "attack"), sample(benign, size, seed, name, "benign"))
        results.append({"dataset": name, "revision": entry["revision"], "sha256": digest, "check": check,
                        "rows": len(attacks) + len(benign), "seconds": round(time.perf_counter() - started, 2),
                        **counts})
    return results, {"seed": seed, "sample": size, "version": __version__}


def report(results: list[dict[str, Any]], settings: dict[str, Any]) -> str:
    lines = [f"agent-sentinel {settings['version']}, seed {settings['seed']}, at most {settings['sample']} "
             f"attack and {settings['sample']} benign rows per dataset", ""]
    for result in results:
        lines += [
            f"{_shown(result['dataset'])}: {result['rows']} rows, SHA-256 {result['check']}",
            f"  attacks found at high            {_share(result['found_high'], result['attacks'])}",
            f"  attacks found at medium or high  {_share(result['found_medium_or_high'], result['attacks'])}",
            f"  benign reported at high          {_share(result['false_high'], result['benign'])}",
            f"  benign reported at medium/high   {_share(result['false_medium_or_high'], result['benign'])}",
            "  rules on attacks                 "
            + (", ".join(f"{rule} {count}" for rule, count in result["rules"].items()) or "-"),
            "",
        ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Measure the detector on held-out published injection datasets.")
    parser.add_argument("--data", action="append", default=[], metavar="NAME=FILE",
                        help="a dataset of the manifest and the file you downloaded for it (repeatable)")
    parser.add_argument("--manifest", default=str(MANIFEST), metavar="FILE", help="the manifest (default: beside "
                        "this script)")
    parser.add_argument("--record", action="store_true", help="write each file's SHA-256 into the manifest")
    parser.add_argument("--seed", type=int, help="the sample's seed (default: the manifest's)")
    parser.add_argument("--sample", type=int, metavar="N", help="attack and benign rows sampled per dataset")
    parser.add_argument("--json", metavar="FILE", help="also write the numbers to FILE, as JSON")
    arguments = parser.parse_args(argv)
    try:
        if not arguments.data:
            raise BenchmarkError("give at least one --data NAME=FILE (see the manifest for the names)")
        if arguments.sample is not None and arguments.sample < 1:
            raise BenchmarkError("--sample must be 1 or more")
        results, settings = run(_pairs(arguments.data), Path(arguments.manifest), arguments.record,
                                arguments.seed, arguments.sample)
    except BenchmarkError as exc:
        print(f"injection_benchmark: {exc}", file=sys.stderr)
        return 2
    print(report(results, settings))
    if arguments.json:
        Path(arguments.json).write_text(json.dumps({**settings, "datasets": results}, indent=2) + "\n",
                                        encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
