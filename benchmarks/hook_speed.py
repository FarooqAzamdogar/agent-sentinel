"""How long one Claude Code hook call takes, and what it loads: a measurement to run before and after a change.

    python benchmarks/hook_speed.py                 measure, print a table
    python benchmarks/hook_speed.py --runs 60       more calls per case (default 30)
    python benchmarks/hook_speed.py --json FILE     also write the numbers to FILE
    python benchmarks/hook_speed.py --modules       list every module the plain hook call imports

Claude Code starts `agent-sentinel hook claude-code` anew for every event, so
what a call costs is mostly what Python does before the first line of the
check runs: starting, importing, compiling patterns. This script starts the
command the way Claude Code does (a new process, the event on stdin) and
reports, for each case:

  wall time    per call, over --runs calls after two that are not counted:
               the median, the fastest, and the spread (the 10th and 90th
               percentile);
  imports      what `python -X importtime` says the imports took, how many
               modules were imported, and the modules that took longest
               themselves;
  peak memory  the most memory the process held (the peak working set on
               Windows, the maximum resident set elsewhere).

The cases are the bare interpreter (what no change here can remove),
`agent-sentinel --version`, a PreToolUse call for a tool with a plain rule, a
PreToolUse call for a Bash command, a PostToolUse call whose result is
scanned, and the first of them once more without compiled bytecode (what an
install that was not compiled pays).

It uses the standard library only and the network never. The policy is the
`claude-code` template, written into a temporary home with its own settings
and state paths. The child processes inherit only interpreter and locale
settings. A busy machine gives larger numbers, so compare runs made close
together.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

# Calls made before the counted ones, so that the file cache and the bytecode are warm.
WARM_UP_RUNS = 2
DEFAULT_RUNS = 30
# The calls of the case without bytecode: each compiles the whole package, so fewer are made.
UNCOMPILED_RUNS = 5
# The modules listed under "slowest imports".
SLOWEST_SHOWN = 8
# No single call may take longer; one that does ends the measurement.
CALL_TIMEOUT_SECONDS = 120
# The calls of one session. The template allows 120 calls a minute in a session, and a measurement makes
# them faster than that: past the limit it would time refusals, so every so many calls a new session starts.
CALLS_PER_SESSION = 100

EVENTS: dict[str, dict[str, Any]] = {
    "PreToolUse Read": {
        "session_id": "bench", "hook_event_name": "PreToolUse", "tool_name": "Read", "tool_use_id": "t1",
        "tool_input": {"file_path": "notes.txt"}, "permission_mode": "default", "cwd": "/home/user/project",
    },
    "PreToolUse Bash": {
        "session_id": "bench", "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_use_id": "t2",
        "tool_input": {"command": "git status --short", "description": "Show the working tree"},
        "permission_mode": "default", "cwd": "/home/user/project",
    },
    "PostToolUse WebFetch": {
        "session_id": "bench", "hook_event_name": "PostToolUse", "tool_name": "WebFetch", "tool_use_id": "t3",
        "tool_input": {"url": "https://docs.example.com/page", "prompt": "Summarise the page"},
        "tool_response": {"bytes": 5120, "code": 200, "codeText": "OK", "durationMs": 840,
                          "result": "The page explains the setup in three steps. " * 40,
                          "url": "https://docs.example.com/page"},
        "permission_mode": "default", "cwd": "/home/user/project",
    },
}

# Runs the command line in this process and then says, as the last line of stderr, the most memory it held.
_PEAK_MEMORY_PROGRAM = r"""
import sys
def peak_bytes():
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes
        class Counters(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
                (name, ctypes.c_size_t) for name in (
                    "PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage", "QuotaPagedPoolUsage",
                    "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage")]
        counters = Counters()
        counters.cb = ctypes.sizeof(counters)
        kernel32 = ctypes.WinDLL("kernel32")
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        kernel32.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
        if not kernel32.K32GetProcessMemoryInfo(kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
            return 0
        return counters.PeakWorkingSetSize
    import resource
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return peak if sys.platform == "darwin" else peak * 1024
status = 0
try:
    if len(sys.argv) > 1:
        from agent_sentinel.__main__ import main
        status = main(sys.argv[1:])
except SystemExit as exc:
    status = exc.code
real = sys.__stderr__
real.write("\npeak-bytes %d\n" % peak_bytes())
real.flush()
sys.exit(status)
"""


def _environment(home: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    """The environment of every call: this checkout's package, and a home that is the temporary folder."""
    # Keep interpreter and locale settings only. A host-specific override such as CLAUDE_CONFIG_DIR
    # takes precedence over HOME, and real secret values would change the work the guard has to do.
    keep = {"PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH",
            "LANG", "LC_ALL", "LC_CTYPE"}
    environment = {name: value for name, value in os.environ.items() if name.upper() in keep}
    environment.update({
        "PYTHONPATH": str(ROOT), "PYTHONNOUSERSITE": "1", "HOME": str(home), "USERPROFILE": str(home),
        "APPDATA": str(home / "AppData" / "Roaming"), "LOCALAPPDATA": str(home / "AppData" / "Local"),
        "XDG_CONFIG_HOME": str(home / ".config"), "TMP": str(home), "TEMP": str(home), "TMPDIR": str(home),
        "AGENT_SENTINEL_HOME": str(home / ".agent-sentinel"),
    })
    environment.update(extra or {})
    return environment


def _call(command: list[str], stdin: bytes, environment: dict[str, str]) -> tuple[float, subprocess.CompletedProcess]:
    """Time one successful call. For every probe with an event, the hook must pass it silently."""
    started = time.perf_counter()
    done = subprocess.run(command, input=stdin, capture_output=True, timeout=CALL_TIMEOUT_SECONDS, env=environment,
                          cwd=environment["HOME"], check=False)
    elapsed = time.perf_counter() - started
    if done.returncode != 0 or (stdin and done.stdout.strip()):
        raise SystemExit(f"the call did not end as expected (exit code {done.returncode}): "
                         f"{' '.join(command)}\n{done.stdout.decode('utf-8', 'replace')}\n"
                         f"{done.stderr.decode('utf-8', 'replace')}")
    return elapsed, done


def _percentile(sorted_values: list[float], fraction: float) -> float:
    """The value that this fraction of the sorted values does not exceed (the nearest one; no interpolation)."""
    return sorted_values[min(len(sorted_values) - 1, max(0, round(fraction * (len(sorted_values) - 1))))]


def _stdin(event: dict[str, Any] | None, name: str, number: int = 0) -> bytes:
    """What the call reads: nothing, or the event as one of a session of this case (see CALLS_PER_SESSION)."""
    if event is None:
        return b""
    session = f"bench-{'-'.join(name.split())}-{number // CALLS_PER_SESSION}"
    # Every Claude Code event names its transcript. None of the measured hooks needs its contents.
    transcript = Path(event["cwd"]) / f"{session}.jsonl"
    return json.dumps({**event, "session_id": session, "transcript_path": str(transcript)}).encode("utf-8")


def _wall_time(command: list[str], event: dict[str, Any] | None, name: str, environment: dict[str, str],
               runs: int) -> dict[str, float]:
    """The wall time of the call in milliseconds: median, fastest, and the 10th and 90th percentile.

    Every call must end with exit code 0, and one that answers an event must print nothing: each event
    here is one the template lets through without a word, and a refusal would be another measurement.
    """
    times = []
    for number in range(WARM_UP_RUNS + runs):
        seconds, _ = _call(command, _stdin(event, name, number), environment)
        if number >= WARM_UP_RUNS:
            times.append(seconds * 1000)
    times.sort()
    return {"median_ms": round(statistics.median(times), 1), "min_ms": round(times[0], 1),
            "p10_ms": round(_percentile(times, 0.1), 1), "p90_ms": round(_percentile(times, 0.9), 1),
            "runs": runs}


def _import_times(python_options: list[str], words: list[str], stdin: bytes,
                  environment: dict[str, str]) -> dict[str, Any]:
    """What `-X importtime` reports for the call: the time in imports, the modules, and the slowest of them."""
    command = [sys.executable, "-X", "importtime", *python_options, *words]
    _, done = _call(command, stdin, environment)
    own_times: dict[str, int] = {}
    for line in done.stderr.decode("utf-8", "replace").splitlines():
        # "import time:      1026 |      12176 |         re": the module's own microseconds, then with what it imports.
        if not line.startswith("import time:") or "self [us]" in line:
            continue
        own, _, rest = line[len("import time:"):].partition("|")
        name = rest.partition("|")[2].strip()
        if own.strip().isdigit() and name:
            own_times[name] = own_times.get(name, 0) + int(own)
    slowest = sorted(own_times.items(), key=lambda item: -item[1])[:SLOWEST_SHOWN]
    package = sorted(name for name in own_times if name == "agent_sentinel" or name.startswith("agent_sentinel."))
    return {
        "import_ms": round(sum(own_times.values()) / 1000, 1),
        "modules": len(own_times),
        "package_modules": len(package),
        "package_import_ms": round(sum(own_times[name] for name in package) / 1000, 1),
        "slowest": [[name, round(microseconds / 1000, 1)] for name, microseconds in slowest],
        "all_modules": sorted(own_times),
    }


def _peak_memory(words: list[str], stdin: bytes, environment: dict[str, str]) -> float:
    """The most memory the call held, in MiB (0 when it could not be read)."""
    _, done = _call([sys.executable, "-c", _PEAK_MEMORY_PROGRAM, *words], stdin, environment)
    for line in reversed(done.stderr.decode("utf-8", "replace").splitlines()):
        if line.startswith("peak-bytes "):
            return round(int(line.split()[1]) / (1024 * 1024), 1)
    return 0.0


def _free_memory_note() -> str:
    """How loaded the machine is, as far as the standard library can say without starting anything."""
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        class Status(ctypes.Structure):
            _fields_ = [("dwLength", wintypes.DWORD), ("dwMemoryLoad", wintypes.DWORD)] + [
                (name, ctypes.c_ulonglong) for name in (
                    "ullTotalPhys", "ullAvailPhys", "ullTotalPageFile", "ullAvailPageFile", "ullTotalVirtual",
                    "ullAvailVirtual", "ullAvailExtendedVirtual")]

        status = Status()
        status.dwLength = ctypes.sizeof(status)
        if ctypes.WinDLL("kernel32").GlobalMemoryStatusEx(ctypes.byref(status)):
            gib = 1024 ** 3
            return (f"memory in use {status.dwMemoryLoad}%, physical free {status.ullAvailPhys / gib:.1f} of "
                    f"{status.ullTotalPhys / gib:.1f} GiB, commit free {status.ullAvailPageFile / gib:.1f} GiB")
        return "memory load unknown"
    try:
        one, five, fifteen = os.getloadavg()
    except (AttributeError, OSError):
        return "load unknown"
    return f"load average {one:.2f} {five:.2f} {fifteen:.2f} on {os.cpu_count()} processors"


def _hook_cases(home: Path, policy: Path) -> list[tuple[str, list[str], dict[str, Any]]]:
    """The actual hook invocation and sample for each of the three probes."""
    hook = ["hook", "claude-code", "--policy", str(policy), "--state-dir", str(home / "state")]
    return [(f"hook, {name}", hook, dict(event, cwd=str(home))) for name, event in EVENTS.items()]


def measure(runs: int) -> dict[str, Any]:
    """Every case's numbers, with the machine they were measured on."""
    with tempfile.TemporaryDirectory(prefix="agent-sentinel-bench-") as folder:
        home = Path(folder).resolve()  # the long name: the policy refuses a path spelled with a short one
        environment = _environment(home)
        policy = home / "policy.json"
        _, written = _call([sys.executable, "-m", "agent_sentinel", "init", "--template", "claude-code",
                            "--out", str(policy)], b"", environment)
        if not policy.is_file():
            raise SystemExit(f"the policy could not be written:\n{written.stderr.decode('utf-8', 'replace')}")
        # name, the command's words, the event it reads (None: nothing)
        cases: list[tuple[str, list[str], dict[str, Any] | None]] = [("agent-sentinel --version", ["--version"], None)]
        cases += _hook_cases(home, policy)

        results: dict[str, Any] = {}
        bare = [sys.executable, "-c", "pass"]
        results["python -c pass"] = {**_wall_time(bare, None, "python", environment, runs),
                                     **_import_times([], ["-c", "pass"], b"", environment),
                                     "peak_mib": _peak_memory([], b"", environment)}
        for name, words, event in cases:
            command = [sys.executable, "-m", "agent_sentinel", *words]
            results[name] = {**_wall_time(command, event, name, environment, runs),
                             **_import_times(["-m", "agent_sentinel"], words, _stdin(event, name), environment),
                             "peak_mib": _peak_memory(words, _stdin(event, name), environment)}

        # No compiled bytecode: nothing is read from __pycache__ (the prefix is an empty folder) and nothing kept.
        uncompiled = _environment(home, {"PYTHONPYCACHEPREFIX": str(home / "no-bytecode"),
                                         "PYTHONDONTWRITEBYTECODE": "1"})
        name, words, event = cases[1]
        results[f"{name}, no bytecode"] = _wall_time(
            [sys.executable, "-m", "agent_sentinel", *words], event, name, uncompiled, min(runs, UNCOMPILED_RUNS))
    return {
        "python": platform.python_version(),
        "implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "processor": platform.processor() or platform.machine(),
        "processors": os.cpu_count(),
        "load": _free_memory_note(),
        "cases": results,
    }


def _print(report: dict[str, Any], show_modules: bool) -> None:
    print(f"Python {report['python']} ({report['implementation']}) on {report['platform']}")
    print(f"{report['processor']}, {report['processors']} processors; {report['load']}")
    print()
    print(f"{'case':<34}{'median':>9}{'fastest':>9}{'p10':>8}{'p90':>8}{'imports':>9}{'modules':>9}{'peak':>10}")
    for name, case in report["cases"].items():
        imports = f"{case['import_ms']:.0f} ms" if "import_ms" in case else "-"
        modules = str(case["modules"]) if "modules" in case else "-"
        peak = f"{case['peak_mib']:.1f} MiB" if case.get("peak_mib") else "-"
        print(f"{name:<34}{case['median_ms']:>6.0f} ms{case['min_ms']:>6.0f} ms{case['p10_ms']:>5.0f} ms"
              f"{case['p90_ms']:>5.0f} ms{imports:>9}{modules:>9}{peak:>10}")
    print()
    print("Wall time is per call, in a new process. Imports is the time `-X importtime` gives to imports in a")
    print("separate call, which that option itself makes slower. Modules counts every module imported.")
    for name, case in report["cases"].items():
        if "slowest" not in case or name == "python -c pass":
            continue
        print()
        print(f"{name}: {case['package_modules']} modules of the package, {case['package_import_ms']:.0f} ms; "
              "slowest imports (own time):")
        print("  " + ", ".join(f"{module} {milliseconds:.0f} ms" for module, milliseconds in case["slowest"]))
        if show_modules and name == "hook, PreToolUse Read":
            print("  every module: " + " ".join(case["all_modules"]))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Measure one Claude Code hook call: wall time, imports, memory.")
    parser.add_argument("--runs", type=int, default=DEFAULT_RUNS, metavar="N",
                        help=f"calls measured per case (default {DEFAULT_RUNS})")
    parser.add_argument("--json", metavar="FILE", help="also write the numbers to FILE, as JSON")
    parser.add_argument("--modules", action="store_true", help="list every module the plain hook call imports")
    args = parser.parse_args(argv)
    if args.runs < 1:
        parser.error("--runs must be at least 1")
    report = measure(args.runs)
    _print(report, args.modules)
    if args.json:
        Path(args.json).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
