"""Running a wrapped proof tool, shared by every check type that shells out.

The guarantees live here once: a tool that is missing, hangs, can't start or
prints no readable report is unverified, never a pass. Each check type then
reads the tool's own verdict from its report, and treats an exit code that
contradicts that verdict as unverified too.
"""
from __future__ import annotations

import collections
import json
import shutil
import subprocess


def run(cmd: list[str], install: str, timeout: float) -> tuple[subprocess.CompletedProcess | None, str]:
    """(the finished process, "") or (None, why it could not run)."""
    if shutil.which(cmd[0]) is None:
        return None, f"{cmd[0]} is not installed (pip install {install})"
    try:
        return subprocess.run(cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL,
                              timeout=timeout), ""
    except subprocess.TimeoutExpired:
        return None, f"{cmd[0]} did not finish within {timeout}s"
    except OSError as exc:
        return None, f"could not start {cmd[0]}: {exc}"


def read_json(text: str | None):
    """The parsed document, or None if `text` isn't JSON."""
    try:
        return json.loads(text or "")
    except ValueError:
        return None


def evidence(cmd: list[str], proc: subprocess.CompletedProcess, report, report_from_stdout: bool = True) -> dict:
    """What the tool was asked and what it said. stdout is kept only when it
    is not already the parsed report."""
    record = {"command": cmd, "exit_code": proc.returncode, "report": report, "stderr": proc.stderr}
    if report is None or not report_from_stdout:
        record["stdout"] = proc.stdout
    return record


def unreadable(tool: str, proc: subprocess.CompletedProcess) -> str:
    """Detail for a run that produced no report invariant can read."""
    lines = [line for line in (proc.stderr or "").strip().splitlines() if line.strip()]
    reason = f": {lines[-1]}" if lines else ""
    return f"{tool} printed no report invariant can read (exit {proc.returncode}){reason}"


def summary(noun: str, statuses: list[str], problems: list[str]) -> str:
    """'3 job(s): 1 failed, 2 ok; <first problem> (+1 more)'."""
    counts = ", ".join(f"{n} {status}" for status, n in sorted(collections.Counter(statuses).items()))
    text = f"{len(statuses)} {noun}(s): {counts}"
    if problems:
        text += f"; {problems[0]}" + (f" (+{len(problems) - 1} more)" if len(problems) > 1 else "")
    return text
