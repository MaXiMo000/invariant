"""postgres_restore check: shells out to firedrill.

Does not reimplement any of firedrill's restore-and-verify logic -- runs
`firedrill run <dump> --json <tmpfile> --quiet` and reads its report as
evidence. firedrill exits 1 both when a restore was verified and broken and
when it could not be verified at all; its report's `verified` field is what
tells them apart, so the report, not the exit code, decides:

    verified false                    -> unverified (Docker down, a timeout...)
    verified true, ok true,  exit 0   -> pass
    verified true, ok false, exit 1   -> fail
    no readable report, or an exit code that contradicts it -> unverified

Args:
    dump: path to a pg_dump archive
    fail_on: severity threshold passed through to firedrill (optional)
    timeout: seconds to wait for firedrill (default 900, generous because a
        real restore is the point); a restore that never returns is
        unverified, not a hung run
"""
from __future__ import annotations

import os
import pathlib
import tempfile

from ..model import FAIL, PASS, UNVERIFIED
from . import _tool

TOOL = "firedrill"
ARGS = {"dump": "required", "fail_on": "optional", "timeout": "optional"}


def run(args: dict) -> tuple[str, str, dict]:
    fd, report_path = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    cmd = ["firedrill", "run", args["dump"], "--json", report_path, "--quiet"]
    if "fail_on" in args:
        cmd += ["--fail-on", args["fail_on"]]
    try:
        proc, why = _tool.run(cmd, "firedrill", args.get("timeout", 900))
        try:
            report = _tool.read_json(pathlib.Path(report_path).read_text(encoding="utf-8"))
        except OSError:
            report = None
    finally:
        pathlib.Path(report_path).unlink(missing_ok=True)
    if proc is None:
        return UNVERIFIED, why, {"command": cmd}
    status, detail = verdict(report, proc.returncode)
    return (status, detail or _tool.unreadable("firedrill", proc),
            _tool.evidence(cmd, proc, report, report_from_stdout=False))


def verdict(report, exit_code: int) -> tuple[str, str | None]:
    """(status, detail) from firedrill's own report; detail None when there
    is no report to read."""
    if not (isinstance(report, dict) and isinstance(report.get("verified"), bool)
            and isinstance(report.get("ok"), bool)):
        return UNVERIFIED, None
    rules = ", ".join(f"{f.get('rule')} ({f.get('severity')})" for f in report.get("findings") or [])
    if not report["verified"]:
        return UNVERIFIED, "firedrill could not verify the restore" + (f": {rules}" if rules else "")
    if exit_code != (0 if report["ok"] else 1):
        return UNVERIFIED, f"firedrill exited {exit_code}, which contradicts its report (ok={report['ok']})"
    if report["ok"]:
        tier = report.get("tier", "full")
        return PASS, "firedrill restored the archive and it checked out" + (
            "" if tier == "full" else f" ({tier} tier)")
    return FAIL, f"firedrill restored the archive and found problems: {rules}"
