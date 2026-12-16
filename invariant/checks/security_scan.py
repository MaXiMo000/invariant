"""security_scan check: shells out to carabiner.

Runs `carabiner scan --json` against a repo and reads its finding list as
evidence. Does not reimplement any of carabiner's engines or baseline logic.

carabiner exits 0 when nothing new reaches the fail threshold, but it also
reports checks that did not happen -- an engine that crashed (ENGINE-ERROR),
a workflow or GitLab file it could not parse (CI000, GL000) -- as low
findings, which the default threshold lets through. Those make the result
unverified, not a pass:

    exit 1 (a finding at or above the threshold)     -> fail
    exit 0, and nothing carabiner could not check    -> pass
    exit 0, with ENGINE-ERROR / CI000 / GL000 in new -> unverified
    exit 2, any other code, or no readable report    -> unverified

carabiner leaves an engine whose scanner isn't installed out of its JSON
entirely, so a pass covers only the engines that ran: use `all: true` on a
machine with the scanners installed for the full set.

Args:
    repo: path to the repository to scan (default ".")
    all: run every engine, not just the fast pre-commit path (default False)
    info: also count informational findings (carabiner hides them from `new`
        by default) (default False)
    fail_on: severity threshold passed through to carabiner's --fail-on,
        overriding its per-engine defaults (default: carabiner's own)
    timeout: seconds to wait for carabiner (default 300); a scanner that
        hangs is unverified, not a hung run
"""
from __future__ import annotations

from ..model import FAIL, PASS, UNVERIFIED
from . import _tool

TOOL = "carabiner"
ARGS = {"repo": "optional", "all": "optional", "info": "optional", "fail_on": "optional",
        "timeout": "optional"}
# carabiner's own rules for "this check did not happen" (NOT_CHECKED in its finding.py).
NOT_CHECKED = {"ENGINE-ERROR", "CI000", "GL000"}


def run(args: dict) -> tuple[str, str, dict]:
    cmd = ["carabiner", "scan", "--root", args.get("repo", "."), "--json"]
    if args.get("all"):
        cmd.append("--all")
    if args.get("info"):
        cmd.append("--info")
    if args.get("fail_on"):
        cmd += ["--fail-on", args["fail_on"]]

    proc, why = _tool.run(cmd, "carabiner-sec", args.get("timeout", 300))
    if proc is None:
        return UNVERIFIED, why, {"command": cmd}
    report = _tool.read_json(proc.stdout)
    status, detail = verdict(report, proc.returncode)
    return status, detail or _tool.unreadable("carabiner", proc), _tool.evidence(cmd, proc, report)


def verdict(report, exit_code: int) -> tuple[str, str | None]:
    """(status, detail) from carabiner's report and exit code; detail None
    when there is no report to read."""
    if exit_code not in (0, 1) or not (isinstance(report, dict) and isinstance(report.get("new"), list)):
        return UNVERIFIED, None
    new = [f for f in report["new"] if isinstance(f, dict)]
    found = ", ".join(sorted({f"{f.get('rule')} ({f.get('severity')})" for f in new}))
    if exit_code == 1:
        if not new:
            return UNVERIFIED, "carabiner exited 1 but reported no new finding"
        return FAIL, f"{len(new)} new finding(s), at least one at or above the fail threshold: {found}"
    not_checked = sorted({f"{f.get('rule')} {f.get('path')}" for f in new if f.get("rule") in NOT_CHECKED})
    if not_checked:
        return UNVERIFIED, f"carabiner could not check everything: {', '.join(not_checked)}"
    return PASS, f"{len(new)} new finding(s), all below the fail threshold" + (f": {found}" if new else "")
