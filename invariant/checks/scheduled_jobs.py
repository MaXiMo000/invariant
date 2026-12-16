"""scheduled_jobs check: shells out to escrow.

Are the scheduled jobs still running? escrow finds the ones that stopped and
told no one: GitHub Actions schedules (including those GitHub disabled),
Kubernetes CronJobs, and cron jobs that ping in. Runs `escrow <command>
--json` and maps each job's escrow status:

    ok                                   -> pass
    failed, overdue, disabled            -> fail
    never_seen                           -> unverified (no run on record:
                                            escrow can't tell a job that never
                                            ran from one it can't see)
    disabled with intentional: true      -> left out, as escrow leaves it out
                                            (switched off by hand, or suspended)

The run's status follows invariant's rule (any fail is a fail, anything
unverified or nothing checked at all is unverified). escrow exits 1 for a
job that needs attention and also for a repository it could not read (which
it leaves out of the JSON), so an exit code that doesn't match the jobs
reported, or no readable report, is unverified.

Args:
    command: escrow's arguments, starting with check, gha or k8s; --json is
        added. [gha, --org, my-org] / [gha, owner/repo] /
        [check, escrow.yaml, --state, escrow-state.json] / [k8s, -n, batch]
    timeout: seconds to wait for escrow (default 300)
"""
from __future__ import annotations

from ..model import FAIL, PASS, UNVERIFIED, overall
from . import _tool

TOOL = "escrow"
ARGS = {"command": "required", "timeout": "optional"}
MODES = ("check", "gha", "k8s")
_STATUS = {"ok": PASS, "failed": FAIL, "overdue": FAIL, "disabled": FAIL, "never_seen": UNVERIFIED}


def validate(args: dict) -> list[str]:
    command = args["command"]
    if not (isinstance(command, list) and command and all(isinstance(a, str) for a in command)
            and command[0] in MODES):
        return [f"command: must be a list of strings starting with {', '.join(MODES)}"]
    return []


def run(args: dict) -> tuple[str, str, dict]:
    cmd = ["escrow", *args["command"], "--json"]
    proc, why = _tool.run(cmd, "escrow-evidence", args.get("timeout", 300))
    if proc is None:
        return UNVERIFIED, why, {"command": cmd}
    report = _tool.read_json(proc.stdout)
    status, detail = verdict(report, proc.returncode)
    return status, detail or _tool.unreadable("escrow", proc), _tool.evidence(cmd, proc, report)


def verdict(report, exit_code: int) -> tuple[str, str | None]:
    """(status, detail) from escrow's job list; detail None when there is no
    report to read."""
    if not (isinstance(report, list) and all(isinstance(job, dict) for job in report)):
        return UNVERIFIED, None
    jobs = [j for j in report if not (j.get("status") == "disabled" and j.get("intentional"))]
    if not jobs:
        return UNVERIFIED, "escrow found no scheduled job to check"
    if exit_code != (0 if all(j.get("status") == "ok" for j in jobs) else 1):
        return UNVERIFIED, (f"escrow exited {exit_code}, which doesn't match the jobs it reported: "
                            "something it was asked to check could not be read")
    status = overall(_STATUS.get(j.get("status"), UNVERIFIED) for j in jobs)
    problems = [str(j.get("detail")) for j in jobs if j.get("status") != "ok"]
    return status, _tool.summary("job", [str(j.get("status")) for j in jobs], problems)
