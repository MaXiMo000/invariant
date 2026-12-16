"""network_allowlist check: shells out to drift.

Does each device on the network contact only what it's allowed to? Runs
`drift check <capture> <claims> --json` and takes drift's own verdict, which
already follows the same rule as invariant: pass, fail, or unverified (a
declared device that never appears, a device with no claims, an empty
capture), and unverified is never a pass.

    drift status pass / fail / unverified, with its matching exit 0 / 1 / 2
        -> the same status
    no readable report (drift could not run), an unknown schema_version, or
    an exit code that contradicts the report -> unverified

Args:
    capture: a packet capture (.pcap / .pcapng) or a Zeek log directory
    claims: drift's claims file: each device's allowed destinations, or its
        maker's RFC 8520 MUD file
    timeout: seconds to wait for drift (default 300)

Needs drift 0.5 or newer (its schema_version 1 report); an older drift's
output is reported unverified, saying so.
"""
from __future__ import annotations

from ..model import FAIL, PASS, UNVERIFIED
from . import _tool

TOOL = "drift"
ARGS = {"capture": "required", "claims": "required", "timeout": "optional"}
_EXIT = {PASS: 0, FAIL: 1, UNVERIFIED: 2}


def run(args: dict) -> tuple[str, str, dict]:
    cmd = ["drift", "check", args["capture"], args["claims"], "--json"]
    proc, why = _tool.run(cmd, "drift-evidence", args.get("timeout", 300))
    if proc is None:
        return UNVERIFIED, why, {"command": cmd}
    report = _tool.read_json(proc.stdout)
    status, detail = verdict(report, proc.returncode)
    return status, detail or _tool.unreadable("drift", proc), _tool.evidence(cmd, proc, report)


def verdict(report, exit_code: int) -> tuple[str, str | None]:
    """(status, detail) from drift's schema_version 1 report; detail None
    when there is no report to read."""
    if isinstance(report, list):
        return UNVERIFIED, ("drift printed its pre-0.5 report, which has no overall status: "
                            "network_allowlist needs drift-evidence 0.5 or newer")
    if not (isinstance(report, dict) and report.get("schema_version") == 1
            and report.get("status") in _EXIT and isinstance(report.get("results"), list)):
        return UNVERIFIED, None
    status = report["status"]
    if exit_code != _EXIT[status]:
        return UNVERIFIED, f"drift exited {exit_code}, which contradicts its report ({status})"
    devices = [r for r in report["results"] if isinstance(r, dict)]
    problems = [str(r.get("detail")) for r in devices if r.get("status") != PASS]
    return status, _tool.summary("device", [str(r.get("status")) for r in devices], problems)
