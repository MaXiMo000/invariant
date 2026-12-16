"""Run validated invariants, print the report or the --json document, write
a proof bundle if asked, return the process exit code.

Exit codes: 0 every check passed, 1 any check failed, 2 any check could not
be verified (and none failed) or the run itself could not happen.
"""
from __future__ import annotations

import datetime
import json
import os
import pathlib
import re
import sys
import time

from . import __version__
from .checks import REGISTRY
from .config import ConfigError, load_config, validate
from .evidence import BundleError, write as write_evidence
from .signing import SigningError
from .model import CheckResult, FAIL, PASS, UNVERIFIED, overall
from .redact import scrub, secrets_in

SCHEMA_VERSION = 1
EXIT = {PASS: 0, FAIL: 1, UNVERIFIED: 2}
_MARK = {PASS: "PASS", FAIL: "FAIL", UNVERIFIED: "????"}

_ENV_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


class EnvRefError(ValueError):
    """A ${VAR} reference in an invariant's args names an environment
    variable that isn't set, or is empty."""


def _expand_env_refs(value, substituted: set):
    """Recursively replaces ${VAR} in string args with os.environ[VAR] --
    so a dsn like `${PROD_DSN}` (whole string) or
    `postgresql://user:${PROD_PASSWORD}@host/db` (partial) never needs its
    credential written into invariant.yaml itself, which typically lives
    in the repo it's checking. Every value used is added to `substituted`,
    to be masked in the output.
    """
    if isinstance(value, str):
        def _sub(m: re.Match) -> str:
            var = m.group(1)
            value = os.environ.get(var)
            if not value:
                # An empty value would turn `path: ${DIR}` into the current
                # directory; CI sets a missing secret to "".
                state = "is set but empty" if var in os.environ else "is not set"
                raise EnvRefError(f"${{{var}}} is referenced but {var} {state}")
            substituted.add(value)
            return value
        return _ENV_REF.sub(_sub, value)
    if isinstance(value, dict):
        return {k: _expand_env_refs(v, substituted) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand_env_refs(v, substituted) for v in value]
    return value


def run_all(invariants: list[dict]) -> list[CheckResult]:
    """Runs every invariant in order. Raises ConfigError, before running
    anything, if the list would not be accepted from a config file."""
    errors = validate({"invariants": invariants})
    if errors:
        raise ConfigError(errors)
    results = []
    for inv in invariants:
        name, check_type = inv["name"], inv["check"]
        started = time.monotonic()
        secrets: set[str] = set()
        try:
            substituted: set[str] = set()
            args = _expand_env_refs(inv.get("args", {}), substituted)
            secrets = secrets_in(args, substituted)
            status, detail, evidence = REGISTRY[check_type].run(args)
        except EnvRefError as exc:
            status, detail, evidence = UNVERIFIED, str(exc), {}
        except Exception as exc:  # noqa: BLE001 - a broken check is unverified, not a crash
            # str(), bounded: an exception's repr can carry a whole file's bytes.
            status, detail, evidence = UNVERIFIED, f"check raised {type(exc).__name__}: {str(exc)[:300]}", {}
        # The one place secrets are removed: nothing is printed, hashed or
        # written before this.
        results.append(CheckResult(name, check_type, status, scrub(detail, secrets),
                                   time.monotonic() - started, scrub(evidence, secrets)))
    return results


def counts(results: list[CheckResult]) -> dict:
    return {s: sum(r.status == s for r in results) for s in (PASS, FAIL, UNVERIFIED)}


def report(results: list[CheckResult], errors: list[str] = ()) -> dict:
    """The --json document. Its shape is a public contract (README, "JSON
    output"): add fields freely, but rename or remove one only with a new
    schema_version."""
    return {
        "schema_version": SCHEMA_VERSION,
        "invariant_version": __version__,
        "status": "error" if errors else overall(r.status for r in results),
        "counts": counts(results),
        "errors": list(errors),
        "results": [r.as_dict() for r in results],
    }


def render(results: list[CheckResult]) -> str:
    width = max((len(r.name) for r in results), default=0)
    lines = [f"  [{_MARK[r.status]:<4}] {r.name:<{width}} {r.seconds:6.2f}s  {r.detail}"
             for r in results]
    c = counts(results)
    lines += ["", f"  {c[PASS]} passed, {c[FAIL]} failed, {c[UNVERIFIED]} unverified"]
    return "\n".join(lines)


def exit_code(results: list[CheckResult], allow_unverified: bool = False) -> int:
    # Unverified fails the build unless the caller opts out: an invariant
    # nobody could check is not one you get to call satisfied.
    status = overall(r.status for r in results)
    if status == UNVERIFIED and allow_unverified:
        return 0
    return EXIT[status]


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def run(config_path: str, evidence_dir: str | None, only: list[str] | None = None,
        as_json: bool = False, allow_unverified: bool = False, sign_key: str | None = None) -> int:
    try:
        invariants, config_sha256 = load_config(config_path, only=only)
    except ConfigError as exc:
        if as_json:
            print(json.dumps(report([], exc.errors), indent=2))
        else:
            print(f"invariant: {config_path} is not a valid config:", file=sys.stderr)
            for error in exc.errors:
                print(f"  - {error}", file=sys.stderr)
        return 2
    started_at = _now()
    results = run_all(invariants)
    finished_at = _now()
    problem = None
    if evidence_dir:  # before printing, so a console that can't print a result loses no evidence
        try:
            write_evidence(results, pathlib.Path(evidence_dir), config_path=config_path,
                           config_sha256=config_sha256, started_at=started_at,
                           finished_at=finished_at, only=only, sign_key=sign_key)
        except SigningError as exc:
            problem = f"the proof bundle was written but not signed: {exc}"
        except BundleError as exc:
            problem = str(exc)
    if as_json:
        print(json.dumps(report(results), indent=2, default=str))
    else:
        print(render(results))
        if evidence_dir and problem is None:
            print(f"\n  evidence written to {evidence_dir}" + (" and signed" if sign_key else ""))
    code = exit_code(results, allow_unverified)
    if problem:
        print(f"invariant: {problem}", file=sys.stderr)
        return code or 2
    return code
