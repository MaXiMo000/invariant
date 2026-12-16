"""Proof bundle: every check's result on disk, a manifest that records a
SHA-256 for each file, the config's hash, the versions involved and when the
run happened, an optional signature, and `verify`, which re-checks it all.

    proof/manifest.json         what ran, when, with what, and every file's hash
    proof/manifest.json.sig     optional: ssh-keygen -Y signature of the manifest
    proof/evidence/<name>.json  one check's full result, evidence included

Hashes alone prove that the files still match the manifest. They do not prove
who wrote the manifest: anyone who can edit the bundle can recompute them.
The signature is what ties the manifest, and through it every file, to a key.
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import platform
import shutil
import subprocess

from . import __version__
from .checks import REGISTRY
from .config import NAME
from .model import CheckResult, overall
from .signing import SigningError, sign, signer

BUNDLE_VERSION = 1
MANIFEST = "manifest.json"
SIGNATURE = MANIFEST + ".sig"
EVIDENCE_DIR = "evidence"
UNSIGNED_NOTE = ("not signature-checked: the hashes show the files match the manifest, "
                 "not who wrote it (sign with --sign-key, verify with --allowed-signers)")


class BundleError(Exception):
    """The bundle directory can't be written safely."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _tool_version(command: str) -> str | None:
    """First line of `<command> --version`, or None if it can't say."""
    if shutil.which(command) is None:
        return None
    try:
        proc = subprocess.run([command, "--version"], capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    lines = proc.stdout.strip().splitlines()
    return lines[0] if proc.returncode == 0 and lines else None


def _previous_results(out_dir: pathlib.Path) -> list[pathlib.Path]:
    """The result files an earlier bundle in out_dir listed: the only files
    write() removes, so a re-run never leaves stale results behind and never
    touches anything else."""
    try:
        entries = json.loads((out_dir / MANIFEST).read_bytes())["checks"]
        names = [e["name"] for e in entries]
    except (OSError, ValueError, KeyError, TypeError):
        return []
    return [out_dir / EVIDENCE_DIR / f"{n}.json" for n in names if isinstance(n, str) and NAME.fullmatch(n)]


def _write_new(path: pathlib.Path, data: bytes) -> None:
    """Writes `data` as a new file at `path`. Whatever was there, a symlink
    included, is removed rather than written through."""
    path.unlink(missing_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def write(results: list[CheckResult], out_dir: pathlib.Path, *, config_path: str | None = None,
          config_sha256: str | None = None, started_at: str | None = None,
          finished_at: str | None = None, only: list[str] | None = None,
          sign_key: str | None = None) -> None:
    """Raises BundleError if out_dir can't be written safely, SigningError if
    sign_key is given and the manifest can't be signed."""
    if (out_dir / EVIDENCE_DIR).is_symlink():
        raise BundleError(f"refusing to write the proof bundle: {out_dir / EVIDENCE_DIR} is a symlink")
    for stale in _previous_results(out_dir):
        stale.unlink(missing_ok=True)
    (out_dir / EVIDENCE_DIR).mkdir(parents=True, exist_ok=True)
    checks = []
    for r in results:
        data = json.dumps(r.as_dict(), indent=2, sort_keys=True, default=str).encode("utf-8")
        rel = f"{EVIDENCE_DIR}/{r.name}.json"
        _write_new(out_dir / rel, data)
        checks.append({"name": r.name, "check": r.check, "status": r.status,
                       "file": rel, "sha256": _sha256(data)})
    tools = sorted({REGISTRY[r.check].TOOL for r in results if hasattr(REGISTRY[r.check], "TOOL")})
    manifest = {
        "bundle_version": BUNDLE_VERSION,
        "status": overall(r.status for r in results),
        "started_at": started_at,
        "finished_at": finished_at,
        "invariant": {"version": __version__, "python": platform.python_version()},
        "checkers": {tool: _tool_version(tool) for tool in tools},
        "config": None if config_path is None else {
            "path": config_path, "sha256": config_sha256, "only": only,
        },
        "checks": checks,
    }
    path = out_dir / MANIFEST
    _write_new(path, (json.dumps(manifest, indent=2) + "\n").encode("utf-8"))
    if sign_key:
        sign(path, sign_key)
    else:
        (out_dir / SIGNATURE).unlink(missing_ok=True)


def verify(bundle: pathlib.Path, allowed_signers: str | None = None,
           config_path: str | None = None) -> tuple[int, list[str]]:
    """(exit code, report lines). 0 intact, and signed by an allowed key if
    allowed_signers is given; 1 something does not match; 2 could not check."""
    path = bundle / MANIFEST
    try:
        manifest = json.loads(path.read_bytes())
        checks = manifest["checks"]
        if manifest["bundle_version"] != BUNDLE_VERSION or not isinstance(checks, list):
            raise ValueError(f"unsupported bundle_version {manifest['bundle_version']!r}")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return 2, [f"  [????] {path} is not a readable proof bundle manifest: {exc}"]

    problems, unchecked, listed = [], [], set()
    for entry in checks:
        name = entry.get("name") if isinstance(entry, dict) else None
        rel = f"{EVIDENCE_DIR}/{name}.json"
        if not (isinstance(name, str) and NAME.fullmatch(name) and entry.get("file") == rel):
            problems.append(f"manifest entry {entry!r} does not name a file in {EVIDENCE_DIR}/")
            continue
        listed.add(rel)
        try:
            data = (bundle / rel).read_bytes()
        except OSError:
            problems.append(f"{rel}: listed in the manifest but missing")
            continue
        if _sha256(data) != entry.get("sha256"):
            problems.append(f"{rel}: SHA-256 differs from the manifest (changed after the run)")
            continue
        claimed = {k: entry.get(k) for k in ("name", "check", "status")}
        try:
            record = json.loads(data)
            recorded = {k: record.get(k) for k in claimed}
        except (ValueError, AttributeError):
            recorded = "no readable result"
        if recorded != claimed:
            problems.append(f"{rel}: records {recorded} but the manifest says {claimed}")
    for file in sorted((bundle / EVIDENCE_DIR).glob("*")):
        rel = f"{EVIDENCE_DIR}/{file.name}"
        if rel not in listed:
            problems.append(f"{rel}: not listed in the manifest (added later, or left by an earlier run)")
    statuses = [e.get("status") for e in checks if isinstance(e, dict)]
    if manifest.get("status") != overall(statuses):
        problems.append(f"manifest status {manifest.get('status')!r} does not follow from its "
                        f"checks ({overall(statuses)!r})")

    if config_path is not None:
        expected = (manifest.get("config") or {}).get("sha256")
        try:
            actual = _sha256(pathlib.Path(config_path).read_bytes())
        except OSError as exc:
            unchecked.append(f"cannot read {config_path}: {exc.strerror or exc}")
        else:
            if actual != expected:
                problems.append(f"{config_path} is not the config this bundle was produced from")

    notes = []
    if allowed_signers is None:
        notes.append(UNSIGNED_NOTE)
    elif not (bundle / SIGNATURE).exists():
        problems.append(f"{SIGNATURE} is missing: the bundle is not signed")
    elif not pathlib.Path(allowed_signers).is_file():
        unchecked.append(f"cannot read allowed signers file {allowed_signers}")
    else:
        try:
            who = signer(path, bundle / SIGNATURE, allowed_signers)
        except (SigningError, OSError, subprocess.TimeoutExpired) as exc:
            unchecked.append(f"could not check the signature: {exc}")
        else:
            if who is None:
                problems.append(f"{SIGNATURE} is not a valid signature by any key in {allowed_signers}")
            else:
                notes.append(f"signed by {who} (namespace invariant-proof)")

    lines = [f"  [FAIL] {p}" for p in problems] + [f"  [????] {u}" for u in unchecked]
    lines.append(f"  {len(checks)} check(s), run status {manifest.get('status')!r}, "
                 f"started {manifest.get('started_at')}")
    if problems:
        lines.append(f"  NOT INTACT: {len(problems)} problem(s)")
    elif unchecked:
        lines.append("  could not verify everything asked for")
    else:
        lines.append("  intact: every file matches the manifest")
    lines += [f"  {n}" for n in notes]
    return (1 if problems else 2 if unchecked else 0), lines
