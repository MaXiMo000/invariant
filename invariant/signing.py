"""Sign and verify a proof bundle's manifest with `ssh-keygen -Y`, so the
signature needs no dependency beyond OpenSSH (8.2 or later) and a key the
user already manages. The namespace keeps an invariant signature from being
replayed as a signature for anything else (a git commit, a file).
"""
from __future__ import annotations

import pathlib
import shutil
import subprocess

NAMESPACE = "invariant-proof"


class SigningError(Exception):
    """ssh-keygen is missing or refused the operation."""


def _ssh_keygen(*args: str, stdin=subprocess.DEVNULL) -> subprocess.CompletedProcess:
    if shutil.which("ssh-keygen") is None:
        raise SigningError("ssh-keygen is not installed (OpenSSH 8.2 or later is needed)")
    return subprocess.run(["ssh-keygen", "-Y", *args], stdin=stdin,
                          capture_output=True, text=True, timeout=120)


def sign(path: pathlib.Path, key: str) -> pathlib.Path:
    """Writes <path>.sig, signed with `key` (a private key file, or a public
    key whose private half is loaded in ssh-agent)."""
    sig = path.with_name(path.name + ".sig")
    # ssh-keygen asks before overwriting, and a stale signature must never
    # sit next to a new manifest.
    sig.unlink(missing_ok=True)
    proc = _ssh_keygen("sign", "-f", key, "-n", NAMESPACE, str(path))
    if proc.returncode != 0 or not sig.exists():
        raise SigningError(f"ssh-keygen could not sign {path.name}: {proc.stderr.strip()}")
    return sig


def signer(path: pathlib.Path, sig: pathlib.Path, allowed_signers: str) -> str | None:
    """The principal in `allowed_signers` whose key made a valid signature of
    `path`, or None if no listed key did."""
    found = _ssh_keygen("find-principals", "-s", str(sig), "-f", allowed_signers)
    for principal in found.stdout.splitlines():
        with open(path, "rb") as data:
            proc = _ssh_keygen("verify", "-f", allowed_signers, "-I", principal,
                               "-n", NAMESPACE, "-s", str(sig), stdin=data)
        if proc.returncode == 0:
            return principal
    return None
