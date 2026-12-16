"""invariant run invariant.yaml [--evidence proof/] [--json] [--allow-unverified]
invariant verify proof/ [--allowed-signers FILE] [--config invariant.yaml]"""
from __future__ import annotations

import argparse
import pathlib
import sys
import traceback

from . import __version__
from .evidence import verify
from .runner import run


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="invariant",
        description="Declare what must stay true; run the checks; keep the evidence. "
                    "Exit 0 all passed, 1 any failed, 2 any unverified or could not run.")
    parser.add_argument("--version", action="version", version=f"invariant {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="run every invariant in a config file")
    run_p.add_argument("config", help="path to invariant.yaml")
    run_p.add_argument("--evidence", metavar="DIR",
                       help="write a proof bundle (per-check evidence + manifest) to DIR")
    run_p.add_argument("--check", metavar="NAME", action="append", dest="only", default=None,
                       help="run only this invariant (repeatable); omit to run everything in the config")
    run_p.add_argument("--json", action="store_true",
                       help="print the result document as JSON instead of the human report")
    run_p.add_argument("--allow-unverified", action="store_true",
                       help="exit 0 when nothing failed even if some checks could not be verified "
                            "(the report still says unverified)")
    run_p.add_argument("--sign-key", metavar="KEY",
                       help="sign the bundle's manifest with this SSH key (ssh-keygen -Y sign); "
                            "needs --evidence")

    verify_p = sub.add_parser(
        "verify", help="re-check a proof bundle: every file against the manifest, and the signature",
        description="Exit 0 intact, 1 something does not match, 2 could not check.")
    verify_p.add_argument("bundle", help="the proof bundle directory (the --evidence DIR of a run)")
    verify_p.add_argument("--allowed-signers", metavar="FILE",
                          help="require a valid signature by a key in this ssh allowed_signers file")
    verify_p.add_argument("--config", metavar="FILE",
                          help="also require that the bundle was produced from this config file")

    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        # A result a console's encoding can't show must not crash the run.
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    if args.command == "run" and args.sign_key and not args.evidence:
        parser.error("--sign-key needs --evidence DIR")
    try:
        if args.command == "verify":
            code, lines = verify(pathlib.Path(args.bundle), args.allowed_signers, args.config)
            print("\n".join(lines))
            return code
        return run(args.config, args.evidence, only=args.only, as_json=args.json,
                   allow_unverified=args.allow_unverified, sign_key=args.sign_key)
    except Exception:  # noqa: BLE001 - a crash must not read as exit 1, "a check failed"
        traceback.print_exc()
        print("invariant: internal error, nothing was verified", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
