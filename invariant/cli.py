"""invariant run invariant.yaml [--evidence proof/] [--json] [--allow-unverified]"""
from __future__ import annotations

import argparse
import sys
import traceback

from . import __version__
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

    args = parser.parse_args(argv)
    try:
        return run(args.config, args.evidence, only=args.only, as_json=args.json,
                   allow_unverified=args.allow_unverified)
    except Exception:  # noqa: BLE001 - a crash must not read as exit 1, "a check failed"
        traceback.print_exc()
        print("invariant: internal error, nothing was verified", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
