"""sql check: run a query, assert the single scalar it returns.

sqlite3 (stdlib) needs nothing extra. A `dsn` starting with postgres:// or
postgresql:// uses psycopg if it's installed -- not a hard dependency, same
reasoning as firedrill/carabiner: most invariants never touch Postgres, so
the checks that don't shouldn't pay for a driver they don't use.

Every connection is read-only. SQLite files open with `mode=ro` (a missing
file is an error, not a new empty database); Postgres queries run in a READ
ONLY transaction. A query that tries to write is refused by the database and
the check is unverified. This stops a mistaken query, not a hostile config:
for a hard guarantee, connect as a role that can only SELECT.

Args:
    dsn: a sqlite3 file path, or a postgres(ql):// connection string
    query: a query returning exactly one row of one column
    must_equal: the value that column must equal to pass
"""
from __future__ import annotations

import pathlib
import sqlite3

from ..model import FAIL, PASS, UNVERIFIED

_PG_SCHEMES = ("postgres://", "postgresql://")

ARGS = {"dsn": "required", "query": "required", "must_equal": "required"}


def placeholder(dsn: str) -> str:
    """The parameter placeholder the dsn's driver expects."""
    return "%s" if dsn.startswith(_PG_SCHEMES) else "?"


def scalar(dsn: str, query: str, params: tuple = ()) -> tuple[object, str | None]:
    """(first column of the first row, or None if no row; error or None),
    over a read-only connection."""
    if dsn.startswith(_PG_SCHEMES):
        return _query_postgres(dsn, query, params)
    if "://" in dsn:
        scheme = dsn.split("://", 1)[0]
        return None, f"unsupported dsn scheme {scheme!r}: use a SQLite file path or postgres(ql)://"
    return _query_sqlite(dsn, query, params)


def run(args: dict) -> tuple[str, str, dict]:
    dsn = args["dsn"]
    query = args["query"]
    expected = args["must_equal"]

    actual, err = scalar(dsn, query)
    if err:
        return UNVERIFIED, err, {"dsn": dsn, "query": query}

    evidence = {"dsn": dsn, "query": query, "actual": actual, "expected": expected}
    if actual == expected:
        return PASS, f"{query!r} = {actual!r}", evidence
    return FAIL, f"{query!r} = {actual!r}, expected {expected!r}", evidence


def _query_sqlite(path: str, query: str, params: tuple):
    try:
        conn = sqlite3.connect(pathlib.Path(path).resolve().as_uri() + "?mode=ro", uri=True)
    except sqlite3.Error as exc:
        return None, f"cannot open {path} read-only: {exc}"
    try:
        row = conn.execute(query, params).fetchone()
    except sqlite3.Error as exc:
        # Returned, not raised: other check modules call this directly and
        # rely on the (value, error) contract.
        return None, str(exc)
    finally:
        conn.close()
    return (row[0] if row else None), None


def _query_postgres(dsn: str, query: str, params: tuple):
    try:
        import psycopg
    except ImportError:
        return None, 'psycopg is not installed (pip install "invariant-verify[postgres]") for a postgres dsn'
    try:
        with psycopg.connect(dsn, connect_timeout=5) as conn:
            conn.read_only = True  # every transaction on it starts BEGIN READ ONLY
            with conn.cursor() as cur:
                # None, not (), so a literal % in a parameterless query isn't a placeholder.
                cur.execute(query, params or None)
                row = cur.fetchone()
        return (row[0] if row else None), None
    except Exception as exc:  # noqa: BLE001 - a bad connection/query is unverified, not a crash
        return None, f"could not query postgres: {exc}"
