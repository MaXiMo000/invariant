"""Database checks never write, and no secret reaches any output.

Run: python -m unittest discover -s tests
Set INVARIANT_TEST_POSTGRES_DSN to a disposable Postgres to run the live
read-only tests too (CI does).
"""
from __future__ import annotations

import contextlib
import http.server
import io
import json
import os
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from invariant import runner  # noqa: E402
from invariant.checks import REGISTRY, sql  # noqa: E402
from invariant.cli import main  # noqa: E402
from invariant.model import FAIL, PASS, UNVERIFIED  # noqa: E402
from invariant.redact import MASK, scrub, secrets_in  # noqa: E402

SECRET = "Zq9-s3cret+Tok"          # reaches the config only through ${INVARIANT_TEST_SECRET}
LITERAL = "Lit3ral-Pw"             # written straight into a URL in the config
CONNINFO = "C0nninfo-Pw"           # written into a libpq-style connection string
LEAKS = [SECRET, LITERAL, CONNINFO, "Zq9-s3cret%2BTok", "Zq9-s3cret Tok"]
PG_LIVE = os.environ.get("INVARIANT_TEST_POSTGRES_DSN")


def _make_db(path: pathlib.Path) -> None:
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE payments (id INTEGER PRIMARY KEY, amount INTEGER)")
    conn.execute("INSERT INTO payments VALUES (1, 100)")
    conn.commit()
    conn.close()


class TestSqliteIsReadOnly(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = pathlib.Path(tmp.name) / "app.db"
        _make_db(self.db)

    def rows(self) -> int:
        conn = sqlite3.connect(self.db)
        try:
            return conn.execute("SELECT COUNT(*) FROM payments").fetchone()[0]
        finally:
            conn.close()

    def test_a_write_is_refused_and_changes_nothing(self):
        status, detail, _ = sql.run({"dsn": str(self.db), "query": "DELETE FROM payments", "must_equal": 0})
        self.assertEqual(status, UNVERIFIED)
        self.assertIn("readonly", detail)
        self.assertEqual(self.rows(), 1)

    def test_a_schema_change_is_refused(self):
        status, _, _ = sql.run({"dsn": str(self.db), "query": "CREATE TABLE t (x)", "must_equal": 0})
        self.assertEqual(status, UNVERIFIED)

    def test_a_missing_database_is_not_created(self):
        missing = self.db.with_name("typo.db")
        status, detail, _ = sql.run({"dsn": str(missing), "query": "SELECT 1", "must_equal": 1})
        self.assertEqual(status, UNVERIFIED)
        self.assertIn("cannot open", detail)
        self.assertFalse(missing.exists())

    def test_reads_still_work_through_every_database_check(self):
        dsn = str(self.db)
        results = runner.run_all([
            {"name": "q", "check": "sql", "args": {"dsn": dsn, "query": "SELECT COUNT(*) FROM payments", "must_equal": 1}},
            {"name": "erased", "check": "gdpr_erasure", "args": {
                "dsn": dsn, "subject_id": 7, "stores": [{"table": "payments", "column": "id"}]}},
            {"name": "same", "check": "migration_diff", "args": {
                "source": {"dsn": dsn, "query": "SELECT 1"}, "destination": {"dsn": dsn, "query": "SELECT 1"}}},
        ])
        self.assertEqual([r.status for r in results], [PASS, PASS, PASS])

    def test_an_unsupported_scheme_is_unverified_without_echoing_the_dsn(self):
        status, detail, _ = sql.run({"dsn": "mysql://u:pw@db/app", "query": "SELECT 1", "must_equal": 1})
        self.assertEqual(status, UNVERIFIED)
        self.assertIn("unsupported dsn scheme 'mysql'", detail)
        self.assertNotIn("pw", detail)


class TestPostgresIsReadOnly(unittest.TestCase):
    def test_every_query_runs_in_a_read_only_transaction(self):
        calls = []

        class Cursor:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def execute(self, query, params):
                calls.append(("execute", conn.read_only, params))

            def fetchone(self):
                return (1,)

        class Conn:
            read_only = False

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def cursor(self):
                return Cursor()

        conn = Conn()
        fake = types.SimpleNamespace(connect=lambda dsn, **kw: conn)
        with mock.patch.dict(sys.modules, {"psycopg": fake}):
            value, err = sql.scalar("postgresql://u@h/db", "SELECT 1")
            sql.scalar("postgresql://u@h/db", "SELECT %s", (7,))
        self.assertEqual((value, err), (1, None))
        self.assertEqual(calls, [("execute", True, None), ("execute", True, (7,))])


@unittest.skipUnless(PG_LIVE, "set INVARIANT_TEST_POSTGRES_DSN to a disposable Postgres")
class TestLivePostgresIsReadOnly(unittest.TestCase):
    def test_a_read_passes(self):
        self.assertEqual(sql.scalar(PG_LIVE, "SELECT 41 + 1"), (42, None))

    def test_a_write_is_refused_by_the_server(self):
        value, err = sql.scalar(PG_LIVE, "CREATE TABLE invariant_probe (x int)")
        self.assertIsNone(value)
        self.assertIn("read-only transaction", err)
        exists, _ = sql.scalar(PG_LIVE, "SELECT to_regclass('invariant_probe') IS NOT NULL")
        self.assertIs(exists, False)


class _QuietHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - the stdlib's name
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"hello")

    def log_message(self, *args):
        pass


def _fake_tools(cmd, **kwargs):
    """Stands in for every external checker, and echoes its whole command
    line (secrets included) into every channel it has."""
    echo = " ".join(cmd)
    if "--version" in cmd:
        return subprocess.CompletedProcess(cmd, 0, f"{cmd[0]} 9.9.9\n", "")
    if cmd[0] == "firedrill":
        report = {"verified": True, "ok": False, "dump": echo,
                  "findings": [{"severity": "high", "message": echo}]}
        pathlib.Path(cmd[cmd.index("--json") + 1]).write_text(json.dumps(report))
        return subprocess.CompletedProcess(cmd, 1, echo, echo)
    if cmd[0] == "carabiner":
        report = {"new": [{"rule": "X1", "severity": "high", "path": echo}], "accepted": 0}
        return subprocess.CompletedProcess(cmd, 1, json.dumps(report), echo)
    if cmd[0] == "drift":
        report = {"schema_version": 1, "status": "fail",
                  "results": [{"device_id": echo, "status": "fail", "detail": echo}]}
        return subprocess.CompletedProcess(cmd, 1, json.dumps(report), echo)
    if cmd[0] == "escrow":
        report = [{"name": echo, "status": "failed", "detail": echo}]
        return subprocess.CompletedProcess(cmd, 1, json.dumps(report), echo)
    raise AssertionError(f"no fake for {cmd[0]}")


class TestNoSecretReachesAnyOutput(unittest.TestCase):
    """Every check type, given a known secret, run through the real CLI:
    the secret is in no output and no bundle file. A second pass with
    masking switched off proves each case really carries the secret."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name)
        _make_db(self.dir / "app.db")
        server = http.server.HTTPServer(("127.0.0.1", 0), _QuietHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        port = server.server_address[1]
        self.invariants = self._invariants(self.dir.as_posix(), port)
        patches = [mock.patch.dict(os.environ, {"INVARIANT_TEST_SECRET": SECRET}),
                   mock.patch("shutil.which", side_effect=lambda name: f"/usr/bin/{name}"),
                   mock.patch("subprocess.run", side_effect=_fake_tools)]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    @staticmethod
    def _invariants(here: str, port: int) -> list[dict]:
        env = "${INVARIANT_TEST_SECRET}"
        pg = f"postgresql://app:{env}@127.0.0.1:1/prod"
        return [
            {"name": "sql_env", "check": "sql",
             "args": {"dsn": f"{here}/app.db", "query": f"SELECT '{env}'", "must_equal": 0}},
            {"name": "sql_pg", "check": "sql", "args": {"dsn": pg, "query": "SELECT 1", "must_equal": 1}},
            {"name": "sql_literal_url", "check": "sql",
             "args": {"dsn": f"postgresql://app:{LITERAL}@127.0.0.1:1/prod", "query": "SELECT 1", "must_equal": 1}},
            {"name": "sql_conninfo", "check": "sql",
             "args": {"dsn": f"host=127.0.0.1 password={CONNINFO}", "query": "SELECT 1", "must_equal": 1}},
            {"name": "gdpr", "check": "gdpr_erasure",
             "args": {"dsn": pg, "subject_id": 1, "stores": [{"table": "t", "column": "c"}]}},
            {"name": "migration", "check": "migration_diff",
             "args": {"source": {"dsn": pg, "query": "SELECT 1"},
                      "destination": {"dsn": f"{here}/app.db", "query": "SELECT 1"}}},
            {"name": "http_query", "check": "http",
             "args": {"url": f"http://127.0.0.1:{port}/?token={env}", "expect_contains": env}},
            {"name": "http_userinfo", "check": "http", "args": {"url": f"http://u:{env}@127.0.0.1:{port}/"}},
            {"name": "filesystem", "check": "filesystem", "args": {"path": f"{here}/{env}"}},
            {"name": "receipt", "check": "receipt", "args": {"path": f"{here}/{env}.json"}},
            {"name": "export", "check": "export_contains",
             "args": {"export": f"{here}/{env}.json", "categories": [{"name": "x", "json_path": "x"}]}},
            {"name": "restore", "check": "postgres_restore", "args": {"dump": f"{here}/{env}.dump"}},
            {"name": "scan", "check": "security_scan", "args": {"repo": f"{here}/{env}"}},
            {"name": "traffic", "check": "network_allowlist",
             "args": {"capture": f"{here}/{env}.pcap", "claims": f"{here}/claims.yaml"}},
            {"name": "schedules", "check": "scheduled_jobs",
             "args": {"command": ["check", f"{here}/escrow.yaml", "--state", f"{here}/{env}.json"]}},
        ]

    def test_every_check_type_is_covered(self):
        self.assertEqual({inv["check"] for inv in self.invariants}, set(REGISTRY))

    def test_without_masking_every_case_would_leak(self):
        with mock.patch.object(runner, "scrub", lambda value, secrets: value):
            results = runner.run_all(self.invariants)
        for result in results:
            with self.subTest(result.name):
                raw = json.dumps(result.as_dict())
                self.assertTrue(any(leak in raw for leak in LEAKS), raw)

    def test_no_output_and_no_bundle_file_contains_a_secret(self):
        config = self.dir / "invariant.yaml"
        config.write_text(json.dumps({"invariants": self.invariants}))  # JSON is YAML
        outputs = []
        for flags in (["--json"], []):
            bundle = self.dir / f"proof{len(outputs)}"
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = main(["run", str(config), "--evidence", str(bundle), *flags])
            self.assertEqual(code, 1)
            outputs += [out.getvalue(), err.getvalue()]
            outputs += [f.read_text(encoding="utf-8") for f in sorted(bundle.rglob("*")) if f.is_file()]
        self.assertIn(MASK, outputs[0])
        for text in outputs:
            for leak in LEAKS:
                self.assertNotIn(leak, text)


class TestMasking(unittest.TestCase):
    def test_what_counts_as_a_secret(self):
        found = secrets_in({
            "dsn": "postgresql://app:p%40ss-word@db/prod?sslmode=require",
            "url": "https://api.example.com/v1?api_key=k3y-value&page=2",
            "conninfo": "host=db password='quoted-pw' user=app",
        }, env_values={"from-env-1"})
        self.assertTrue({"p%40ss-word", "p@ss-word", "k3y-value", "quoted-pw", "from-env-1"} <= found, found)
        self.assertNotIn("require", found)
        self.assertNotIn("2", found)

    def test_finding_secrets_stays_fast_on_long_values(self):
        started = time.monotonic()
        for value in ("key" * 20000, "a" * 50000, "x=" * 20000):
            secrets_in({"v": value})
        self.assertLess(time.monotonic() - started, 1.0)

    def test_short_values_are_not_masked(self):
        self.assertEqual(secrets_in({}, env_values={"abc", "1"}), set())

    def test_masking_reaches_every_string_at_any_depth(self):
        value = {"a": ["x s3cret y", {"s3cret": ("s3cret",)}], "n": 5}
        self.assertEqual(scrub(value, {"s3cret"}), {"a": [f"x {MASK} y", {MASK: [MASK]}], "n": 5})


if __name__ == "__main__":
    unittest.main()
