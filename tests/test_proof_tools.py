"""The proof tools behind invariant's check types -- firedrill, carabiner,
drift and escrow -- mapped faithfully: unverified stays unverified, and
nothing a tool could not check reads as a pass.

Recorded runs in tests/fixtures/<tool>/ (see the README there) are replayed
through each check type. Live tests run each tool for real when it is
installed, and are skipped when it isn't.

Run: python -m unittest discover -s tests
"""
from __future__ import annotations

import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from invariant import runner  # noqa: E402
from invariant.checks import (  # noqa: E402
    network_allowlist, postgres_restore, receipt, scheduled_jobs, security_scan,
)
from invariant.config import ConfigError  # noqa: E402
from invariant.model import FAIL, PASS, UNVERIFIED  # noqa: E402

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
MODULES = {"firedrill": postgres_restore, "carabiner": security_scan,
           "drift": network_allowlist, "escrow": scheduled_jobs}
ARGS = {"firedrill": {"dump": "app.sql"}, "carabiner": {"repo": "."},
        "drift": {"capture": "capture.pcap", "claims": "claims.yaml"},
        "escrow": {"command": ["check", "escrow.yaml"]}}


def replay(tool: str, recording: dict, args: dict | None = None):
    """Runs the check type for `tool` against a recorded run of it."""
    def fake_run(cmd, **kwargs):
        if recording.get("report") is not None:
            pathlib.Path(cmd[cmd.index("--json") + 1]).write_text(json.dumps(recording["report"]))
        return subprocess.CompletedProcess(cmd, recording["exit_code"], recording["stdout"], recording["stderr"])
    with mock.patch("shutil.which", return_value=f"/usr/bin/{tool}"), \
            mock.patch("subprocess.run", side_effect=fake_run):
        return MODULES[tool].run(args or ARGS[tool])


def recorded(tool: str, case: str) -> dict:
    return json.loads((FIXTURES / tool / f"{case}.json").read_text(encoding="utf-8"))


class TestRecordedRuns(unittest.TestCase):
    CASES = [
        # tool, recording, expected status, text the detail must contain
        ("firedrill", "pass", PASS, "restored the archive and it checked out"),
        ("firedrill", "fail", FAIL, "SMOKE_EMPTY (high)"),
        ("firedrill", "unverified", UNVERIFIED, "TARGET_UNAVAILABLE"),
        ("firedrill", "truncated", UNVERIFIED, "ARCHIVE_TRUNCATED"),
        ("carabiner", "clean", PASS, "0 new finding(s)"),
        ("carabiner", "risky", FAIL, "CI001 (critical)"),
        ("carabiner", "broken", UNVERIFIED, "CI000 .github/workflows/ci.yml"),
        ("carabiner", "engine_error", UNVERIFIED, "ENGINE-ERROR gitleaks"),
        ("drift", "pass", PASS, "1 device(s): 1 pass"),
        ("drift", "fail", FAIL, "pagead2.googlesyndication.com"),
        ("drift", "unverified", UNVERIFIED, "'camera' is declared but never appeared"),
        ("drift", "could_not_run", UNVERIFIED, "could not read missing.pcap"),
        ("escrow", "check_ok", PASS, "2 job(s): 2 ok"),
        ("escrow", "check_mixed", FAIL, "1 failed, 1 never_seen, 1 overdue"),
        ("escrow", "check_never_seen", UNVERIFIED, "has never pinged in"),
        ("escrow", "config_error", UNVERIFIED, "missing.yaml"),
        ("escrow", "gha", FAIL, "disabled"),
        ("escrow", "gha_unreadable", UNVERIFIED, "could not be read"),
    ]

    def test_every_recording_is_covered(self):
        files = {(f.parent.name, f.stem) for f in FIXTURES.rglob("*.json")}
        self.assertEqual(files, {(tool, case) for tool, case, _, _ in self.CASES})

    def test_each_recording_maps_to_the_tools_own_verdict(self):
        for tool, case, status, text in self.CASES:
            with self.subTest(f"{tool}/{case}"):
                got, detail, evidence = replay(tool, recorded(tool, case))
                self.assertEqual(got, status, detail)
                self.assertIn(text, detail)
                self.assertEqual(evidence["exit_code"], recorded(tool, case)["exit_code"])

    def test_the_fail_open_cases_the_old_mapping_passed(self):
        # Each of these exits 0 (or reports only ok jobs), and used to read as a pass.
        for tool, case in [("carabiner", "broken"), ("carabiner", "engine_error"), ("escrow", "gha_unreadable")]:
            with self.subTest(f"{tool}/{case}"):
                self.assertEqual(replay(tool, recorded(tool, case))[0], UNVERIFIED)


class TestContradictions(unittest.TestCase):
    """An exit code that disagrees with the report is unverified, whichever
    way it disagrees."""

    def test_firedrill_ok_report_with_a_failing_exit(self):
        self.assertEqual(replay("firedrill", dict(recorded("firedrill", "pass"), exit_code=1))[0], UNVERIFIED)

    def test_firedrill_exit_0_with_no_report(self):
        status, detail, _ = replay("firedrill", {"exit_code": 0, "stdout": "", "stderr": "", "report": None})
        self.assertEqual(status, UNVERIFIED)
        self.assertIn("firedrill printed no report invariant can read (exit 0)", detail)

    def test_carabiner_exit_0_with_unparseable_output(self):
        self.assertEqual(replay("carabiner", {"exit_code": 0, "stdout": "not json", "stderr": ""})[0], UNVERIFIED)

    def test_carabiner_exit_1_with_nothing_new(self):
        self.assertEqual(replay("carabiner", dict(recorded("carabiner", "clean"), exit_code=1))[0], UNVERIFIED)

    def test_carabiner_exit_2(self):
        self.assertEqual(replay("carabiner", dict(recorded("carabiner", "clean"), exit_code=2))[0], UNVERIFIED)

    def test_drift_pass_report_with_a_failing_exit(self):
        self.assertEqual(replay("drift", dict(recorded("drift", "pass"), exit_code=1))[0], UNVERIFIED)

    def test_drift_unknown_schema_version(self):
        report = json.loads(recorded("drift", "pass")["stdout"]) | {"schema_version": 2}
        status, _, _ = replay("drift", {"exit_code": 0, "stdout": json.dumps(report), "stderr": ""})
        self.assertEqual(status, UNVERIFIED)

    def test_drift_before_0_5_says_which_version_is_needed(self):
        # drift-evidence 0.4 printed a bare list with no overall status.
        old = json.dumps([{"device_id": "10.0.0.2", "status": "fail", "detail": "contacted x.example"}])
        status, detail, _ = replay("drift", {"exit_code": 1, "stdout": old, "stderr": ""})
        self.assertEqual(status, UNVERIFIED)
        self.assertIn("needs drift-evidence 0.5 or newer", detail)

    def test_escrow_failing_jobs_with_exit_0(self):
        self.assertEqual(replay("escrow", dict(recorded("escrow", "check_mixed"), exit_code=0))[0], UNVERIFIED)


class TestEscrowMapping(unittest.TestCase):
    def jobs(self, *jobs, exit_code=0):
        return replay("escrow", {"exit_code": exit_code, "stdout": json.dumps(list(jobs)), "stderr": ""})

    def test_a_job_disabled_on_purpose_is_left_out(self):
        status, detail, _ = self.jobs({"name": "a", "status": "ok", "detail": "fine"},
                                      {"name": "b", "status": "disabled", "intentional": True, "detail": "off"})
        self.assertEqual((status, detail), (PASS, "1 job(s): 1 ok"))

    def test_nothing_left_to_check_is_unverified(self):
        status, detail, _ = self.jobs({"name": "b", "status": "disabled", "intentional": True, "detail": "off"})
        self.assertEqual((status, detail), (UNVERIFIED, "escrow found no scheduled job to check"))
        self.assertEqual(self.jobs()[0], UNVERIFIED)

    def test_an_unknown_status_from_a_newer_escrow_is_unverified(self):
        self.assertEqual(self.jobs({"name": "a", "status": "paused", "detail": "?"}, exit_code=1)[0], UNVERIFIED)

    def test_the_command_must_be_a_query_escrow_answers(self):
        for command in (["serve"], "gha", [], ["gha", 1]):
            with self.subTest(command=command), self.assertRaises(ConfigError) as caught:
                runner.run_all([{"name": "j", "check": "scheduled_jobs", "args": {"command": command}}])
            self.assertIn("command: must be a list of strings starting with check, gha, k8s",
                          str(caught.exception))


class TestEveryWrappedToolFailsClosed(unittest.TestCase):
    def test_a_missing_tool_says_how_to_install_it(self):
        installs = {"firedrill": "firedrill", "carabiner": "carabiner-sec",
                    "drift": "drift-evidence", "escrow": "escrow-evidence"}
        for tool, package in installs.items():
            with self.subTest(tool), mock.patch("shutil.which", return_value=None):
                status, detail, _ = MODULES[tool].run(ARGS[tool])
            self.assertEqual(status, UNVERIFIED)
            self.assertEqual(detail, f"{tool} is not installed (pip install {package})")

    def test_a_hung_tool_is_unverified_not_a_hang(self):
        def hang(cmd, **kwargs):
            self.assertIn("timeout", kwargs)
            raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])
        for tool in MODULES:
            with self.subTest(tool), mock.patch("shutil.which", return_value=f"/usr/bin/{tool}"), \
                    mock.patch("subprocess.run", side_effect=hang):
                status, detail, _ = MODULES[tool].run(ARGS[tool])
            self.assertEqual(status, UNVERIFIED)
            self.assertIn("did not finish within", detail)

    def test_each_names_its_checker_for_the_manifest(self):
        self.assertEqual({tool: module.TOOL for tool, module in MODULES.items()},
                         {tool: tool for tool in MODULES})


class TestReceipt(unittest.TestCase):
    def test_an_unverified_receipt_stays_unverified(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "receipt.json"
            path.write_text(json.dumps({"receipt": {"task": "t", "status": "unverified",
                                                    "detail": "no --declare scope"}}))
            status, detail, _ = receipt.run({"path": str(path)})
        self.assertEqual(status, UNVERIFIED)
        self.assertIn("no --declare scope", detail)

    def test_a_file_that_is_not_text_is_unverified_and_not_echoed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "receipt.json"
            path.write_bytes(b"\xff" * 5000)
            status, detail, _ = receipt.run({"path": str(path)})
        self.assertEqual(status, UNVERIFIED)
        self.assertLess(len(detail), 400)


def _installed(tool: str):
    return unittest.skipUnless(shutil.which(tool), f"{tool} is not installed")


class TestLiveTools(unittest.TestCase):
    """The real tools, when present: the same reading of their real output."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name)

    @_installed("drift")
    def test_drift_with_a_capture_that_is_not_there(self):
        claims = self.dir / "claims.yaml"
        claims.write_text("devices:\n  - id: '10.0.0.2'\n    allowed_domains: [example.com]\n")
        status, _, evidence = network_allowlist.run({"capture": str(self.dir / "none.pcap"), "claims": str(claims)})
        self.assertEqual(status, UNVERIFIED, evidence)

    @_installed("escrow")
    def test_escrow_with_a_job_that_never_pinged(self):
        config = self.dir / "escrow.yaml"
        config.write_text("jobs:\n  - name: nightly\n    interval: 1d\n")
        status, _, evidence = scheduled_jobs.run(
            {"command": ["check", str(config), "--state", str(self.dir / "state.json")]})
        self.assertEqual(status, UNVERIFIED, evidence)

    @_installed("carabiner")
    def test_carabiner_on_a_clean_repository(self):
        workflows = self.dir / ".github" / "workflows"
        workflows.mkdir(parents=True)
        (workflows / "ci.yml").write_text(
            "name: ci\non: [push]\npermissions:\n  contents: read\njobs:\n  t:\n"
            "    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n")
        subprocess.run(["git", "init", "-q", str(self.dir)], check=True)
        status, detail, evidence = security_scan.run({"repo": str(self.dir)})
        self.assertEqual(status, PASS, (detail, evidence))

    @_installed("firedrill")
    def test_firedrill_reports_a_verdict_it_can_stand_behind(self):
        dump = FIXTURES / "firedrill" / "app.sql"
        status, detail, evidence = postgres_restore.run({"dump": str(dump), "timeout": 600})
        # PASS with Docker, UNVERIFIED without it; never a fail for a good dump.
        self.assertIn(status, (PASS, UNVERIFIED), (detail, evidence))
        self.assertIsNotNone(evidence.get("report"), detail)


if __name__ == "__main__":
    unittest.main()
