"""The run contract: a config that would prove nothing is refused before any
check runs, exit codes follow pass 0 / fail 1 / unverified 2, and the --json
document keeps a stable shape.

Run: python -m unittest discover -s tests
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

from invariant import runner  # noqa: E402
from invariant.cli import main  # noqa: E402
from invariant.config import ConfigError, load_config  # noqa: E402
from invariant.model import FAIL, PASS, UNVERIFIED, overall  # noqa: E402

PASSING = "  - {name: ok, check: filesystem, args: {path: '%s'}}\n"
FAILING = "  - {name: broken, check: filesystem, args: {path: '%s/missing'}}\n"
# An unset ${VAR} is the fastest portable way to get a check that cannot run.
UNVERIFIABLE = "  - {name: unknowable, check: filesystem, args: {path: '${INVARIANT_TEST_UNSET}'}}\n"


class _CliCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop("INVARIANT_TEST_UNSET", None)

    def cli(self, config: str, *flags: str) -> tuple[int, str, str]:
        path = self.dir / "invariant.yaml"
        path.write_text(config, encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["run", str(path), *flags])
        return code, out.getvalue(), err.getvalue()

    def entries(self, *templates: str) -> str:
        here = self.dir.as_posix()
        return "invariants:\n" + "".join(t % here if "%s" in t else t for t in templates)


class TestConfigIsRefused(_CliCase):
    def assertRefused(self, config: str, *expected: str) -> str:
        code, out, err = self.cli(config)
        self.assertEqual(code, 2, err)
        self.assertEqual(out, "", "nothing may run, so nothing is reported")
        for text in expected:
            self.assertIn(text, err)
        return err

    def test_an_empty_file(self):
        self.assertRefused("", "the config is empty")

    def test_a_file_with_only_comments(self):
        self.assertRefused("# nothing yet\n", "the config is empty")

    def test_zero_invariants(self):
        self.assertRefused("invariants: []\n", "config.invariants: must be a non-empty list")

    def test_a_misspelled_top_level_key(self):
        self.assertRefused("invariant:\n" + PASSING % self.dir.as_posix(),
                           "missing required key 'invariants'",
                           "unknown key 'invariant' (did you mean 'invariants'?)")

    def test_an_unknown_check_type(self):
        self.assertRefused("invariants:\n  - {name: a, check: filesystems, args: {path: .}}\n",
                           "unknown check type 'filesystems' (did you mean 'filesystem'?)",
                           "known: export_contains, filesystem")

    def test_a_misspelled_invariant_key(self):
        self.assertRefused("invariants:\n  - {name: a, chek: filesystem, args: {path: .}}\n",
                           "missing required key 'check'",
                           "unknown key 'chek' (did you mean 'check'?)")

    def test_a_misspelled_arg(self):
        # The quiet one: an optional arg spelled wrong used to be ignored.
        self.assertRefused("invariants:\n  - {name: a, check: filesystem, args: {path: ., must_exsit: false}}\n",
                           "invariant 'a': args: unknown key 'must_exsit' (did you mean 'must_exist'?)")

    def test_a_missing_required_arg(self):
        self.assertRefused("invariants:\n  - {name: a, check: sql, args: {dsn: x.db, query: 'SELECT 1'}}\n",
                           "invariant 'a': args: missing required key 'must_equal'")

    def test_a_misspelled_nested_arg(self):
        self.assertRefused(
            "invariants:\n  - name: a\n    check: migration_diff\n    args:\n"
            "      source: {dsn: a.db, qeury: 'SELECT 1'}\n"
            "      destination: {dsn: b.db, query: 'SELECT 1'}\n",
            "args.source: missing required key 'query'", "unknown key 'qeury'")

    def test_an_empty_list_arg(self):
        self.assertRefused("invariants:\n  - {name: a, check: gdpr_erasure, args: {dsn: x.db, subject_id: 1, stores: []}}\n",
                           "args.stores: must be a non-empty list")

    def test_a_module_rule_a_key_list_cannot_express(self):
        self.assertRefused("invariants:\n  - name: a\n    check: export_contains\n"
                           "    args: {export: x.json, categories: [{name: photos}]}\n",
                           "categories[0]: needs json_path or file_glob")

    def test_a_key_left_blank(self):
        # A blank must_equal used to match a query that returned no row, and
        # a blank timeout meant none at all.
        self.assertRefused("invariants:\n  - name: a\n    check: sql\n"
                           "    args: {dsn: x.db, query: 'SELECT 1', must_equal: }\n"
                           "  - {name: b, check: http, args: {url: 'http://x', timeout: }}\n",
                           "invariant 'a': args: key 'must_equal' has no value",
                           "invariant 'b': args: key 'timeout' has no value")

    def test_a_name_with_a_trailing_newline(self):
        self.assertRefused('invariants:\n  - {name: "here\\n", check: filesystem, args: {path: .}}\n',
                           "name must be")

    def test_a_yaml_error_never_echoes_the_line_it_is_on(self):
        err = self.assertRefused('invariants:\n  - name: a\n    check: sql\n'
                                 '    args: {dsn: "postgresql://app:Hunter2Secret@db/prod, query: x}\n',
                                 "is not valid YAML", "at line")
        self.assertNotIn("Hunter2Secret", err)

    def test_args_that_are_not_a_mapping(self):
        self.assertRefused("invariants:\n  - {name: a, check: filesystem, args: [path]}\n",
                           "invariant 'a': args: must be a mapping")

    def test_a_duplicate_name_in_any_case(self):
        here = self.dir.as_posix()
        self.assertRefused(f"invariants:\n  - {{name: Same, check: filesystem, args: {{path: {here}}}}}\n"
                           f"  - {{name: same, check: filesystem, args: {{path: {here}}}}}\n",
                           "invariant 'same': duplicate name")

    def test_a_name_that_could_escape_the_evidence_directory(self):
        self.assertRefused("invariants:\n  - {name: ../escape, check: filesystem, args: {path: .}}\n",
                           "invariant '../escape': name must be")

    def test_a_check_filter_naming_nothing(self):
        # --check with a typo used to run zero checks and exit 0.
        code, out, err = self.cli(self.entries(PASSING), "--check", "okk")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("--check 'okk': no invariant by that name", err)

    def test_invalid_yaml_is_a_message_not_a_traceback(self):
        code, _, err = self.cli("invariants: [\n")
        self.assertEqual(code, 2)
        self.assertIn("is not valid YAML", err)
        self.assertNotIn("Traceback", err)

    def test_a_missing_config_file(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["run", str(self.dir / "nope.yaml")])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err.getvalue())

    def test_every_problem_is_reported_at_once(self):
        err = self.assertRefused("invariants:\n  - {name: a, check: nope}\n  - {name: b, chek: sql}\n",
                                 "unknown check type 'nope'", "unknown key 'chek'")
        self.assertEqual(err.count("\n  - "), 3)

    def test_no_check_runs_when_any_entry_is_invalid(self):
        from invariant.checks import filesystem
        with mock.patch.object(filesystem, "run") as run:
            self.cli(self.entries(PASSING, "  - {name: bad, check: nope}\n"))
        run.assert_not_called()

    def test_allow_unverified_does_not_excuse_a_broken_config(self):
        code, _, _ = self.cli("invariants: []\n", "--allow-unverified")
        self.assertEqual(code, 2)

    def test_the_library_entry_point_refuses_too(self):
        with self.assertRaises(ConfigError) as caught:
            runner.run_all([{"name": "a", "check": "nope"}])
        self.assertIn("unknown check type 'nope'", str(caught.exception))
        with self.assertRaises(ConfigError):
            runner.run_all([])

    def test_every_config_shipped_in_this_repo_is_valid(self):
        configs = [ROOT / "invariant.yaml", *sorted((ROOT / "examples").rglob("*.yaml"))]
        self.assertGreater(len(configs), 3)
        for path in configs:
            with self.subTest(path=path.name):
                invariants, digest = load_config(str(path))
                self.assertTrue(invariants)
                self.assertRegex(digest, r"^[0-9a-f]{64}$")


class TestExitCodes(_CliCase):
    def test_all_pass_is_0(self):
        self.assertEqual(self.cli(self.entries(PASSING))[0], 0)

    def test_any_fail_is_1(self):
        self.assertEqual(self.cli(self.entries(PASSING, FAILING))[0], 1)

    def test_fail_wins_over_unverified(self):
        self.assertEqual(self.cli(self.entries(UNVERIFIABLE, FAILING))[0], 1)

    def test_unverified_is_2(self):
        self.assertEqual(self.cli(self.entries(PASSING, UNVERIFIABLE))[0], 2)

    def test_allow_unverified_lets_unverified_exit_0(self):
        self.assertEqual(self.cli(self.entries(PASSING, UNVERIFIABLE), "--allow-unverified")[0], 0)

    def test_allow_unverified_never_excuses_a_fail(self):
        self.assertEqual(self.cli(self.entries(UNVERIFIABLE, FAILING), "--allow-unverified")[0], 1)

    def test_check_filter_runs_only_the_named_invariant(self):
        code, out, _ = self.cli(self.entries(PASSING, FAILING), "--check", "ok", "--json")
        self.assertEqual(code, 0)
        self.assertEqual([r["name"] for r in json.loads(out)["results"]], ["ok"])

    def test_an_internal_crash_is_2_not_1(self):
        with mock.patch.object(runner, "run_all", side_effect=RuntimeError("bug")):
            code, _, err = self.cli(self.entries(PASSING))
        self.assertEqual(code, 2)
        self.assertIn("nothing was verified", err)

    def test_an_empty_environment_variable_is_unverified_not_the_current_directory(self):
        os.environ["INVARIANT_TEST_EMPTY"] = ""
        code, out, _ = self.cli("invariants:\n  - {name: d, check: filesystem, "
                                "args: {path: '${INVARIANT_TEST_EMPTY}', type: dir}}\n", "--json")
        self.assertEqual(code, 2)
        self.assertIn("INVARIANT_TEST_EMPTY is set but empty", json.loads(out)["results"][0]["detail"])

    def test_an_exception_is_reported_briefly(self):
        from invariant.checks import filesystem
        with mock.patch.object(filesystem, "run", side_effect=RuntimeError("x" * 5000)):
            code, out, _ = self.cli(self.entries(PASSING), "--json")
        detail = json.loads(out)["results"][0]["detail"]
        self.assertEqual(code, 2)
        self.assertTrue(detail.startswith("check raised RuntimeError: xxx"))
        self.assertLess(len(detail), 400)

    def test_a_console_that_cannot_print_a_result_changes_nothing(self):
        # A Windows console (cp1252) can't encode every character a tool prints.
        here = self.dir.as_posix()
        (self.dir / "invariant.yaml").write_text(
            f"invariants:\n  - {{name: arrow, check: filesystem, args: {{path: '{here}/a\u2192b'}}}}\n",
            encoding="utf-8")
        stream = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
        with contextlib.redirect_stdout(stream):
            code = main(["run", str(self.dir / "invariant.yaml"), "--evidence", str(self.dir / "proof")])
        self.assertEqual(code, 1)
        self.assertTrue((self.dir / "proof" / "manifest.json").exists())

    def test_nothing_checked_is_never_a_pass(self):
        self.assertEqual(overall([]), UNVERIFIED)
        self.assertEqual(overall([PASS, UNVERIFIED]), UNVERIFIED)
        self.assertEqual(overall([UNVERIFIED, FAIL, PASS]), FAIL)
        self.assertEqual(overall([PASS, PASS]), PASS)


class TestJsonSchema(_CliCase):
    KEYS = {"schema_version", "invariant_version", "status", "counts", "errors", "results"}
    RESULT_KEYS = {"name", "check", "status", "detail", "seconds", "evidence"}

    def test_a_run_document(self):
        code, out, err = self.cli(self.entries(PASSING, FAILING, UNVERIFIABLE), "--json")
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        doc = json.loads(out)
        self.assertEqual(set(doc), self.KEYS)
        self.assertEqual(doc["schema_version"], 1)
        self.assertEqual(doc["status"], FAIL)
        self.assertEqual(doc["counts"], {"pass": 1, "fail": 1, "unverified": 1})
        self.assertEqual(doc["errors"], [])
        for result in doc["results"]:
            self.assertEqual(set(result), self.RESULT_KEYS)
        self.assertEqual([(r["name"], r["check"], r["status"]) for r in doc["results"]],
                         [("ok", "filesystem", PASS), ("broken", "filesystem", FAIL),
                          ("unknowable", "filesystem", UNVERIFIED)])

    def test_status_is_unchanged_by_allow_unverified(self):
        code, out, _ = self.cli(self.entries(UNVERIFIABLE), "--json", "--allow-unverified")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["status"], UNVERIFIED)

    def test_a_config_error_document(self):
        code, out, _ = self.cli("invariants: []\n", "--json")
        self.assertEqual(code, 2)
        doc = json.loads(out)
        self.assertEqual(set(doc), self.KEYS)
        self.assertEqual(doc["status"], "error")
        self.assertEqual(doc["results"], [])
        self.assertIn("config.invariants: must be a non-empty list", doc["errors"])


if __name__ == "__main__":
    unittest.main()
