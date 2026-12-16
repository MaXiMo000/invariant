"""The proof bundle: what the manifest records, what `invariant verify`
catches, and what only a signature catches.

Run: python -m unittest discover -s tests
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))

from invariant import __version__, runner  # noqa: E402
from invariant.cli import main  # noqa: E402
from invariant.evidence import UNSIGNED_NOTE  # noqa: E402

CAN_SIGN = shutil.which("ssh-keygen") is not None and os.name != "nt"


def _sha(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class _BundleCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name)
        self.bundle = self.dir / "proof"
        self.config = self.dir / "invariant.yaml"
        self.config.write_text(
            "invariants:\n"
            f"  - {{name: here, check: filesystem, args: {{path: '{self.dir.as_posix()}'}}}}\n"
            f"  - {{name: gone, check: filesystem, args: {{path: '{self.dir.as_posix()}/nope'}}}}\n",
            encoding="utf-8")

    def cli(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def produce(self, *flags: str) -> int:
        return self.cli("run", str(self.config), "--evidence", str(self.bundle), *flags)[0]

    def verify(self, *flags: str) -> tuple[int, str]:
        code, out, _ = self.cli("verify", str(self.bundle), *flags)
        return code, out

    @property
    def manifest(self) -> dict:
        return json.loads((self.bundle / "manifest.json").read_text())

    def rewrite_manifest(self, change) -> None:
        manifest = self.manifest
        change(manifest)
        (self.bundle / "manifest.json").write_text(json.dumps(manifest, indent=2))


class TestManifest(_BundleCase):
    def test_it_records_hashes_config_versions_and_time(self):
        self.assertEqual(self.produce(), 1)
        m = self.manifest
        self.assertEqual(m["bundle_version"], 1)
        self.assertEqual(m["status"], "fail")
        self.assertEqual(m["invariant"]["version"], __version__)
        self.assertRegex(m["started_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00$")
        self.assertLessEqual(m["started_at"], m["finished_at"])
        self.assertEqual(m["config"], {"path": str(self.config), "sha256": _sha(self.config), "only": None})
        self.assertEqual([(c["name"], c["status"]) for c in m["checks"]], [("here", "pass"), ("gone", "fail")])
        for entry in m["checks"]:
            file = self.bundle / entry["file"]
            self.assertEqual(entry["sha256"], _sha(file))
            record = json.loads(file.read_text())
            self.assertEqual((record["name"], record["check"], record["status"]),
                             (entry["name"], entry["check"], entry["status"]))
            self.assertIn("evidence", record)

    def test_it_names_each_external_checker_used(self):
        self.config.write_text("invariants:\n  - {name: scan, check: security_scan}\n", encoding="utf-8")
        self.produce()
        checkers = self.manifest["checkers"]
        self.assertEqual(list(checkers), ["carabiner"])
        self.assertTrue(checkers["carabiner"] is None or "carabiner" in checkers["carabiner"].lower())

    def test_the_config_hash_is_of_the_bytes_that_ran(self):
        original = _sha(self.config)
        real_run_all = runner.run_all

        def edit_mid_run(invariants):
            self.config.write_text(self.config.read_text() + "# edited during the run\n")
            return real_run_all(invariants)

        with mock.patch.object(runner, "run_all", side_effect=edit_mid_run):
            self.produce()
        self.assertEqual(self.manifest["config"]["sha256"], original)

    def test_a_check_filter_is_recorded(self):
        self.produce("--check", "here")
        self.assertEqual(self.manifest["config"]["only"], ["here"])
        self.assertEqual([c["name"] for c in self.manifest["checks"]], ["here"])


class TestVerify(_BundleCase):
    def setUp(self):
        super().setUp()
        self.produce()

    def assertNotIntact(self, *expected: str) -> None:
        code, out = self.verify()
        self.assertEqual(code, 1, out)
        self.assertIn("NOT INTACT", out)
        for text in expected:
            self.assertIn(text, out)

    def test_an_untouched_bundle_is_intact_and_says_what_that_does_not_prove(self):
        code, out = self.verify()
        self.assertEqual(code, 0, out)
        self.assertIn("intact: every file matches the manifest", out)
        self.assertIn(UNSIGNED_NOTE, out)

    def test_an_edited_evidence_file(self):
        file = self.bundle / "evidence" / "gone.json"
        file.write_text(file.read_text().replace('"fail"', '"pass"'))
        self.assertNotIntact("evidence/gone.json: SHA-256 differs from the manifest")

    def test_a_deleted_evidence_file(self):
        (self.bundle / "evidence" / "gone.json").unlink()
        self.assertNotIntact("evidence/gone.json: listed in the manifest but missing")

    def test_an_added_evidence_file(self):
        (self.bundle / "evidence" / "extra.json").write_text("{}")
        self.assertNotIntact("evidence/extra.json: not listed in the manifest")

    def test_a_status_flipped_in_the_manifest_only(self):
        def flip(m):
            m["checks"][1]["status"] = "pass"
            m["status"] = "pass"
        self.rewrite_manifest(flip)
        self.assertNotIntact("evidence/gone.json: records", "but the manifest says")

    def test_an_overall_status_that_does_not_follow_from_the_checks(self):
        self.rewrite_manifest(lambda m: m.update(status="pass"))
        self.assertNotIntact("manifest status 'pass' does not follow from its checks ('fail')")

    def test_a_manifest_entry_pointing_outside_the_bundle(self):
        self.rewrite_manifest(lambda m: m["checks"][0].update(file="../../etc/passwd"))
        self.assertNotIntact("does not name a file in evidence/")

    def test_the_config_it_was_produced_from(self):
        self.assertEqual(self.verify("--config", str(self.config))[0], 0)
        other = self.dir / "other.yaml"
        other.write_text(self.config.read_text() + "# changed\n")
        code, out = self.verify("--config", str(other))
        self.assertEqual(code, 1)
        self.assertIn("is not the config this bundle was produced from", out)

    def test_a_rerun_into_the_same_directory_leaves_no_stale_results(self):
        self.config.write_text(self.config.read_text().replace("name: gone", "name: renamed"))
        self.produce()
        self.assertFalse((self.bundle / "evidence" / "gone.json").exists())
        self.assertEqual(self.verify()[0], 0)

    def test_a_rerun_removes_only_files_the_previous_manifest_listed(self):
        (self.bundle / "evidence" / "mine.txt").write_text("not a result")
        self.rewrite_manifest(lambda m: m["checks"].append({"name": "../../keep"}))
        keep = self.dir / "keep.json"
        keep.write_text("{}")
        self.produce()
        self.assertTrue((self.bundle / "evidence" / "mine.txt").exists())
        self.assertTrue(keep.exists())

    def test_no_manifest_cannot_be_verified(self):
        (self.bundle / "manifest.json").unlink()
        code, out = self.verify()
        self.assertEqual(code, 2)
        self.assertIn("is not a readable proof bundle manifest", out)

    def test_a_consistent_forgery_passes_hash_checks(self):
        # The documented limit: rewrite a result and recompute its hash, and
        # the hashes alone can't tell. Only a signature can (TestSigning).
        forge(self.bundle)
        code, out = self.verify()
        self.assertEqual(code, 0, out)
        self.assertIn(UNSIGNED_NOTE, out)


def forge(bundle: pathlib.Path) -> None:
    file = bundle / "evidence" / "gone.json"
    record = json.loads(file.read_text())
    record["status"] = "pass"
    file.write_text(json.dumps(record))
    manifest = json.loads((bundle / "manifest.json").read_text())
    manifest["checks"][1].update(status="pass", sha256=_sha(file))
    manifest["status"] = "pass"
    (bundle / "manifest.json").write_text(json.dumps(manifest))


@unittest.skipUnless(CAN_SIGN, "needs OpenSSH's ssh-keygen (skipped on Windows)")
class TestSigning(_BundleCase):
    def setUp(self):
        super().setUp()
        self.key = self.dir / "key"
        self.allowed = self.keypair(self.key, "ci@example.test")

    def keypair(self, key: pathlib.Path, principal: str) -> pathlib.Path:
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", principal, "-f", str(key)],
                       check=True, stdin=subprocess.DEVNULL)
        allowed = key.with_suffix(".allowed")
        allowed.write_text(f"{principal} {key.with_suffix('.pub').read_text()}")
        return allowed

    def test_a_signed_bundle_verifies_and_names_its_signer(self):
        self.assertEqual(self.produce("--sign-key", str(self.key)), 1)
        code, out = self.verify("--allowed-signers", str(self.allowed))
        self.assertEqual(code, 0, out)
        self.assertIn("signed by ci@example.test", out)

    def test_a_consistent_forgery_is_caught_by_the_signature(self):
        self.produce("--sign-key", str(self.key))
        forge(self.bundle)
        code, out = self.verify("--allowed-signers", str(self.allowed))
        self.assertEqual(code, 1, out)
        self.assertIn("is not a valid signature by any key", out)

    def test_a_key_that_is_not_allowed(self):
        self.produce("--sign-key", str(self.key))
        stranger = self.keypair(self.dir / "stranger", "someone@example.test")
        code, out = self.verify("--allowed-signers", str(stranger))
        self.assertEqual(code, 1, out)

    def test_an_unsigned_bundle_when_a_signature_is_required(self):
        self.produce()
        code, out = self.verify("--allowed-signers", str(self.allowed))
        self.assertEqual(code, 1)
        self.assertIn("manifest.json.sig is missing", out)

    def test_signing_again_into_the_same_directory_replaces_the_signature(self):
        # ssh-keygen would stop and ask before overwriting an existing .sig.
        self.produce("--sign-key", str(self.key))
        self.produce("--sign-key", str(self.key))
        self.assertEqual(self.verify("--allowed-signers", str(self.allowed))[0], 0)

    def test_an_unsigned_run_removes_a_stale_signature(self):
        self.produce("--sign-key", str(self.key))
        self.produce()
        self.assertFalse((self.bundle / "manifest.json.sig").exists())

    def test_a_signing_failure_never_reads_as_a_pass(self):
        self.config.write_text(f"invariants:\n  - {{name: here, check: filesystem, args: {{path: '{self.dir.as_posix()}'}}}}\n")
        code, _, err = self.cli("run", str(self.config), "--evidence", str(self.bundle),
                                "--sign-key", str(self.dir / "no-such-key"))
        self.assertEqual(code, 2)
        self.assertIn("written but not signed", err)


@unittest.skipIf(os.name == "nt", "creating symlinks needs extra privileges on Windows")
class TestSymlinksInTheBundleDirectory(_BundleCase):
    def setUp(self):
        super().setUp()
        self.outside = self.dir / "outside"
        self.outside.mkdir()

    def test_an_evidence_directory_that_is_a_symlink_is_refused(self):
        self.bundle.mkdir()
        (self.bundle / "evidence").symlink_to(self.outside, target_is_directory=True)
        code, _, err = self.cli("run", str(self.config), "--evidence", str(self.bundle))
        self.assertEqual(code, 1)  # the run's own verdict stands; the bundle is not written
        self.assertIn("is a symlink", err)
        self.assertEqual(list(self.outside.iterdir()), [])

    def test_a_result_file_that_is_a_symlink_is_replaced_not_written_through(self):
        (self.bundle / "evidence").mkdir(parents=True)
        target = self.outside / "precious.txt"
        target.write_text("keep me")
        (self.bundle / "evidence" / "here.json").symlink_to(target)
        self.produce()
        self.assertEqual(target.read_text(), "keep me")
        self.assertFalse((self.bundle / "evidence" / "here.json").is_symlink())
        self.assertEqual(self.verify()[0], 0)


class TestSignKeyNeedsABundle(unittest.TestCase):
    def test_sign_key_without_evidence_is_a_usage_error(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            main(["run", "invariant.yaml", "--sign-key", "key"])
        self.assertEqual(caught.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
