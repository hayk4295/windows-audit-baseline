"""Exercise the public CLI with disposable local fixtures."""
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

HERE = Path(__file__).resolve().parent


class AuditCLI(unittest.TestCase):
    def setUp(self):
        self.baseline = json.loads((HERE / "baseline.example.json").read_text())
        self.snapshot = json.loads((HERE / "snapshot.example.json").read_text())

    def cli(self, *, raw=None, text=False):
        with TemporaryDirectory() as directory:
            baseline = Path(directory) / "baseline.json"
            snapshot = Path(directory) / "snapshot.json"
            baseline.write_text(json.dumps(self.baseline), encoding="utf-8")
            snapshot.write_text(json.dumps(self.snapshot) if raw is None else raw, encoding="utf-8")
            before = baseline.read_bytes(), snapshot.read_bytes()
            args = [sys.executable, "-B", str(HERE / "audit.py"), str(baseline), str(snapshot)]
            result = subprocess.run(args if text else args + ["--json"], capture_output=True,
                                    text=True, timeout=5)
            self.assertEqual(before, (baseline.read_bytes(), snapshot.read_bytes()))
            return result

    def test_fixture(self):
        result = self.cli()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["counts"],
                         dict(pass_count=4, fail_count=1, unknown_count=1))

    def test_text_fixture(self):
        result = self.cli(text=True)
        self.assertIn("LAB-WS-01 (workstation)", result.stdout)
        self.assertIn("UNKNOWN idle-lock: missing evidence", result.stdout)
        self.assertIn("Summary: 4 passed, 1 failed, 1 unknown", result.stdout)

    def test_exact_threshold(self):
        self.snapshot["hosts"][0]["evidence"]["idle_lock_minutes"] = 10
        self.snapshot["hosts"][1]["evidence"]["security_log_retention_days"] = 14
        self.assertEqual(self.cli().returncode, 0)

    def test_bool_is_not_integer_and_int_is_not_bool(self):
        self.snapshot["hosts"][0]["evidence"]["system_volume_encrypted"] = 1
        self.snapshot["hosts"][1]["evidence"]["security_log_retention_days"] = True
        report = json.loads(self.cli().stdout)
        self.assertEqual(report["counts"]["unknown_count"], 3)
        self.assertEqual(report["hosts"][0]["checks"][0]["reason"], "wrong evidence type")

    def test_null_evidence_is_unknown(self):
        self.snapshot["hosts"][0]["evidence"]["idle_lock_minutes"] = None
        report = json.loads(self.cli().stdout)
        self.assertEqual(report["hosts"][0]["checks"][2]["reason"], "missing evidence")

    def test_extra_evidence_is_not_disclosed(self):
        self.snapshot["hosts"][0]["evidence"]["unused_test_field"] = "synthetic-unused-value"
        self.assertNotIn("synthetic-unused-value", self.cli().stdout)

    def test_invalid_profile_rejects_entire_report(self):
        self.snapshot["hosts"][1]["profile"] = "no-baseline"
        result = self.cli()
        self.assertEqual(result.returncode, 2)
        self.assertIn("unknown profile", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_duplicate_host_case_is_rejected(self):
        self.snapshot["hosts"][1]["id"] = "lab-ws-01"
        result = self.cli()
        self.assertEqual(result.returncode, 2)
        self.assertIn("duplicate host", result.stderr)

    def test_duplicate_json_keys_are_rejected(self):
        result = self.cli(raw='{"hosts": [], "hosts":[]}')
        self.assertEqual(result.returncode, 2)
        self.assertIn("duplicate JSON key", result.stderr)

    def test_bad_baseline_is_rejected(self):
        self.baseline["profiles"]["file-server"][1]["expected"] = True
        result = self.cli()
        self.assertEqual(result.returncode, 2)
        self.assertIn("invalid operator or expected value", result.stderr)


if __name__ == "__main__":
    unittest.main()
