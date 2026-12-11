import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from ct_log_consistency_validator.cli import main


class CliTests(unittest.TestCase):
    def test_acceptance_cli_writes_pass_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "report.json"
            result = Path(tmp) / "result.json"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = main([
                    "acceptance", "--seed", "82301", "--load", "12",
                    "--output", str(output), "--result", str(result),
                ])
            self.assertEqual(code, 0, stdout.getvalue())
            self.assertTrue(output.exists())
            self.assertTrue(result.exists())
            payload = json.loads(result.read_text(encoding="utf-8"))
            self.assertTrue(payload["passed"])
            self.assertEqual(payload["forbidden_acceptance_count"], 0)
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "PASS")

    def test_scenario_cli_prints_json(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = main([
                "scenario", "--name", "duplicate_log_counted_twice",
                "--seed", "82301",
            ])
        self.assertEqual(code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["key"], "duplicate_log_counted_twice")
        self.assertFalse(payload["safe"]["accepted"])

    def test_pressure_cli_writes_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "pressure.json"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = main(["pressure", "--output", str(output)])
            self.assertEqual(code, 0, stdout.getvalue())
            payload = json.loads(output.read_text(encoding="utf-8"))
            self.assertTrue(payload["all_passed"])

    def test_unknown_scenario_returns_error(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = main(["scenario", "--name", "does-not-exist"])
        self.assertEqual(code, 2)
        self.assertIn("UNKNOWN_SCENARIO", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
