"""Regression checks for benchmark result validation."""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from benchmarks import task_matrix as matrix


class TaskMatrixValidationTest(unittest.TestCase):
    def test_non_object_decisions_are_recorded_as_errors(self):
        for response in ("[]", "null", "42", '{"permission": 42}'):
            with self.subTest(response=response):
                with patch.object(matrix, "run_process", return_value=(0, response, 1.0, 1.0)):
                    self.assertEqual(
                        matrix.run_once([], "{}", Path.cwd(), {}), (0, "ERROR", 1.0, 1.0),
                    )

    def test_early_decision_error_and_failed_redaction_cannot_pass(self):
        with TemporaryDirectory(prefix="credential-guard-matrix-test-") as temp:
            out = Path(temp) / "results"
            samples = iter([
                (1, "ERROR", 1.0, 1.0), (0, "allow", 1.0, 1.0),
                (0, "allow", 1.0, 1.0), (0, "allow", 1.0, 1.0),
            ])
            with (
                patch.object(matrix, "TASKS", [matrix.TASKS[0]]),
                patch.object(matrix, "run_once", side_effect=lambda *args: next(samples)),
                patch.object(matrix, "run_redaction_once", return_value=(1, "", 1.0, 1.0)),
                patch.object(matrix.sys, "argv", ["task_matrix.py", "--runs", "2", "--save-dir", str(out)]),
                redirect_stdout(StringIO()),
            ):
                rc = matrix.main()
            report = json.loads((out / "matrix.json").read_text())
            self.assertEqual(rc, 1)
            self.assertFalse(report["tasks"][0]["match"])
            self.assertTrue(report["tasks"][1]["match"])
            self.assertEqual(len(report["tasks"][0]["samples"]), 2)
            self.assertTrue(all(not row["masked"] for row in report["redaction"]))


if __name__ == "__main__":
    unittest.main()
