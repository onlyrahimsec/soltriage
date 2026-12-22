"""Command line: exit codes and the files it writes."""
import contextlib
import io
import json
import os
import tempfile
import unittest

from helpers import EXAMPLES, FakeEnv

from soltriage.cli import main


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class Cli(unittest.TestCase):
    def test_findings_give_exit_1_and_reports(self):
        with tempfile.TemporaryDirectory() as d, FakeEnv():
            code, out, err = run(["scan", EXAMPLES, "--mode", "local", "--offline", "-o", d])
            self.assertEqual(code, 1)
            for name in ("report.html", "results.json", "results.sarif", "report.md"):
                self.assertTrue(os.path.getsize(os.path.join(d, name)) > 200, name)
            with open(os.path.join(d, "results.json")) as f:
                self.assertEqual(json.load(f)["status"], "incomplete")
        self.assertIn("SUMMARY", out)
        self.assertIn("slither", err)  # live progress goes to stderr

    def test_incomplete_without_findings_gives_3(self):
        with FakeEnv():
            code, _, _ = run(["scan", EXAMPLES, "--mode", "local", "--offline", "--fail-on", "none", "-q"])
        self.assertEqual(code, 3)

    def test_complete_without_gate_gives_0(self):
        with FakeEnv():
            code, out, _ = run(["scan", os.path.join(EXAMPLES, "SafeVault.sol"), "--mode", "local", "--offline", "-q"])
        self.assertEqual(code, 0)
        self.assertNotIn("Incomplete", out)

    def test_fail_on_medium(self):
        with FakeEnv():
            code, _, _ = run(["scan", os.path.join(EXAMPLES, "SafeVault.sol"), "--mode", "local", "--offline", "-q",
                              "--fail-on", "medium"])
        self.assertEqual(code, 1)  # Mythril reports a medium in SafeVault (state access after external call)

    def test_usage_errors(self):
        code, _, err = run(["scan", "does-not-exist.sol", "-q"])
        self.assertEqual(code, 2)
        self.assertIn("Not found", err)
        with self.assertRaises(SystemExit):
            run(["scan", EXAMPLES, "--engines", "slither,foo"])
        with self.assertRaises(SystemExit):
            run(["scan", EXAMPLES, "--solc", "0.8"])
        with self.assertRaises(SystemExit):
            run(["scan", EXAMPLES, "--remap", "nonsense"])

    def test_engines_command(self):
        with FakeEnv():
            code, out, _ = run(["engines", "--mode", "local"])
        self.assertEqual(code, 0)
        self.assertIn("slither", out)
        self.assertIn("local 0.11.6", out)


if __name__ == "__main__":
    unittest.main()
