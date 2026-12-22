"""Report formats: escaping, SARIF structure, honest wording for incomplete scans."""
import copy
import json
import os
import unittest

from helpers import EXAMPLES, FakeEnv

from soltriage.report import render_html, render_markdown, render_terminal, to_json
from soltriage.sarif import to_sarif
from soltriage.scanner import Config, scan

_CACHE = {}


def result():
    if "res" not in _CACHE:
        with FakeEnv():
            _CACHE["res"] = scan(Config([EXAMPLES], mode="local", offline=True))
    return copy.deepcopy(_CACHE["res"])


class Reports(unittest.TestCase):
    def test_html_escapes_engine_text(self):
        res = result()
        res["findings"][0]["description"] = "<script>alert(1)</script>"
        res["findings"][0]["evidence"][0]["message"] = "<img src=x onerror=alert(1)>"
        res["files"][0]["path"] = "<b>evil</b>.sol"
        page = render_html(res)
        self.assertNotIn("<script>alert(1)", page)
        self.assertNotIn("<img src=x", page)
        self.assertNotIn("<b>evil</b>", page)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", page)
        self.assertNotIn("http://", page.split("<style>")[0])  # nothing loaded from the internet in <head>

    def test_html_says_incomplete(self):
        page = render_html(result())
        self.assertIn("Incomplete scan", page)
        self.assertIn("Confirmed by Slither + Mythril", page)
        self.assertIn("BrokenVault.sol", page)

    def test_compile_error_layout(self):
        """Table cells get the headline only; the full code frame goes in its own block, and no
        font ligatures (so == and >= copy out of the PDF as typed)."""
        res = result()
        page, md = render_html(res), render_markdown(res)
        self.assertIn("Engine errors", page)
        self.assertIn("ligatures:none", page)
        broken = next(l for l in md.splitlines() if "BrokenVault.sol" in l and l.startswith("|"))
        self.assertNotIn("-->", broken)
        self.assertIn("Undeclared identifier", broken)

    def test_html_clean_wording(self):
        res = result()
        res["status"], res["findings"] = "complete", []
        res["summary"]["by_severity"] = {"high": 0, "medium": 0, "low": 0, "info": 0}
        self.assertIn("not proof the code is safe", render_html(res))

    def test_sarif_structure(self):
        res = result()
        doc = json.loads(to_sarif(res))
        self.assertEqual(doc["version"], "2.1.0")
        run = doc["runs"][0]
        rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
        self.assertEqual(len(rule_ids), len(set(rule_ids)))
        self.assertEqual(len(run["results"]), len(res["findings"]))
        for r in run["results"]:
            self.assertEqual(rule_ids[r["ruleIndex"]], r["ruleId"])
            self.assertIn(r["level"], ("error", "warning", "note"))
            loc = r["locations"][0]["physicalLocation"]
            self.assertFalse(os.path.isabs(loc["artifactLocation"]["uri"]))
            self.assertGreaterEqual(loc["region"]["startLine"], 1)
            self.assertIn("soltriage/v1", r["partialFingerprints"])
        inv = run["invocations"][0]
        self.assertFalse(inv["executionSuccessful"])
        self.assertTrue(any("BrokenVault.sol" in n["message"]["text"] for n in inv["toolExecutionNotifications"]))
        for rule in run["tool"]["driver"]["rules"]:
            float(rule["properties"]["security-severity"])

    def test_markdown_and_terminal(self):
        res = result()
        md = render_markdown(res)
        self.assertIn("## Coverage", md)
        self.assertIn(res["findings"][0]["id"], md)
        self.assertIn("Incomplete scan", md)
        term = render_terminal(res, color=False)
        self.assertIn("FAILED", term)
        self.assertIn("Do not read this as 'clean'", term)
        self.assertIn("confirmed by Slither + Mythril", term)
        self.assertNotIn("\033[", term)
        info = [f for f in res["findings"] if f["severity"] == "info"]
        self.assertIn(f"({len(info)} informational hidden", term)

    def test_json_round_trip(self):
        res = result()
        self.assertEqual(json.loads(to_json(res))["summary"], res["summary"])


if __name__ == "__main__":
    unittest.main()
