"""Parsing real engine outputs (recorded on examples/contracts) and turning them into findings."""
import copy
import os
import unittest

from helpers import EXAMPLES, FIXTURES, load  # noqa: F401  (sets sys.path)

from soltriage.engines import _json_from_text, explain_failure, parse_mythril, parse_slither
from soltriage.srcindex import SourceIndex
from soltriage.triage import triage


def alerts(stem):
    out = parse_slither(load(f"slither_{stem}.json"), f"{stem}.sol") + parse_mythril(load(f"mythril_{stem}.json"), f"{stem}.sol")
    return out


def index_for(*stems):
    ix = {}
    for s in stems:
        with open(os.path.join(EXAMPLES, f"{s}.sol"), encoding="utf-8") as f:
            ix[f"{s}.sol"] = SourceIndex(f.read())
    return ix


class Parsers(unittest.TestCase):
    def test_slither_fields(self):
        a = parse_slither(load("slither_VulnerableBank.json"), "VulnerableBank.sol")
        reent = next(x for x in a if x["rule"] == "reentrancy-eth")
        self.assertEqual(reent["file"], "VulnerableBank.sol")
        self.assertEqual((reent["contract"], reent["function"], reent["signature"]), ("VulnerableBank", "withdraw", "withdraw()"))
        self.assertEqual(reent["category"], "reentrancy")
        self.assertEqual(reent["severity"], "high")
        self.assertIn(17, reent["lines"])  # the external call line
        self.assertTrue(reent["url"].endswith("#reentrancy-vulnerabilities-1"))

    def test_slither_alert_without_location_is_kept(self):
        a = parse_slither(load("slither_LegacyWallet.json"), "LegacyWallet.sol")
        outdated = [x for x in a if x["rule"] == "solc-version" and not x["lines"]]
        self.assertEqual(len(outdated), 1)
        self.assertEqual(outdated[0]["file"], "LegacyWallet.sol")

    def test_mythril_fields(self):
        a = parse_mythril(load("mythril_VulnerableBank.json"))
        sd = next(x for x in a if x["rule"] == "SWC-106")
        self.assertEqual((sd["file"], sd["lines"], sd["function"], sd["category"]), ("VulnerableBank.sol", [30], "close", "selfdestruct"))
        self.assertEqual(sd["tx_sequence"], ["close()"])

    def test_failure_messages(self):
        with open(os.path.join(FIXTURES, "slither_BrokenVault.stderr.txt")) as f:
            msg = explain_failure(f.read())
        self.assertTrue(msg.startswith("compile error:"), msg)
        self.assertIn("deposit", msg)
        my = load("mythril_BrokenVault.json")
        self.assertFalse(my["success"])
        self.assertIn("deposit", explain_failure(my["error"]))

    def test_json_after_log_lines(self):
        self.assertEqual(_json_from_text('mythril.laser: warning\n{"success": true, "error": null, "issues": []}'),
                         {"success": True, "error": None, "issues": []})
        self.assertIsNone(_json_from_text("Traceback ...\nKeyError"))


class Triage(unittest.TestCase):
    def test_cross_engine_confirmation(self):
        findings, stats = triage(alerts("VulnerableBank"), index_for("VulnerableBank"))
        by = {(f["category"], f["function"]): f for f in findings}
        sd = by[("selfdestruct", "close")]
        self.assertTrue(sd["confirmed"])
        self.assertEqual((sd["severity"], sd["confidence"], sd["engines"]), ("high", "high", ["mythril", "slither"]))
        self.assertEqual(len(sd["evidence"]), 2)
        self.assertTrue(by[("unchecked-call", "payout")]["confirmed"])
        self.assertFalse(by[("reentrancy", "withdraw")]["confirmed"])  # Mythril did not reach it in this recording
        self.assertEqual(stats["raw_alerts"], 8)
        self.assertEqual(stats["confirmed"], 2)

    def test_ranking_and_ids(self):
        findings, _ = triage(alerts("VulnerableBank"), index_for("VulnerableBank"))
        self.assertEqual([f["id"] for f in findings], [f"ST-{i:03d}" for i in range(1, len(findings) + 1)])
        self.assertEqual(findings[0]["category"], "selfdestruct")       # high + confirmed first
        self.assertEqual(findings[1]["category"], "reentrancy")         # high, one engine
        sev = [f["severity"] for f in findings]
        self.assertEqual(sev, sorted(sev, key=["high", "medium", "low", "info"].index))

    def test_one_line_and_whole_function_alerts_merge(self):
        # Slither points at the function, Mythril at one line inside it: same function, one finding.
        findings, _ = triage(alerts("Lottery"), index_for("Lottery"))
        enter = [f for f in findings if f["function"] == "enter" and f["category"] == "timestamp"]
        self.assertEqual(len(enter), 1)
        self.assertTrue(enter[0]["confirmed"])

    def test_generated_code_location_moves_to_the_function(self):
        # Mythril reports the constructor's timestamp use inside #utility.yul; it is placed on the constructor instead.
        findings, _ = triage(parse_mythril(load("mythril_Lottery.json"), "Lottery.sol"), index_for("Lottery"))
        ctor = [f for f in findings if f["function"] == "constructor"]
        self.assertEqual(len(ctor), 1)
        self.assertEqual((ctor[0]["file"], ctor[0]["line"]), ("Lottery.sol", 9))
        self.assertFalse(any(f["file"].startswith("#") for f in findings))

    def test_legacy_wallet_confirmations(self):
        findings, _ = triage(alerts("LegacyWallet"), index_for("LegacyWallet"))
        by = {(f["category"], f["function"]): f for f in findings}
        self.assertTrue(by[("ether-withdrawal", "sweep")]["confirmed"])
        self.assertTrue(by[("tx-origin", "transferOwnership")]["confirmed"])
        self.assertEqual(by[("tx-origin", "transferOwnership")]["severity"], "medium")  # worst of Medium and Low

    def test_family_merges_external_call_into_reentrancy(self):
        raw = alerts("VulnerableBank")
        extra = copy.deepcopy(next(x for x in raw if x["rule"] == "SWC-106"))
        extra.update(rule="SWC-107", rule_title="External Call To User-Supplied Address", category="external-call",
                     severity="low", lines=[17], function="withdraw", signature="withdraw()")
        findings, _ = triage(raw + [extra], index_for("VulnerableBank"))
        reent = [f for f in findings if f["function"] == "withdraw" and f["category"] == "reentrancy"]
        self.assertEqual(len(reent), 1)
        self.assertTrue(reent[0]["confirmed"])
        self.assertEqual(reent[0]["severity"], "high")
        self.assertEqual(reent[0]["title"], "Reentrancy")

    def test_duplicates_and_dependencies(self):
        raw = alerts("VulnerableBank")
        dep = copy.deepcopy(raw[0])
        dep["file"] = "node_modules/@oz/contracts/Token.sol"
        findings, stats = triage(raw + copy.deepcopy(raw) + [dep], index_for("VulnerableBank"))
        self.assertEqual(stats["duplicates_removed"], len(raw))
        self.assertEqual(stats["dependency_alerts_hidden"], 1)
        findings2, stats2 = triage(raw + [dep], index_for("VulnerableBank"), include_deps=True)
        self.assertEqual(stats2["dependency_alerts_hidden"], 0)
        self.assertEqual(len(findings2), len(findings) + 1)

    def test_fingerprint_survives_moved_lines(self):
        a1 = alerts("VulnerableBank")
        f1, _ = triage(a1, index_for("VulnerableBank"))
        a2 = copy.deepcopy(a1)
        for x in a2:
            x["lines"] = [l + 3 for l in x["lines"]]
            if x.get("span"):
                x["span"] = [x["span"][0] + 3, x["span"][1] + 3]
        with open(os.path.join(EXAMPLES, "VulnerableBank.sol"), encoding="utf-8") as fh:
            shifted = "\n\n\n" + fh.read()
        f2, _ = triage(a2, {"VulnerableBank.sol": SourceIndex(shifted)})
        fp = lambda fs: {(f["category"], f["function"]): f["fingerprint"] for f in fs if f["function"]}
        self.assertEqual(fp(f1), fp(f2))


if __name__ == "__main__":
    unittest.main()
