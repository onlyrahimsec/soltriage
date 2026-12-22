"""SARIF 2.1.0 output, for GitHub code scanning and other SARIF viewers."""
import json

from . import knowledge as K
from .brand import REPO_URL

LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "note"}
SECURITY_SEVERITY = {"high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}


def to_sarif(res):
    rules, rule_index = [], {}
    results = []
    for f in res["findings"]:
        rid = f"soltriage/{f['category']}"
        if rid not in rule_index:
            info = K.category_info(f["category"])
            rule_index[rid] = len(rules)
            rules.append({
                "id": rid, "name": f["category"],
                "shortDescription": {"text": info["title"]},
                "fullDescription": {"text": info["title"] + ". " + info["fix"]},
                "help": {"text": info["fix"], "markdown": info["fix"]},
                "helpUri": (f["references"][0]["url"] if f["references"] else REPO_URL),
                "defaultConfiguration": {"level": LEVEL[f["severity"]]},
                "properties": {"tags": ["security", "solidity", info["dasp"]] + info["swc"],
                               "security-severity": SECURITY_SEVERITY[f["severity"]]},
            })
        else:  # a rule's security-severity is the worst seen for it
            r = rules[rule_index[rid]]
            if float(SECURITY_SEVERITY[f["severity"]]) > float(r["properties"]["security-severity"]):
                r["properties"]["security-severity"] = SECURITY_SEVERITY[f["severity"]]
                r["defaultConfiguration"]["level"] = LEVEL[f["severity"]]
        region = {"startLine": max(1, int(f["line"] or 1))}
        if f["lines"] and max(f["lines"]) > region["startLine"]:
            region["endLine"] = max(f["lines"])
        who = "confirmed by Slither and Mythril" if f["confirmed"] else f"reported by {' and '.join(e.capitalize() for e in f['engines'])}"
        results.append({
            "ruleId": rid, "ruleIndex": rule_index[rid], "level": LEVEL[f["severity"]],
            "message": {"text": f"{f['id']}: {f['title']}" + (f" in {f['where']}" if f.get("where") else "") + f" ({who}). Fix: {f['recommendation']}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file"], "uriBaseId": "%SRCROOT%"}, "region": region}}],
            "partialFingerprints": {"soltriage/v1": f["fingerprint"]},
            "properties": {"severity": f["severity"], "confidence": f["confidence"], "engines": f["engines"],
                           "confirmed": f["confirmed"], "swc": f["swc"],
                           "engineRules": sorted({ev["rule"] for ev in f["evidence"]})},
        })
    notifications = []
    for fl in res["files"]:
        for eng, v in fl["engines"].items():
            if v["status"] != "ok":
                notifications.append({"level": "error" if v["status"] in ("error", "timeout") else "warning",
                                      "message": {"text": f"{eng} {v['status']} on {fl['path']}: {v.get('detail') or ''}"[:1000]},
                                      "locations": [{"physicalLocation": {"artifactLocation": {"uri": fl["path"], "uriBaseId": "%SRCROOT%"}}}]})
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "SolTriage", "version": res["version"], "semanticVersion": res["version"],
                                "informationUri": REPO_URL, "rules": rules}},
            "invocations": [{"executionSuccessful": res["status"] == "complete", "toolExecutionNotifications": notifications}],
            "results": results,
            "properties": {"engines": {n: {"runner": e["runner"], "version": e.get("version"), "image": e.get("image")}
                                       for n, e in res["engines"].items()}, "status": res["status"]},
        }],
    }
    return json.dumps(doc, indent=2)
