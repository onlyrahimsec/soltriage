"""Runs the real engines on examples/contracts and checks the parts that must hold on any machine.
Not part of `unittest discover` (needs Slither + Mythril installed). See CONTRIBUTING.md."""
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "src"))

from soltriage.report import render_html, render_markdown, to_json  # noqa: E402
from soltriage.sarif import to_sarif  # noqa: E402
from soltriage.scanner import Config, scan  # noqa: E402

OUT = os.path.join(REPO, "integration-out")


def main():
    cfg = Config([os.path.join(REPO, "examples", "contracts")], mode="local", mythril_timeout=400, jobs=2)
    res = scan(cfg, progress=lambda e: print(e["engine"], e["status"], e["file"]) if e["type"] == "engine-done" else None)
    os.makedirs(OUT, exist_ok=True)
    for name, text in (("report.html", render_html(res)), ("results.json", to_json(res)), ("results.sarif", to_sarif(res)),
                       ("report.md", render_markdown(res))):
        with open(os.path.join(OUT, name), "w", encoding="utf-8") as f:
            f.write(text)
    files = {os.path.basename(f["path"]): f for f in res["files"]}
    problems = []

    def check(cond, msg):
        if not cond:
            problems.append(msg)

    for name in ("VulnerableBank.sol", "LegacyWallet.sol", "Lottery.sol", "SafeVault.sol"):
        for eng in ("slither", "mythril"):
            st = files[name]["engines"][eng]
            check(st["status"] == "ok", f"{name}: {eng} should finish, got {st['status']}: {st['detail']}")
    for eng in ("slither", "mythril"):
        st = files["BrokenVault.sol"]["engines"][eng]
        check(st["status"] == "error" and "deposit" in st["detail"], f"BrokenVault.sol: {eng} must report the compile error")
    check(files["LegacyWallet.sol"]["solc"] == "0.5.17", "LegacyWallet.sol must compile with solc 0.5.17")
    check(files["SafeVault.sol"]["solc"] == "0.8.30", "SafeVault.sol must use its pinned 0.8.30")
    check(res["status"] == "incomplete", "BrokenVault.sol must make the scan incomplete, never 'clean'")
    f = res["findings"]
    bank = [x for x in f if x["file"].endswith("VulnerableBank.sol")]
    check(any(x["category"] == "reentrancy" and x["function"] == "withdraw" and x["severity"] == "high" for x in bank),
          "reentrancy in VulnerableBank.withdraw must be high")
    check(any(x["category"] == "selfdestruct" and x["confirmed"] for x in bank), "selfdestruct must be confirmed by both engines")
    safe = [x for x in f if x["file"].endswith("SafeVault.sol") and x["severity"] == "high"]
    check(not safe, f"SafeVault.sol should have no high findings, got {[x['title'] for x in safe]}")
    check(not any(x["file"].endswith("SafeVault.sol") and x["category"] == "reentrancy" and x["function"] == "withdraw"
                  and "slither" in x["engines"] for x in f), "Slither must not report reentrancy in the fixed SafeVault.withdraw")
    print(f"\n{res['summary']}")
    if problems:
        print("\nFAILED:\n - " + "\n - ".join(problems))
        sys.exit(1)
    print("integration checks passed")


if __name__ == "__main__":
    main()
