"""Re-record the real engine outputs used by the unit tests.

Needs Slither and Mythril installed locally and the compilers in SolTriage's cache, e.g.:
    soltriage setup --for local --solc 0.8.39,0.8.30,0.5.17
    python tests/fixtures/record_fixtures.py
Recorded with Slither 0.11.6 and Mythril 0.24.8 (see outputs/VERSIONS.txt).
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
CONTRACTS = os.path.join(REPO, "examples", "contracts")
OUT = os.path.join(HERE, "outputs")
sys.path.insert(0, os.path.join(REPO, "src"))
from soltriage.solc import CompilerStore, host_platform  # noqa: E402

PLAN = {"VulnerableBank.sol": "0.8.39", "LegacyWallet.sol": "0.5.17", "Lottery.sol": "0.8.39",
        "SafeVault.sol": "0.8.30", "BrokenVault.sol": "0.8.39"}


def main():
    store = CompilerStore(host_platform())
    os.makedirs(OUT, exist_ok=True)
    env = dict(os.environ, SOLCX_BINARY_PATH=store.dir)
    for name, ver in PLAN.items():
        stem = name[:-4]
        solc = store.ensure(ver)
        sj = os.path.join(OUT, f"slither_{stem}.json")
        if os.path.exists(sj):
            os.remove(sj)
        r = subprocess.run(["slither", name, "--solc", solc, "--json", sj, "--disable-color"], cwd=CONTRACTS,
                           capture_output=True, text=True)
        if not os.path.exists(sj):  # compile failure: keep stderr, it is what SolTriage parses
            with open(os.path.join(OUT, f"slither_{stem}.stderr.txt"), "w") as f:
                f.write(r.stderr)
        r = subprocess.run(["myth", "analyze", name, "--solv", ver, "-o", "json", "--execution-timeout", "60", "-t", "2",
                            "--no-onchain-data"], cwd=CONTRACTS, capture_output=True, text=True, env=env)
        with open(os.path.join(OUT, f"mythril_{stem}.json"), "w") as f:
            f.write(r.stdout)
        print(name, "done")
    # do not publish local paths: the parsers only use relative paths
    for fn in os.listdir(OUT):
        p = os.path.join(OUT, fn)
        with open(p, encoding="utf-8") as f:
            text = f.read()
        text = text.replace(REPO, "/work/soltriage").replace(sys.prefix, "/opt/venv")
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
    vs = {}
    for tool, args in (("slither", ["slither", "--version"]), ("mythril", ["myth", "version"])):
        vs[tool] = subprocess.run(args, capture_output=True, text=True).stdout.strip()
    with open(os.path.join(OUT, "VERSIONS.txt"), "w") as f:
        f.write(json.dumps(vs, indent=1) + "\n")


if __name__ == "__main__":
    main()
