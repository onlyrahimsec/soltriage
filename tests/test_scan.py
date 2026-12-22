"""Full scans with stand-in engines: local mode, the real Docker code path, failures, timeouts and cancelling."""
import glob
import os
import tempfile
import threading
import time
import unittest

from helpers import EXAMPLES, IMAGES, FakeEnv

from soltriage import engines
from soltriage.runner import CancelToken
from soltriage.scanner import Config, ScanError, collect_targets, scan


def by_file(res):
    return {os.path.basename(f["path"]): f for f in res["files"]}


def fingerprints(res):
    return sorted((f["fingerprint"], f["severity"], f["confirmed"]) for f in res["findings"])


class LocalScan(unittest.TestCase):
    def test_examples(self):
        with FakeEnv():
            res = scan(Config([EXAMPLES], mode="local", offline=True, jobs=2))
        files = by_file(res)
        self.assertEqual(len(files), 5)
        self.assertEqual(files["LegacyWallet.sol"]["solc"], "0.5.17")
        self.assertEqual(files["SafeVault.sol"]["solc"], "0.8.30")      # pinned pragma
        self.assertEqual(files["VulnerableBank.sol"]["solc"], "0.8.39")  # newest ^0.8.0 in the cache
        for name in ("VulnerableBank.sol", "LegacyWallet.sol", "Lottery.sol", "SafeVault.sol"):
            self.assertTrue(files[name]["analysed"], name)
        broken = files["BrokenVault.sol"]
        self.assertFalse(broken["analysed"])
        for eng in ("slither", "mythril"):
            self.assertEqual(broken["engines"][eng]["status"], "error")
            self.assertIn("deposit", broken["engines"][eng]["detail"])
        self.assertEqual(res["status"], "incomplete")  # a failed file never reads as clean
        s = res["summary"]
        self.assertEqual(sum(s["by_severity"].values()), s["findings"])
        self.assertEqual((s["files"], s["analysed"], s["incomplete"]), (5, 4, 1))
        bank = [f for f in res["findings"] if f["file"].endswith("VulnerableBank.sol")]
        self.assertTrue(any(f["category"] == "selfdestruct" and f["confirmed"] for f in bank))
        self.assertTrue(all(f["file"].replace("\\", "/").endswith(".sol") and not os.path.isabs(f["file"]) for f in res["findings"]))
        self.assertTrue(any(f.get("snippet") for f in res["findings"]))

    def test_single_complete_file(self):
        with FakeEnv():
            res = scan(Config([os.path.join(EXAMPLES, "VulnerableBank.sol")], mode="local", offline=True))
        self.assertEqual(res["status"], "complete")
        self.assertEqual(res["summary"]["confirmed"], 2)

    def test_missing_local_engine(self):
        with FakeEnv(local=("slither",)):
            res = scan(Config([os.path.join(EXAMPLES, "VulnerableBank.sol")], mode="local", offline=True))
        st = res["files"][0]["engines"]["mythril"]
        self.assertEqual(st["status"], "unavailable")
        self.assertIn("pip install mythril", st["detail"])
        self.assertEqual(res["status"], "incomplete")
        self.assertTrue(res["findings"])  # Slither's results still count

    def test_slither_timeout(self):
        with FakeEnv(sleep=5):
            t = time.time()
            res = scan(Config([os.path.join(EXAMPLES, "SafeVault.sol")], engines=["slither"], mode="local", offline=True,
                              slither_timeout=1))
            self.assertLess(time.time() - t, 4.5)
        self.assertEqual(res["files"][0]["engines"]["slither"]["status"], "timeout")
        self.assertEqual(res["status"], "incomplete")

    def test_mythril_timeout(self):
        old = engines.mythril_hard_timeout
        engines.mythril_hard_timeout = lambda t: 1
        try:
            with FakeEnv(sleep=5):
                res = scan(Config([os.path.join(EXAMPLES, "SafeVault.sol")], engines=["mythril"], mode="local", offline=True))
        finally:
            engines.mythril_hard_timeout = old
        self.assertEqual(res["files"][0]["engines"]["mythril"]["status"], "timeout")

    def test_mythril_that_used_its_whole_limit_is_partial(self):
        """Mythril exits normally when its own limit cuts it short, so 'ok' would be a false claim."""
        with FakeEnv(sleep=1.5):
            res = scan(Config([os.path.join(EXAMPLES, "SafeVault.sol")], engines=["mythril"], mode="local", offline=True,
                              mythril_timeout=1))
        st = res["files"][0]["engines"]["mythril"]
        self.assertEqual(st["status"], "partial")
        self.assertIn("--mythril-timeout", st["detail"])
        self.assertTrue(res["findings"])  # what it did find is kept
        self.assertEqual(res["status"], "incomplete")

    def test_cancel_stops_engines(self):
        cancel = CancelToken()
        out = {}
        with FakeEnv(sleep=20):
            th = threading.Thread(target=lambda: out.update(res=scan(
                Config([EXAMPLES], mode="local", offline=True, jobs=2), cancel=cancel)))
            t = time.time()
            th.start()
            time.sleep(1.0)
            cancel.cancel()
            th.join(15)
        self.assertFalse(th.is_alive())
        self.assertLess(time.time() - t, 10)
        self.assertEqual(out["res"]["status"], "cancelled")

    def test_interrupt_does_not_wait_for_engines(self):
        calls = {"n": 0}

        def progress(ev):
            if ev["type"] == "engine-start":
                calls["n"] += 1
                if calls["n"] == 2:  # the first engine is already running (sleeping 20 s)
                    raise KeyboardInterrupt

        with FakeEnv(sleep=20):
            t = time.time()
            with self.assertRaises(KeyboardInterrupt):
                scan(Config([EXAMPLES], mode="local", offline=True, jobs=2), progress=progress)
            self.assertLess(time.time() - t, 10)

    def test_no_compiler_for_pragma(self):
        with tempfile.TemporaryDirectory() as d, FakeEnv():
            with open(os.path.join(d, "Old.sol"), "w") as f:
                f.write("pragma solidity 0.4.9;\ncontract Old {}\n")
            res = scan(Config([d], mode="local", offline=True))
        st = res["files"][0]["engines"]["slither"]
        self.assertEqual(st["status"], "error")
        self.assertIn("0.4.9", st["detail"])

    def test_source_folder_untouched_and_workspace_removed(self):
        before_tmp = set(glob.glob(os.path.join(tempfile.gettempdir(), "soltriage-*")))
        before_src = sorted(os.listdir(EXAMPLES))
        with FakeEnv():
            scan(Config([EXAMPLES], mode="local", offline=True))
        self.assertEqual(sorted(os.listdir(EXAMPLES)), before_src)
        leftovers = {p for p in glob.glob(os.path.join(tempfile.gettempdir(), "soltriage-*"))
                     if not os.path.basename(p).startswith("soltriage-test-")} - before_tmp
        self.assertEqual(leftovers, set())


class DockerScan(unittest.TestCase):
    def test_docker_path_matches_local(self):
        with FakeEnv():
            local = scan(Config([EXAMPLES], mode="local", offline=True))
        with FakeEnv(local=(), docker=True) as fx:
            dock = scan(Config([EXAMPLES], mode="docker", offline=True))
            calls = fx.docker_calls()
        self.assertEqual(fingerprints(local), fingerprints(dock))
        self.assertEqual(dock["engines"]["slither"]["runner"], "docker")
        runs = [c["run"] for c in calls if "run" in c]
        self.assertEqual(len(runs), 10)  # 5 files x 2 engines
        names = set()
        for args in runs:
            self.assertEqual(args[:2], ["run", "--rm"])
            self.assertEqual(args[args.index("--network") + 1], "none")
            names.add(args[args.index("--name") + 1])
            mounts = [args[i + 1] for i, a in enumerate(args) if a == "--mount"]
            self.assertTrue(any(m.endswith("target=/opt/soltriage-solc,readonly") for m in mounts))
            self.assertTrue(any(m.endswith("target=/src") for m in mounts))
            if "mythril/myth:latest" in args:
                self.assertIn("SOLCX_BINARY_PATH=/opt/soltriage-solc", args)
                self.assertEqual(args[args.index("mythril/myth:latest") + 1], "analyze")
            else:
                self.assertEqual(args[args.index(IMAGES[0]) + 1], "slither")
        self.assertEqual(len(names), 10)  # one container name per run

    def test_missing_images_are_pulled(self):
        with FakeEnv(local=(), docker=True, docker_images=()) as fx:
            res = scan(Config([os.path.join(EXAMPLES, "VulnerableBank.sol")], mode="docker", offline=True))
            pulls = [c["pull"] for c in fx.docker_calls() if "pull" in c]
        self.assertEqual(sorted(pulls), sorted(IMAGES))
        self.assertEqual(res["status"], "complete")

    def test_docker_down(self):
        with FakeEnv(local=(), docker=True, docker_down=True):
            res = scan(Config([EXAMPLES], mode="auto", offline=True))
        for f in res["files"]:
            for eng in ("slither", "mythril"):
                self.assertEqual(f["engines"][eng]["status"], "unavailable")
        self.assertIn("not running", res["engines"]["slither"]["detail"])
        self.assertEqual(res["findings"], [])
        self.assertEqual(res["status"], "incomplete")

    def test_timeout_kills_the_container(self):
        with FakeEnv(local=(), docker=True, sleep=6) as fx:
            res = scan(Config([os.path.join(EXAMPLES, "SafeVault.sol")], engines=["slither"], mode="docker", offline=True,
                              slither_timeout=1))
            calls = fx.docker_calls()
        self.assertEqual(res["files"][0]["engines"]["slither"]["status"], "timeout")
        run_names = [c["run"][c["run"].index("--name") + 1] for c in calls if "run" in c]
        killed = [c["kill"] for c in calls if "kill" in c]
        self.assertEqual(killed, run_names)


class Targets(unittest.TestCase):
    def test_skips_and_errors(self):
        with tempfile.TemporaryDirectory() as d:
            for rel in ("src/A.sol", "src/A.t.sol", "test/T.sol", "node_modules/@oz/B.sol", "lib/forge-std/C.sol", "script/D.s.sol"):
                os.makedirs(os.path.dirname(os.path.join(d, rel)), exist_ok=True)
                open(os.path.join(d, rel), "w").close()
            root, files = collect_targets([d])
            self.assertEqual([os.path.relpath(f, d) for f in files], [os.path.join("src", "A.sol")])
            root, files = collect_targets([d], include_tests=True)
            self.assertEqual(len(files), 4)
            with self.assertRaises(ScanError):
                collect_targets([os.path.join(d, "nope.sol")])
            open(os.path.join(d, "x.txt"), "w").close()
            with self.assertRaises(ScanError):
                collect_targets([os.path.join(d, "x.txt")])


if __name__ == "__main__":
    unittest.main()
