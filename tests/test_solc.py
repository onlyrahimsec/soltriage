import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from soltriage.solc import CompilerError, CompilerStore  # noqa: E402

BIN = b"\x7fELF fake solc 0.8.30"
ZIPBYTES = io.BytesIO()
with zipfile.ZipFile(ZIPBYTES, "w") as z:
    z.writestr("solc.exe", b"MZ fake")
    z.writestr("soltest.exe", b"MZ test")
ZIPBYTES = ZIPBYTES.getvalue()


def make_list(platform, entries):
    return {"builds": [{"path": f, "version": v, "sha256": "0x" + hashlib.sha256(b).hexdigest()} for v, f, b in entries],
            "releases": {v: f for v, f, _ in entries}, "latestRelease": entries[-1][0]}


class FakeNet:
    def __init__(self, files, fail_primary=False, down=False):
        self.files, self.fail_primary, self.down, self.calls = files, fail_primary, down, []

    def __call__(self, url, limit=0, timeout=0):
        self.calls.append(url)
        if self.down or (self.fail_primary and "binaries.soliditylang.org" in url):
            raise OSError("blocked")
        name = url.rsplit("/", 1)[-1]
        if name not in self.files:
            raise OSError("404")
        return self.files[name]


class CompilerStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.lst = make_list("linux-amd64", [("0.8.30", "solc-linux-amd64-v0.8.30+commit.x", BIN)])
        self.files = {"list.json": json.dumps(self.lst).encode(), "solc-linux-amd64-v0.8.30+commit.x": BIN}

    def tearDown(self):
        self.tmp.cleanup()

    def test_download_verify_and_cache(self):
        net = FakeNet(self.files)
        st = CompilerStore("linux-amd64", root=self.root, fetch=net)
        path = st.ensure("0.8.30")
        with open(path, "rb") as f:
            self.assertEqual(f.read(), BIN)
        self.assertTrue(os.access(path, os.X_OK))
        n = len(net.calls)
        self.assertEqual(st.ensure("0.8.30"), path)
        self.assertEqual(len(net.calls), n)  # no second download
        self.assertEqual(st.installed_versions(), ["0.8.30"])

    def test_mirror_fallback(self):
        net = FakeNet(self.files, fail_primary=True)
        st = CompilerStore("linux-amd64", root=self.root, fetch=net)
        st.ensure("0.8.30")
        self.assertTrue(any("raw.githubusercontent.com" in u for u in net.calls))

    def test_checksum_mismatch_is_refused(self):
        files = dict(self.files)
        files["solc-linux-amd64-v0.8.30+commit.x"] = b"tampered"
        st = CompilerStore("linux-amd64", root=self.root, fetch=FakeNet(files))
        with self.assertRaises(CompilerError) as cm:
            st.ensure("0.8.30")
        self.assertIn("SHA-256", str(cm.exception))
        self.assertFalse(st.is_installed("0.8.30"))

    def test_unknown_version(self):
        st = CompilerStore("linux-amd64", root=self.root, fetch=FakeNet(self.files))
        with self.assertRaises(CompilerError):
            st.ensure("0.8.31")

    def test_offline_uses_only_cache(self):
        CompilerStore("linux-amd64", root=self.root, fetch=FakeNet(self.files)).ensure("0.8.30")
        net = FakeNet(self.files, down=True)
        st = CompilerStore("linux-amd64", root=self.root, offline=True, fetch=net)
        self.assertEqual(st.available_versions(), ["0.8.30"])
        st.ensure("0.8.30")
        with self.assertRaises(CompilerError):
            st.ensure("0.5.17")
        self.assertEqual(net.calls, [])

    def test_network_down_falls_back_to_installed(self):
        st = CompilerStore("linux-amd64", root=self.root, fetch=FakeNet({}, down=True))
        self.assertEqual(st.available_versions(), [])
        self.assertIsNotNone(st.list_error)

    def test_windows_zip_layout_matches_py_solc_x(self):
        lst = make_list("windows-amd64", [("0.4.26", "solc-windows-amd64-v0.4.26+commit.y.zip", ZIPBYTES)])
        files = {"list.json": json.dumps(lst).encode(), "solc-windows-amd64-v0.4.26+commit.y.zip": ZIPBYTES}
        st = CompilerStore("windows-amd64", root=self.root, fetch=FakeNet(files))
        path = st.ensure("0.4.26")
        self.assertTrue(path.endswith(os.path.join("solc-v0.4.26", "solc.exe")))
        self.assertTrue(os.path.isfile(path))
        self.assertEqual(st.installed_versions(), ["0.4.26"])


if __name__ == "__main__":
    unittest.main()
