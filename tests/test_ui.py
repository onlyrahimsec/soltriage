"""Local web UI: access checks, upload handling and a full scan job."""
import json
import os
import threading
import time
import unittest
import urllib.error
import urllib.request

from helpers import EXAMPLES, FakeEnv

from soltriage.ui import make_server, safe_relpath


def call(state, path, body=None, token=True, host=None, origin=None, ctype="application/json"):
    url = f"http://127.0.0.1:{state.port}{path}"
    headers = {}
    if token:
        if body is None:
            url += ("&" if "?" in url else "?") + "t=" + state.token
        else:
            headers["X-SolTriage-Token"] = state.token
    if host:
        headers["Host"] = host
    if origin:
        headers["Origin"] = origin
    data = None
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        headers["Content-Type"] = ctype
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if body is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read().decode(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), dict(e.headers)


class UiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv, cls.state = make_server(0)
        cls.th = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.th.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def test_access_checks(self):
        self.assertEqual(call(self.state, "/", token=False)[0], 403)
        self.assertEqual(call(self.state, "/", host="evil.example:80")[0], 403)
        code, page, headers = call(self.state, "/")
        self.assertEqual(code, 200)
        self.assertIn("script-src 'nonce-", headers["Content-Security-Policy"])
        self.assertNotIn("http://", page.split("<script")[0].split("</style>")[-1])
        self.assertEqual(call(self.state, "/api/scan", {"source": "path"}, origin="http://evil.example")[0], 403)
        self.assertEqual(call(self.state, "/api/scan", b"a=b", ctype="application/x-www-form-urlencoded")[0], 415)
        self.assertEqual(call(self.state, "/api/scan", {"source": "path", "path": "/no/such/dir", "engines": ["slither"]})[0], 400)
        self.assertEqual(call(self.state, "/api/job?id=nope")[0], 404)

    def test_upload_names(self):
        self.assertEqual(safe_relpath("proj/contracts/A.sol"), os.path.join("proj", "contracts", "A.sol"))
        for bad in ("../x.sol", "a/../../x.sol", "C:/x.sol", "x.txt", "proj/.git/x.sol", "a\x00.sol"):
            self.assertIsNone(safe_relpath(bad), bad)
        self.assertEqual(safe_relpath("/etc/x.sol"), os.path.join("etc", "x.sol"))  # stays inside the upload folder

    def test_upload_scan_job(self):
        files = []
        for name in ("VulnerableBank.sol", "BrokenVault.sol"):
            with open(os.path.join(EXAMPLES, name), encoding="utf-8") as f:
                files.append({"name": f"myproject/{name}", "data": f.read()})
        files.append({"name": "../../escape.sol", "data": "pragma solidity ^0.8.0;"})
        with FakeEnv():
            code, body, _ = call(self.state, "/api/scan", {"source": "upload", "files": files, "engines": ["slither", "mythril"],
                                                           "mode": "local", "mythril_timeout": 30, "jobs": 2})
            self.assertEqual(code, 200, body)
            job = json.loads(body)["job"]
            for _ in range(120):
                code, body, _ = call(self.state, f"/api/job?id={job}")
                view = json.loads(body)
                if view["status"] != "running":
                    break
                time.sleep(0.25)
        self.assertEqual(view["status"], "done", view)
        self.assertEqual(sorted(view["files"]), ["BrokenVault.sol", "VulnerableBank.sol"])
        self.assertEqual(view["summary"]["status"], "incomplete")
        code, page, headers = call(self.state, f"/report?id={job}")
        self.assertEqual(code, 200)
        self.assertIn("SolTriage", page)
        self.assertNotIn("soltriage-upload-", page)  # private temp path never shown
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
        code, sarif, headers = call(self.state, f"/download/sarif?id={job}")
        self.assertEqual(code, 200)
        self.assertIn("attachment", headers["Content-Disposition"])
        self.assertEqual(json.loads(sarif)["version"], "2.1.0")


if __name__ == "__main__":
    unittest.main()
