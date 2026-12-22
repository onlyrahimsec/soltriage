"""Solidity compiler store: downloads official solc builds, checks their SHA-256, and keeps them in a local cache.

Layout matches py-solc-x (the library Mythril uses), so the same folder serves both engines:
    <home>/solc/<platform>/solc-v0.8.30            (Linux, macOS)
    <home>/solc/<platform>/solc-v0.8.30/solc.exe   (Windows)
Docker engines always use the linux-amd64 folder, mounted read-only into the container.
"""
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import time
import urllib.request
import zipfile

from .pragma import vkey

LIST_URLS = ("https://binaries.soliditylang.org/{platform}/list.json",
             "https://raw.githubusercontent.com/ethereum/solc-bin/gh-pages/{platform}/list.json")
BIN_URLS = ("https://binaries.soliditylang.org/{platform}/{file}",
            "https://raw.githubusercontent.com/ethereum/solc-bin/gh-pages/{platform}/{file}")
LIST_MAX_AGE = 24 * 3600
MAX_DOWNLOAD = 150 * 1024 * 1024
USER_AGENT = "soltriage (+https://github.com/onlyrahimsec/soltriage)"


class CompilerError(Exception):
    pass


def home():
    return os.environ.get("SOLTRIAGE_HOME") or os.path.join(os.path.expanduser("~"), ".soltriage")


def host_platform():
    if sys.platform.startswith("linux"):
        return "linux-amd64"
    if sys.platform == "darwin":
        return "macosx-amd64"
    if sys.platform in ("win32", "cygwin"):
        return "windows-amd64"
    raise CompilerError(f"No official solc builds for this system ({sys.platform}). Use Docker mode or --solc-path.")


def _fetch(url, limit=MAX_DOWNLOAD, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # nosec - fixed https URLs above
        buf = io.BytesIO()
        while True:
            chunk = r.read(1 << 16)
            if not chunk:
                break
            buf.write(chunk)
            if buf.tell() > limit:
                raise CompilerError(f"download larger than expected: {url}")
        return buf.getvalue()


class CompilerStore:
    def __init__(self, platform, root=None, offline=False, fetch=None):
        self.platform = platform
        self.dir = os.path.join(root or os.path.join(home(), "solc"), platform)
        self.offline = offline
        self._fetch = fetch if fetch is not None else _fetch
        self._list = None
        self.list_error = None

    # ---------- release list ----------
    def _list_path(self):
        return os.path.join(self.dir, "list.json")

    def release_list(self):
        """The official list.json (cached for a day). None when it cannot be read and nothing is cached."""
        if self._list is not None:
            return self._list
        path = self._list_path()
        cached = None
        if os.path.isfile(path):
            try:
                with open(path, encoding="utf-8") as f:
                    cached = json.load(f)
                if self.offline or time.time() - os.path.getmtime(path) < LIST_MAX_AGE:
                    self._list = cached
                    return cached
            except (OSError, ValueError):
                cached = None
        if not self.offline:
            errors = []
            for url in LIST_URLS:
                try:
                    data = json.loads(self._fetch(url.format(platform=self.platform), limit=20 * 1024 * 1024))
                    if not isinstance(data.get("releases"), dict):
                        raise ValueError("unexpected list.json format")
                    os.makedirs(self.dir, exist_ok=True)
                    tmp = path + ".tmp"
                    with open(tmp, "w", encoding="utf-8") as f:
                        json.dump(data, f)
                    os.replace(tmp, path)
                    self._list = data
                    return data
                except Exception as e:  # network errors, bad JSON: try the mirror, then fall back to the cache
                    errors.append(f"{url.split('/')[2]}: {type(e).__name__}: {e}")
            self.list_error = "; ".join(errors)
        else:
            self.list_error = "offline mode"
        self._list = cached
        return cached

    def installed_versions(self):
        if not os.path.isdir(self.dir):
            return []
        out = []
        for name in os.listdir(self.dir):
            if name.startswith("solc-v") and not name.endswith(".tmp") and os.path.exists(self.path(name[6:])):
                try:
                    vkey(name[6:])
                    out.append(name[6:])
                except ValueError:
                    pass
        return sorted(out, key=vkey)

    def available_versions(self):
        """Versions we can use: every official release when the list is readable, otherwise only what is installed."""
        lst = self.release_list()
        if lst:
            return sorted(lst["releases"].keys(), key=vkey)
        return self.installed_versions()

    # ---------- binaries ----------
    def path(self, version):
        base = os.path.join(self.dir, f"solc-v{version}")
        return os.path.join(base, "solc.exe") if self.platform.startswith("windows") else base

    def is_installed(self, version):
        return os.path.isfile(self.path(version))

    def ensure(self, version, log=None):
        """Return the path of solc `version`, downloading and verifying it first if needed."""
        if self.is_installed(version):
            return self.path(version)
        if self.offline:
            raise CompilerError(f"solc {version} is not in the cache and offline mode is on. "
                                f"Run 'soltriage setup --solc {version}' once while online.")
        lst = self.release_list()
        if not lst:
            raise CompilerError(f"Cannot download solc {version}: the official release list is unreachable ({self.list_error}).")
        fname = lst["releases"].get(version)
        if not fname:
            raise CompilerError(f"solc {version} has no official {self.platform} build.")
        build = next((b for b in lst.get("builds", []) if b.get("path") == fname), {})
        want = (build.get("sha256") or "").lower().replace("0x", "")
        if log:
            log(f"downloading solc {version} ({self.platform})")
        data, errors = None, []
        for url in BIN_URLS:
            try:
                data = self._fetch(url.format(platform=self.platform, file=fname))
                break
            except Exception as e:
                errors.append(f"{url.split('/')[2]}: {type(e).__name__}: {e}")
        if data is None:
            raise CompilerError(f"Download of solc {version} failed: " + "; ".join(errors))
        got = hashlib.sha256(data).hexdigest()
        if not want:
            raise CompilerError(f"solc {version}: the release list has no SHA-256 to check the download against.")
        if got != want:
            raise CompilerError(f"solc {version}: SHA-256 mismatch (expected {want[:16]}..., got {got[:16]}...). Not installed.")
        os.makedirs(self.dir, exist_ok=True)
        target = os.path.join(self.dir, f"solc-v{version}")
        if fname.endswith(".zip"):  # old Windows builds ship as a zip with solc.exe inside
            tmpdir = tempfile.mkdtemp(prefix=f"solc-v{version}-", dir=self.dir)
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as z:
                    for member in z.infolist():
                        name = os.path.basename(member.filename)
                        if not name or member.is_dir():
                            continue
                        with open(os.path.join(tmpdir, name), "wb") as out:
                            out.write(z.read(member))
                if not os.path.isfile(os.path.join(tmpdir, "solc.exe")):
                    raise CompilerError(f"solc {version}: zip has no solc.exe")
                if os.path.isdir(target):
                    shutil.rmtree(target)
                os.replace(tmpdir, target)
            finally:
                if os.path.isdir(tmpdir):
                    shutil.rmtree(tmpdir, ignore_errors=True)
        else:
            dest = self.path(version)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            tmp = dest + ".tmp"
            with open(tmp, "wb") as f:
                f.write(data)
            os.chmod(tmp, 0o755)
            os.replace(tmp, dest)
        return self.path(version)


def make_readable(path):
    """Engines in Docker run as a non-root user; make sure they can read and run the cache."""
    try:
        os.chmod(path, 0o755)
        for name in os.listdir(path):
            p = os.path.join(path, name)
            if os.path.isfile(p) and name.startswith("solc-v"):
                os.chmod(p, 0o755)
    except OSError:
        pass
