"""Shared test setup: fake engines, a fake Docker CLI and a compiler cache with stand-in solc binaries."""
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
FIXTURES = os.path.join(HERE, "fixtures", "outputs")
EXAMPLES = os.path.join(REPO, "examples", "contracts")
FAKES = os.path.join(HERE, "fakes")
sys.path.insert(0, os.path.join(REPO, "src"))

from soltriage import runner, solc  # noqa: E402


def _no_network(url, *a, **k):
    raise OSError(f"network is disabled in tests ({url})")


solc._fetch = _no_network  # unit tests must never download anything

SYSTEM_PATH = os.pathsep.join(p for p in ("/usr/local/bin", "/usr/bin", "/bin") if os.path.isdir(p))
IMAGES = ("trailofbits/eth-security-toolbox:latest", "mythril/myth:latest")


def write_exec(path, text):
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, 0o755)


class FakeEnv:
    """with FakeEnv(...) as fx: scan(...)  -- engines and Docker are replaced by small replay scripts."""

    def __init__(self, local=("slither", "myth"), docker=False, docker_images=IMAGES, docker_down=False, sleep=None,
                 versions=("0.5.17", "0.8.30", "0.8.39")):
        self.local, self.docker, self.docker_images, self.docker_down = local, docker, docker_images, docker_down
        self.sleep, self.versions = sleep, versions

    def __enter__(self):
        self.tmp = tempfile.mkdtemp(prefix="soltriage-test-")
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.bin)
        fakes = {"slither": "fake_slither.py", "myth": "fake_myth.py"}
        for name in self.local:
            write_exec(os.path.join(self.bin, name), f'#!/bin/sh\nexec "{sys.executable}" "{os.path.join(FAKES, fakes[name])}" "$@"\n')
        self.docker_path = os.path.join(self.bin, "docker")
        if self.docker:
            write_exec(self.docker_path, f'#!/bin/sh\nexec "{sys.executable}" "{os.path.join(FAKES, "fake_docker.py")}" "$@"\n')
        self.home = os.path.join(self.tmp, "home")
        solc_dir = os.path.join(self.home, "solc", "linux-amd64")
        os.makedirs(solc_dir)
        for v in self.versions:
            write_exec(os.path.join(solc_dir, f"solc-v{v}"), f"#!/bin/sh\necho 'fake solc {v}'\n")
        self.log = os.path.join(self.tmp, "docker.log")
        self._env = dict(os.environ)
        os.environ.update({"PATH": self.bin + os.pathsep + SYSTEM_PATH, "SOLTRIAGE_HOME": self.home, "FAKE_FIXTURES": FIXTURES,
                           "FAKE_DOCKER_LOG": self.log, "FAKE_DOCKER_IMAGES": ",".join(self.docker_images)})
        os.environ.pop("FAKE_SLEEP", None)
        os.environ.pop("FAKE_DOCKER_DOWN", None)
        if self.sleep:
            os.environ["FAKE_SLEEP"] = str(self.sleep)
        if self.docker_down:
            os.environ["FAKE_DOCKER_DOWN"] = "1"
        self._docker = runner.DOCKER
        runner.DOCKER = self.docker_path if self.docker else os.path.join(self.bin, "no-docker-here")
        return self

    def docker_calls(self):
        import json
        if not os.path.exists(self.log):
            return []
        with open(self.log) as f:
            return [json.loads(l) for l in f if l.strip()]

    def __exit__(self, *exc):
        runner.DOCKER = self._docker
        os.environ.clear()
        os.environ.update(self._env)
        shutil.rmtree(self.tmp, ignore_errors=True)
        return False


def load(name):
    import json
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as f:
        return json.load(f)
