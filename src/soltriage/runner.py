"""Run engine processes safely: argument lists only (never a shell), hard timeouts, and Docker containers that are
killed by name when they run too long (killing the docker client alone would leave the container running)."""
import os
import shutil
import subprocess
import threading
import time
import uuid

DOCKER = os.environ.get("SOLTRIAGE_DOCKER", "docker")


class ProcResult:
    def __init__(self, returncode=None, stdout="", stderr="", timed_out=False, missing=False, cancelled=False, seconds=0.0):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr
        self.timed_out, self.missing, self.cancelled, self.seconds = timed_out, missing, cancelled, seconds


class CancelToken:
    """Shared flag so the UI or Ctrl+C can stop running engines."""

    def __init__(self):
        self._ev = threading.Event()
        self._procs = set()
        self._lock = threading.Lock()

    def cancel(self):
        self._ev.set()
        with self._lock:
            procs = list(self._procs)
        for proc, container in procs:
            _stop(proc, container)

    @property
    def cancelled(self):
        return self._ev.is_set()

    def _add(self, item):
        with self._lock:
            self._procs.add(item)

    def _remove(self, item):
        with self._lock:
            self._procs.discard(item)


def _stop(proc, container):
    if container:
        try:
            subprocess.run([DOCKER, "kill", container], capture_output=True, timeout=30)
        except (OSError, subprocess.SubprocessError):
            pass
    try:
        proc.kill()
    except OSError:
        pass


def run(args, timeout, cwd=None, env=None, container=None, cancel=None):
    """Run a command and capture its output. Never raises for engine failures; the result says what happened."""
    start = time.time()
    if cancel is not None and cancel.cancelled:
        return ProcResult(cancelled=True)
    full_env = None
    if env:
        full_env = dict(os.environ)
        full_env.update(env)
    kwargs = {}
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.Popen(args, cwd=cwd, env=full_env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, **kwargs)
    except FileNotFoundError:
        return ProcResult(missing=True, stderr=f"{args[0]}: not found")
    except OSError as e:
        return ProcResult(returncode=-1, stderr=f"{args[0]}: {e}")
    item = (proc, container)
    if cancel is not None:
        cancel._add(item)
        if cancel.cancelled:  # cancelled between the check above and registering: stop it now
            _stop(proc, container)
    timed_out = False
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _stop(proc, container)
        try:
            out, err = proc.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            out, err = b"", b""
    finally:
        if cancel is not None:
            cancel._remove(item)
    dec = lambda b: (b or b"").decode("utf-8", errors="replace")
    return ProcResult(proc.returncode, dec(out), dec(err), timed_out=timed_out,
                      cancelled=bool(cancel is not None and cancel.cancelled), seconds=time.time() - start)


def which(name):
    return shutil.which(name)


def container_name(engine):
    return f"soltriage-{engine}-{uuid.uuid4().hex[:12]}"


# ---------------- Docker ----------------
def docker_status():
    """(ok, detail). ok is True only when the CLI is installed and the daemon answers."""
    if not which(DOCKER):
        return False, "Docker is not installed"
    r = run([DOCKER, "version", "--format", "{{.Server.Version}}"], timeout=20)
    if r.missing:
        return False, "Docker is not installed"
    if r.timed_out:
        return False, "Docker did not answer (is Docker Desktop starting?)"
    if r.returncode != 0 or not r.stdout.strip():
        msg = (r.stderr.strip().splitlines() or ["daemon not reachable"])[-1]
        if any(k in msg.lower() for k in ("daemon", "docker.sock", "pipe", "connect", "docker_engine")):
            return False, "Docker is installed but not running (start Docker Desktop or the docker service)"
        return False, "Docker is installed but not ready: " + msg[:160]
    return True, "Docker " + r.stdout.strip()


def docker_image_present(image):
    r = run([DOCKER, "image", "inspect", "--format", "{{.Id}}", image], timeout=30)
    return r.returncode == 0 and bool(r.stdout.strip())


def docker_pull(image, timeout=7200, cancel=None, stream=False):
    """Pull an image. stream=True shows Docker's own progress in the terminal (first pulls are several GB)."""
    if not stream:
        return run([DOCKER, "pull", image], timeout=timeout, cancel=cancel)
    start = time.time()
    try:
        rc = subprocess.run([DOCKER, "pull", image], timeout=timeout).returncode
        return ProcResult(rc, seconds=time.time() - start)
    except subprocess.TimeoutExpired:
        return ProcResult(None, timed_out=True, stderr="pull timed out", seconds=time.time() - start)
    except FileNotFoundError:
        return ProcResult(missing=True, stderr="docker: not found")


def docker_run_args(name, image, mounts, workdir, env=None, platform=None, network="none"):
    """Arguments for `docker run`. mounts: list of (host_path, container_path, read_only)."""
    args = [DOCKER, "run", "--rm", "--name", name, "--network", network]
    if platform:
        args += ["--platform", platform]
    for host, target, ro in mounts:
        source = f"source={os.path.abspath(host)}"
        if "," in source or '"' in source:  # --mount is CSV: quote the field so commas in paths survive
            source = '"' + source.replace('"', '""') + '"'
        args += ["--mount", f"type=bind,{source},target={target}" + (",readonly" if ro else "")]
    args += ["-w", workdir]
    for k, v in (env or {}).items():
        args += ["-e", f"{k}={v}"]
    args.append(image)
    return args
