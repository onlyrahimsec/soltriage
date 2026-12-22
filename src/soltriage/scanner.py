"""Scan orchestration: collect files, pick compilers, run the engines, triage, return one result dict."""
import concurrent.futures as cf
import os
import re
import shutil
import tempfile
import time

from . import __version__
from . import knowledge as K
from .engines import ENGINES, OUT_DIR, EngineRun, detect, ensure_image, run_mythril, run_slither
from .pragma import choose_version, collect_pragmas, vkey
from .runner import CancelToken, docker_status
from .solc import CompilerError, CompilerStore, host_platform, make_readable
from .srcindex import SourceIndex
from .triage import summarize, triage

SKIP_SCAN_DIRS = {"node_modules", "lib", ".git", "out", "cache", "artifacts", "crytic-export", "build", "typechain",
                  "typechain-types", "coverage", ".deps", "__pycache__", OUT_DIR, "forge-cache"}
SKIP_COPY_DIRS = {".git", "out", "cache", "artifacts", "crytic-export", "build", "coverage", "__pycache__",
                  "typechain", "typechain-types", OUT_DIR, "forge-cache", ".venv", "venv"}
TEST_DIRS = {"test", "tests", "script", "scripts"}
MAX_FILES = 400
MAX_COPY_BYTES = 200 * 1024 * 1024
MAX_COPY_FILES = 20000


class ScanError(Exception):
    """Bad input: the scan cannot start."""


class Config:
    def __init__(self, targets, engines=ENGINES, mode="auto", solc=None, remaps=(), mythril_timeout=120, mythril_tx=2,
                 slither_timeout=600, jobs=2, include_tests=False, include_deps=False, offline=False, images=None,
                 docker_platform=None, solc_home=None, stream_pull=False):
        self.targets = list(targets)
        self.engines = [e for e in ENGINES if e in engines]
        self.mode = mode
        self.solc = solc
        self.remaps = list(remaps or [])
        self.mythril_timeout = int(mythril_timeout)
        self.mythril_tx = int(mythril_tx)
        self.slither_timeout = int(slither_timeout)
        self.jobs = max(1, int(jobs))
        self.include_tests = include_tests
        self.include_deps = include_deps
        self.offline = offline
        self.images = dict(images or {})
        self.docker_platform = docker_platform
        self.solc_home = solc_home
        self.stream_pull = stream_pull  # show Docker's pull progress in the terminal

    def to_dict(self):
        return {"engines": self.engines, "mode": self.mode, "solc": self.solc, "remaps": self.remaps,
                "mythril_timeout": self.mythril_timeout, "mythril_tx": self.mythril_tx,
                "slither_timeout": self.slither_timeout, "jobs": self.jobs, "include_tests": self.include_tests,
                "include_deps": self.include_deps, "offline": self.offline}


# ---------------------------------------------------------------- inputs
def _is_test_file(name):
    return name.endswith(".t.sol") or name.endswith(".s.sol")


def collect_targets(targets, include_tests=False):
    """Return (root, [absolute .sol files]). root is the folder the scan copies and reports paths against."""
    if not targets:
        raise ScanError("Give a .sol file or a folder to scan.")
    files, roots = [], []
    for t in targets:
        p = os.path.abspath(t)
        if os.path.isfile(p):
            if not p.endswith(".sol"):
                raise ScanError(f"Not a Solidity file: {t}")
            files.append(p)
            roots.append(os.path.dirname(p))
        elif os.path.isdir(p):
            roots.append(p)
            for dirpath, dirnames, filenames in os.walk(p):
                dirnames[:] = sorted(d for d in dirnames if d not in SKIP_SCAN_DIRS and not d.startswith(".")
                                     and (include_tests or d not in TEST_DIRS))
                for fn in sorted(filenames):
                    if fn.endswith(".sol") and (include_tests or not _is_test_file(fn)):
                        files.append(os.path.join(dirpath, fn))
        else:
            raise ScanError(f"Not found: {t}")
    files = list(dict.fromkeys(files))
    if not files:
        raise ScanError("No .sol files found" + ("" if include_tests else " (test and script files are skipped; use --include-tests)") + ".")
    if len(files) > MAX_FILES:
        raise ScanError(f"{len(files)} Solidity files found; the limit is {MAX_FILES}. Scan a smaller folder.")
    root = os.path.commonpath(roots) if len(roots) > 1 else roots[0]
    return root, files


def build_workspace(root):
    """Copy the Solidity sources under root into a private temp folder. Engines only ever see this copy."""
    ws = tempfile.mkdtemp(prefix="soltriage-")
    total, count = 0, 0
    try:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_COPY_DIRS]
            for fn in filenames:
                if not (fn.endswith(".sol") or fn == "remappings.txt"):
                    continue
                src = os.path.join(dirpath, fn)
                try:
                    size = os.path.getsize(src)
                except OSError:
                    continue
                total += size
                count += 1
                if total > MAX_COPY_BYTES or count > MAX_COPY_FILES:
                    raise ScanError("The folder holds too many Solidity files to copy. Scan a smaller folder.")
                dst = os.path.join(ws, os.path.relpath(src, root))
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copyfile(src, dst)
        os.makedirs(os.path.join(ws, OUT_DIR), exist_ok=True)
        for dirpath, dirnames, filenames in os.walk(ws):  # engines in Docker run as another user
            os.chmod(dirpath, 0o755)
            for fn in filenames:
                os.chmod(os.path.join(dirpath, fn), 0o644)
        os.chmod(os.path.join(ws, OUT_DIR), 0o777)
    except Exception:
        shutil.rmtree(ws, ignore_errors=True)
        raise
    return ws


def auto_remaps(root):
    """remappings.txt plus @scope/ packages found in node_modules."""
    remaps = []
    rt = os.path.join(root, "remappings.txt")
    if os.path.isfile(rt):
        with open(rt, encoding="utf-8", errors="replace") as f:
            remaps += [l.strip() for l in f if "=" in l and not l.strip().startswith("#")]
    nm = os.path.join(root, "node_modules")
    if os.path.isdir(nm):
        for d in sorted(os.listdir(nm)):
            if d.startswith("@") and os.path.isdir(os.path.join(nm, d)):
                prefix = f"{d}/"
                if not any(r.split("=")[0].split(":")[-1] == prefix for r in remaps):
                    remaps.append(f"{prefix}=node_modules/{d}/")
    return remaps


def _report_base(root):
    cwd = os.getcwd()
    try:
        if os.path.commonpath([cwd, root]) == cwd:
            return cwd
    except ValueError:  # different drives on Windows
        pass
    return root


# ---------------------------------------------------------------- scan
def scan(cfg, progress=None, cancel=None):
    """Run a full scan. progress(event_dict) gets live events; cancel is a CancelToken."""
    started = time.time()
    cancel = cancel or CancelToken()
    emit = progress or (lambda e: None)
    log = lambda msg: emit({"type": "log", "msg": msg})

    if not cfg.engines:
        raise ScanError("Turn on at least one engine (slither, mythril).")
    root, files = collect_targets(cfg.targets, cfg.include_tests)
    base = _report_base(root)
    rel_base = lambda p: os.path.relpath(p, base).replace(os.sep, "/")
    remaps = cfg.remaps or auto_remaps(root)
    notes = []

    # engines
    need_docker = cfg.mode in ("auto", "docker")
    docker_ok, docker_detail = docker_status() if need_docker else (False, "Docker mode not selected")
    setups = {e: detect(e, cfg.mode, cfg.images.get(e), docker_ok, docker_detail) for e in cfg.engines}
    for s in setups.values():
        if s.kind == "docker" and s.needs_pull:
            err = ensure_image(s, log, cancel, stream=cfg.stream_pull)
            if err:
                s.kind, s.detail = None, err
    emit({"type": "engines", "engines": {e: s.to_dict() for e, s in setups.items()}})

    # compiler stores: Docker engines use Linux builds, local engines use this computer's builds
    stores = {}
    for s in setups.values():
        if s.kind == "docker":
            stores.setdefault("docker", CompilerStore("linux-amd64", root=cfg.solc_home, offline=cfg.offline))
        elif s.kind == "local":
            try:
                stores.setdefault("local", CompilerStore(host_platform(), root=cfg.solc_home, offline=cfg.offline))
            except CompilerError as e:
                s.kind, s.detail = None, str(e)
    available = None
    for st in stores.values():
        vs = set(st.available_versions())
        available = vs if available is None else available & vs
        if st.list_error and not st.release_list():
            notes.append(f"Compiler list unavailable ({st.platform}): {st.list_error}. Only cached compilers can be used.")
    available = sorted(available or [], key=vkey)

    # per-file compiler choice
    file_rows = []
    for path in files:
        rel = os.path.relpath(path, root)
        pragmas, missing = collect_pragmas(path, root, remaps)
        row = {"path": rel_base(path), "rel": rel, "abs": path, "pragmas": pragmas, "missing_imports": missing,
               "solc": None, "solc_reason": "", "engines": {}, "error": None}
        try:
            if cfg.solc:
                row["solc"], row["solc_reason"] = cfg.solc, "set with --solc"
            elif not stores:
                row["solc_reason"] = "no engine available"
            elif not pragmas:
                pick = [v for v in available if v.startswith("0.8.")] or available
                if pick:
                    row["solc"], row["solc_reason"] = pick[-1], "no pragma in file; newest 0.8 release used"
            else:
                v = choose_version(pragmas, available)
                if v:
                    row["solc"], row["solc_reason"] = v, f"newest release matching {' and '.join(pragmas)}"
                else:
                    row["error"] = (f"no {'cached ' if not any(st.release_list() for st in stores.values()) else ''}"
                                    f"compiler release matches pragma {' and '.join(pragmas)}")
        except ValueError as e:
            row["error"] = f"cannot read pragma: {e}"
        if stores and not row["solc"] and not row["error"]:
            row["error"] = "no compiler available (offline and nothing cached)"
        file_rows.append(row)
    emit({"type": "plan", "root": root, "files": [{"path": r["path"], "solc": r["solc"], "error": r["error"]} for r in file_rows]})

    # make sure compilers are present (download + SHA-256 check)
    solc_paths, solc_errors = {}, {}
    for kind, st in stores.items():
        for v in sorted({r["solc"] for r in file_rows if r["solc"]}, key=vkey):
            if cancel.cancelled:
                break
            try:
                solc_paths[(kind, v)] = st.ensure(v, log)
            except CompilerError as e:
                solc_errors[(kind, v)] = str(e)
        if kind == "docker" and os.path.isdir(st.dir):
            make_readable(st.dir)

    ws = build_workspace(root)
    raw = []
    try:
        tasks = []
        for idx, row in enumerate(file_rows):
            for eng in cfg.engines:
                s = setups[eng]
                if cancel.cancelled:
                    row["engines"][eng] = EngineRun(eng, "cancelled", "stopped by user")
                    continue
                if row["error"]:
                    row["engines"][eng] = EngineRun(eng, "error", row["error"])
                    continue
                if not s.available:
                    row["engines"][eng] = EngineRun(eng, "unavailable", s.detail)
                    continue
                kind = "docker" if s.kind == "docker" else "local"
                key = (kind, row["solc"])
                if key in solc_errors or key not in solc_paths:
                    row["engines"][eng] = EngineRun(eng, "error", solc_errors.get(key, "compiler not available"))
                    continue
                tasks.append((idx, eng, s, kind))
        tasks.sort(key=lambda t: (t[1] != "slither", t[0]))  # quick Slither results first

        def work(t):
            idx, eng, s, kind = t
            row = file_rows[idx]
            st = stores[kind]
            if cancel.cancelled:
                return idx, eng, EngineRun(eng, "cancelled", "stopped by user")
            emit({"type": "engine-start", "file": row["path"], "engine": eng})
            try:
                if eng == "slither":
                    r = run_slither(s, ws, row["rel"], row["solc"], solc_paths[(kind, row["solc"])], st.dir, remaps,
                                    cfg.slither_timeout, f"slither-{idx}.json", cfg.docker_platform, cancel)
                else:
                    r = run_mythril(s, ws, row["rel"], row["solc"], st.dir, remaps, cfg.mythril_timeout, cfg.mythril_tx,
                                    f"mythril-{idx}.json", cfg.docker_platform, cancel)
            except Exception as e:  # never let one file kill the scan
                r = EngineRun(eng, "error", f"internal error: {type(e).__name__}: {e}")
            return idx, eng, r

        pool = cf.ThreadPoolExecutor(max_workers=cfg.jobs)
        try:
            for idx, eng, r in pool.map(work, tasks) if cfg.jobs == 1 else _as_done(pool, work, tasks):
                row = file_rows[idx]
                if r.detail:  # show paths as the user knows them, not the private copy
                    r.detail = re.sub(r"(?<![\w/.])/src/", "", r.detail.replace(ws + os.sep, "").replace(ws, "."))
                row["engines"][eng] = r
                for f in r.findings:
                    f["file"] = _map_path(f["file"], f.get("file_abs"), ws, root, base)
                    raw.append(f)
                emit({"type": "engine-done", "file": row["path"], "engine": eng, "status": r.status,
                      "detail": r.detail, "seconds": r.seconds, "findings": len(r.findings)})
        except BaseException:  # Ctrl+C or a crash: stop running engines and containers first, then wait
            cancel.cancel()
            raise
        finally:
            pool.shutdown(wait=True, cancel_futures=True)
    finally:
        if not os.environ.get("SOLTRIAGE_KEEP_WORKSPACE"):
            shutil.rmtree(ws, ignore_errors=True)

    # triage
    index = {}
    for f in raw:
        if f["file"] not in index:
            src_path = os.path.join(base, f["file"])
            try:
                with open(src_path, encoding="utf-8", errors="replace") as fh:
                    index[f["file"]] = SourceIndex(fh.read())
            except OSError:
                index[f["file"]] = None
    if os.environ.get("SOLTRIAGE_DUMP_RAW"):  # debugging / benchmark aid: every engine alert before triage
        import json
        with open(os.environ["SOLTRIAGE_DUMP_RAW"], "w", encoding="utf-8") as fh:
            json.dump(raw, fh, indent=1)
    findings, stats = triage(raw, index, include_deps=cfg.include_deps)
    for f in findings:
        ix = index.get(f["file"])
        f["snippet"] = ix.snippet(f["lines"] or [f["line"]]) if ix else None

    files_out, incomplete = [], 0
    for row in file_rows:
        engines = {e: row["engines"][e].to_dict() for e in cfg.engines}
        analysed = all(v["status"] == "ok" for v in engines.values())
        incomplete += 0 if analysed else 1
        files_out.append({"path": row["path"], "solc": row["solc"], "solc_reason": row["solc_reason"],
                          "pragmas": row["pragmas"], "missing_imports": row["missing_imports"],
                          "analysed": analysed, "engines": engines,
                          "findings": sum(1 for f in findings if f["file"] == row["path"])})
    status = "cancelled" if cancel.cancelled else ("complete" if incomplete == 0 else "incomplete")
    by_sev = summarize(findings)
    result = {
        "tool": "SolTriage", "version": __version__, "created": time.strftime("%Y-%m-%d %H:%M:%S"),
        "duration": round(time.time() - started, 1), "status": status,
        "target": [os.path.abspath(t) for t in cfg.targets], "root": root, "base": base,
        "settings": dict(cfg.to_dict(), remaps=remaps),
        "engines": {e: dict(setups[e].to_dict(), enabled=True) for e in cfg.engines},
        "files": files_out, "findings": findings,
        "summary": {"files": len(files_out), "analysed": len(files_out) - incomplete, "incomplete": incomplete,
                    "findings": len(findings), "by_severity": by_sev, "confirmed": stats["confirmed"],
                    "raw_alerts": stats["raw_alerts"], "duplicates_removed": stats["duplicates_removed"],
                    "dependency_alerts_hidden": stats["dependency_alerts_hidden"]},
        "notes": notes,
    }
    emit({"type": "done", "status": status})
    return result


def _as_done(pool, fn, tasks):
    futures = [pool.submit(fn, t) for t in tasks]
    for fut in cf.as_completed(futures):
        yield fut.result()


def _map_path(p, p_abs, ws, root, base):
    """Engine path (relative to the workspace, or absolute inside the container) -> path relative to the report base."""
    p = (p or "").replace("\\", "/")
    if p.startswith("/src/"):
        p = p[len("/src/"):]
    elif os.path.isabs(p):
        try:
            if os.path.commonpath([os.path.abspath(p), ws]) == ws:
                p = os.path.relpath(p, ws)
        except ValueError:
            pass
    if p_abs and not p:
        p = p_abs
    if not os.path.isabs(p):
        p = os.path.join(root, p)
    return os.path.relpath(os.path.normpath(p), base).replace(os.sep, "/")


def severity_at_least(findings, level):
    if level in (None, "none"):
        return []
    limit = K.SEV_RANK[level]
    return [f for f in findings if K.SEV_RANK[f["severity"]] <= limit]
