"""Slither and Mythril: find them (local install or Docker), run them on one file, and read their output.

Each run ends in one honest status:
  ok           the engine finished and its output was read (it may have found nothing)
  partial      Mythril used up its execution limit; what it found is kept, but there may be more
  error        the engine ran but failed, usually a compile error; the message is kept
  timeout      the engine was stopped at the time limit; nothing from it is used
  unavailable  the engine is not installed and Docker cannot run it
  skipped      turned off by the user, or not applicable
  cancelled    stopped by the user
Only "ok" counts as analysed. A file is never called clean when an engine did not finish.
"""
import json
import os
import re

from . import knowledge as K
from .runner import container_name, docker_image_present, docker_pull, docker_run_args, run, which

ENGINES = ("slither", "mythril")
DEFAULT_IMAGES = {"slither": "trailofbits/eth-security-toolbox:latest", "mythril": "mythril/myth:latest"}
LOCAL_BINARIES = {"slither": "slither", "mythril": "myth"}
SOLC_MOUNT = "/opt/soltriage-solc"
SRC_MOUNT = "/src"
OUT_DIR = ".soltriage-out"
STATUSES = ("ok", "partial", "error", "timeout", "unavailable", "skipped", "cancelled")


class EngineSetup:
    """How one engine will run in this scan."""

    def __init__(self, name, kind=None, binary=None, image=None, version=None, detail="", needs_pull=False):
        self.name, self.kind, self.binary, self.image = name, kind, binary, image
        self.version, self.detail, self.needs_pull = version, detail, needs_pull

    @property
    def available(self):
        return self.kind in ("local", "docker")

    def describe(self):
        if self.kind == "local":
            return f"local {self.version or ''}".strip()
        if self.kind == "docker":
            return f"docker {self.image}" + (" (will be pulled)" if self.needs_pull else "")
        return f"unavailable: {self.detail}"

    def to_dict(self):
        detail = self.detail or (self.binary if self.kind == "local" else self.describe())
        return {"runner": self.kind or "unavailable", "version": self.version, "image": self.image,
                "binary": self.binary, "detail": detail}


def local_version(name, binary):
    args = [binary, "--version"] if name == "slither" else [binary, "version"]
    r = run(args, timeout=60)
    text = (r.stdout + " " + r.stderr).strip()
    m = re.search(r"v?(\d+\.\d+\.\d+)", text)
    return m.group(1) if m else None


def detect(name, mode, image=None, docker_ok=None, docker_detail=""):
    """Decide how to run `name`. mode: auto (local first, then Docker), local, or docker."""
    image = image or DEFAULT_IMAGES[name]
    binary = which(LOCAL_BINARIES[name]) if mode in ("auto", "local") else None
    if binary:
        return EngineSetup(name, "local", binary=binary, version=local_version(name, binary))
    if mode == "local":
        hint = "pip install slither-analyzer" if name == "slither" else "pip install mythril"
        return EngineSetup(name, detail=f"'{LOCAL_BINARIES[name]}' not found on PATH ({hint}, or use Docker mode)")
    if docker_ok:
        return EngineSetup(name, "docker", image=image, needs_pull=not docker_image_present(image))
    why = docker_detail or "Docker is not running"
    if mode == "auto":
        why = f"not installed locally, and {why[0].lower() + why[1:]}"
    return EngineSetup(name, detail=why)


def ensure_image(setup, log=None, cancel=None, stream=False):
    """Pull the Docker image once if it is missing. Returns an error string or None."""
    if setup.kind != "docker" or not setup.needs_pull:
        return None
    if log:
        log(f"pulling Docker image {setup.image} (one time, several GB, can take a while)")
    r = docker_pull(setup.image, cancel=cancel, stream=stream)
    if r.returncode == 0:
        setup.needs_pull = False
        return None
    msg = (r.stderr.strip().splitlines() or ["pull failed (see the Docker output above)"])[-1]
    return f"could not pull {setup.image}: {msg[:200]}"


# ---------------------------------------------------------------- running
class EngineRun:
    def __init__(self, engine, status, detail="", seconds=0.0, findings=None, command=None):
        self.engine, self.status, self.detail, self.seconds = engine, status, detail, round(seconds, 1)
        self.findings = findings or []
        self.command = command

    def to_dict(self):
        return {"status": self.status, "detail": self.detail, "seconds": self.seconds, "findings": len(self.findings)}


def _posix(rel):
    return rel.replace(os.sep, "/")


def _docker_base(setup, ws, solc_dir, env=None, platform=None):
    name = container_name(setup.name)
    mounts = [(ws, SRC_MOUNT, False), (solc_dir, SOLC_MOUNT, True)]
    return name, docker_run_args(name, setup.image, mounts, SRC_MOUNT, env=env, platform=platform)


def slither_command(setup, ws, rel, version, solc_path, solc_dir, remaps, out_name, platform=None):
    out_rel = f"{OUT_DIR}/{out_name}"
    if setup.kind == "docker":
        name, args = _docker_base(setup, ws, solc_dir, platform=platform)
        args += ["slither", _posix(rel), "--json", f"{SRC_MOUNT}/{out_rel}", "--solc", f"{SOLC_MOUNT}/solc-v{version}",
                 "--disable-color"]
    else:
        name, args = None, [setup.binary, rel, "--json", os.path.join(ws, OUT_DIR, out_name), "--solc", solc_path,
                            "--disable-color"]
    if remaps:
        args += ["--solc-remaps", " ".join(remaps)]
    return args, name, os.path.join(ws, OUT_DIR, out_name)


def mythril_command(setup, ws, rel, version, solc_dir, remaps, settings_name, timeout, tx_count, platform=None):
    tail = ["analyze", _posix(rel) if setup.kind == "docker" else rel, "--solv", version, "-o", "json",
            "--execution-timeout", str(int(timeout)), "-t", str(int(tx_count)), "--no-onchain-data"]
    if remaps:
        settings = os.path.join(ws, OUT_DIR, settings_name)
        with open(settings, "w", encoding="utf-8") as f:
            json.dump({"remappings": list(remaps)}, f)
        tail += ["--solc-json", f"{SRC_MOUNT}/{OUT_DIR}/{settings_name}" if setup.kind == "docker" else settings]
    if setup.kind == "docker":
        name, args = _docker_base(setup, ws, solc_dir, env={"SOLCX_BINARY_PATH": SOLC_MOUNT}, platform=platform)
        return args + tail, name, None
    return [setup.binary] + tail, None, {"SOLCX_BINARY_PATH": solc_dir}


def run_slither(setup, ws, rel, version, solc_path, solc_dir, remaps, timeout, out_name, platform=None, cancel=None):
    args, name, out_path = slither_command(setup, ws, rel, version, solc_path, solc_dir, remaps, out_name, platform)
    r = run(args, timeout=timeout, cwd=ws, container=name, cancel=cancel)
    cmd = " ".join(args)
    if r.cancelled:
        return EngineRun("slither", "cancelled", "stopped by user", r.seconds, command=cmd)
    if r.missing:
        return EngineRun("slither", "unavailable", r.stderr, r.seconds, command=cmd)
    if r.timed_out:
        return EngineRun("slither", "timeout", f"stopped after {timeout}s", r.seconds, command=cmd)
    data = None
    if os.path.isfile(out_path):
        try:
            with open(out_path, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError) as e:
            return EngineRun("slither", "error", f"unreadable JSON output: {e}", r.seconds, command=cmd)
    if not data:
        return EngineRun("slither", "error", explain_failure(r.stderr + "\n" + r.stdout), r.seconds, command=cmd)
    if not data.get("success"):
        return EngineRun("slither", "error", short(str(data.get("error") or "Slither reported failure")), r.seconds, command=cmd)
    return EngineRun("slither", "ok", "", r.seconds, parse_slither(data, rel), command=cmd)


def mythril_hard_timeout(exec_timeout):
    """Mythril can overrun its own execution limit (solver calls, compilation), so the process limit is wider."""
    return int(exec_timeout) * 2 + 180


def run_mythril(setup, ws, rel, version, solc_dir, remaps, exec_timeout, tx_count, settings_name, platform=None, cancel=None):
    args, name, env = mythril_command(setup, ws, rel, version, solc_dir, remaps, settings_name, exec_timeout, tx_count, platform)
    hard = mythril_hard_timeout(exec_timeout)
    r = run(args, timeout=hard, cwd=ws, env=env, container=name, cancel=cancel)
    cmd = " ".join(args)
    if r.cancelled:
        return EngineRun("mythril", "cancelled", "stopped by user", r.seconds, command=cmd)
    if r.missing:
        return EngineRun("mythril", "unavailable", r.stderr, r.seconds, command=cmd)
    if r.timed_out:
        return EngineRun("mythril", "timeout", f"stopped after {hard}s (execution limit {exec_timeout}s)", r.seconds, command=cmd)
    data = _json_from_text(r.stdout)
    if data is None:
        return EngineRun("mythril", "error", explain_failure(r.stderr + "\n" + r.stdout), r.seconds, command=cmd)
    if not data.get("success", False) or data.get("error"):
        return EngineRun("mythril", "error", explain_failure(str(data.get("error") or "Mythril reported failure")), r.seconds, command=cmd)
    # Mythril does not say when --execution-timeout cuts the analysis short: it just prints what it has so far.
    # A run that lasted that long is therefore never reported as finished.
    if exec_timeout and r.seconds >= exec_timeout:
        return EngineRun("mythril", "partial", f"used its whole {exec_timeout}s limit, so there may be more to find "
                         "(raise --mythril-timeout)", r.seconds, parse_mythril(data, rel), command=cmd)
    return EngineRun("mythril", "ok", "", r.seconds, parse_mythril(data, rel), command=cmd)


def _json_from_text(text):
    text = (text or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        pass
    for line in reversed(text.splitlines()):  # tolerate log lines before the JSON
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                return json.loads(line)
            except ValueError:
                continue
    return None


def short(text, limit=600):
    text = re.sub(r"\x1b\[[0-9;]*m", "", text or "").strip()
    return text if len(text) <= limit else text[:limit].rstrip() + " ..."


def _compiler_message(msg):
    """First line of a solc error plus its location, then the code frame: 'Error: X. (File.sol:11:9)\n  --> ...'."""
    lines = msg.strip().splitlines()
    loc = next((re.sub(r"^\s*-->\s*", "", l).rstrip(":") for l in lines if l.strip().startswith("-->")), "")
    head = lines[0].strip() if lines else msg
    if loc:
        head += f" ({os.path.basename(loc.split(':')[0])}:{':'.join(loc.split(':')[1:])})"
    return short(head + ("\n" + "\n".join(lines[1:]) if len(lines) > 1 else ""), 500)


def explain_failure(text):
    """Pull the useful line out of a traceback or compiler dump."""
    text = re.sub(r"\x1b\[[0-9;]*m", "", text or "")
    found = re.findall(r"InvalidCompilation: Invalid solc compilation\s*(.*?)(?:\n\s*\n|$)", text, re.S)
    if found:  # the exception line, not the source line the traceback prints
        return "compile error: " + _compiler_message(found[-1])
    if "Solc experienced a fatal error" in text or "Solidity compilation failed" in text:
        m = re.search(r"(\w*Error: .*?)(?:\n\s*\n|$)", text, re.S)
        if m:
            return "compile error: " + _compiler_message(m.group(1))
    for pat in (r"((?:Parser|Declaration|Type|Syntax)Error:.*?)(?:\n\s*\n|$)", r"(Error: .*?)(?:\n\s*\n|$)",
                r"(CriticalError: .*)", r"(FileNotFoundError: .*)", r"(No such file or directory.*)",
                r"(Unable to find image .*)", r"(docker: .*)"):
        m = re.search(pat, text, re.S)
        if m:
            return short(m.group(1), 500)
    if "Traceback (most recent call last)" in text:  # the engine itself crashed: name the exception and where
        exc = [l.strip() for l in text.splitlines() if re.match(r"^[A-Za-z_][\w.]*(Error|Exception|NotConstant|Exit)\b", l.strip())]
        where = re.findall(r'File "([^"]+)", line (\d+)', text)
        loc = f" in {os.path.basename(where[-1][0])} line {where[-1][1]}" if where else ""
        name = exc[-1] if exc else "an exception"
        return short(f"engine crashed (internal error, not a problem in your file): {name}{loc}", 500)
    lines = [l for l in text.strip().splitlines() if sum(ch.isalnum() for ch in l) >= 3]
    return short(lines[-1], 500) if lines else "the engine exited without output"


# ---------------------------------------------------------------- parsing
def _tsf(el):
    return el.get("type_specific_fields") or {}


def _owner(el):
    """(contract, function, signature) for a Slither element."""
    t = el.get("type")
    tsf = _tsf(el)
    parent = tsf.get("parent") or {}
    if t == "function":
        return (parent.get("name") if parent.get("type") == "contract" else None), el.get("name"), tsf.get("signature")
    if t == "node":
        fn = parent if parent.get("type") == "function" else {}
        c = (_tsf(fn).get("parent") or {}) if fn else {}
        return c.get("name"), fn.get("name"), _tsf(fn).get("signature")
    if t == "contract":
        return el.get("name"), None, None
    if parent.get("type") == "contract":
        return parent.get("name"), None, None
    if parent.get("type") == "function":
        c = _tsf(parent).get("parent") or {}
        return c.get("name"), parent.get("name"), _tsf(parent).get("signature")
    return None, None, None


def parse_slither(data, default_file=""):
    """Slither JSON -> alerts. Alerts without a code location (e.g. 'outdated compiler') are pinned to the scanned file."""
    out = []
    for d in (data.get("results") or {}).get("detectors") or []:
        els = d.get("elements") or []
        first = els[0] if els else {}
        sm = first.get("source_mapping") or {"filename_relative": default_file}
        contract, function, signature = None, None, None
        for el in els:
            contract, function, signature = _owner(el)
            if function or contract:
                break
        point_lines = sorted({l for el in els if el.get("type") not in ("function", "contract")
                              for l in ((el.get("source_mapping") or {}).get("lines") or [])})
        span = sm.get("lines") or []
        if not point_lines:  # function-level alert: the whole function; contract-level: its first line
            point_lines = span[:1] if first.get("type") == "contract" else span
        check = d.get("check", "")
        out.append({
            "engine": "slither", "rule": check, "rule_title": K.slither_title(check), "url": K.slither_url(check),
            "category": K.slither_category(check), "severity": K.norm_severity(d.get("impact")),
            "engine_severity": d.get("impact"), "confidence": K.norm_confidence(d.get("confidence")),
            "file": sm.get("filename_relative") or sm.get("filename_short") or sm.get("filename_absolute") or "",
            "file_abs": sm.get("filename_absolute"), "lines": point_lines, "span": [span[0], span[-1]] if span else None,
            "contract": contract, "function": function, "signature": signature,
            "message": short(d.get("description", ""), 2000), "id": d.get("id"),
            "is_dependency": bool(sm.get("is_dependency")),
        })
    return out


def parse_mythril(data, default_file=""):
    """Mythril JSON -> alerts. Locations inside compiler-generated code (#utility.yul) are moved to the scanned file,
    without a line, so the function name can still place them."""
    out = []
    for i in data.get("issues") or []:
        swc = str(i.get("swc-id") or i.get("swcID") or "").replace("SWC-", "")
        title = i.get("title") or ""
        desc = (i.get("description") or "").strip()
        head, _, tail = desc.partition("\n")
        fn = i.get("function") or ""
        steps = ((i.get("tx_sequence") or {}).get("steps") or [])[1:]  # step 0 deploys the contract
        out.append({
            "engine": "mythril", "rule": f"SWC-{swc}" if swc else title, "rule_title": title,
            "url": K.SWC_URL.format(f"SWC-{swc}") if swc else None, "category": K.mythril_category(swc, title),
            "severity": K.norm_severity(i.get("severity")), "engine_severity": i.get("severity"), "confidence": "medium",
            "file": i.get("filename") or default_file, "file_abs": None, "lines": [int(i["lineno"])] if i.get("lineno") else [],
            "span": None, "contract": i.get("contract"), "function": fn.split("(")[0] if fn else None, "signature": fn or None,
            "message": short(head + ("\n" + tail.strip() if tail.strip() else ""), 2000), "code": i.get("code"),
            "tx_sequence": [s.get("name") or (s.get("input") or "")[:10] for s in steps][:6],
            "id": f"{swc}:{i.get('address')}", "is_dependency": False,
        })
        if out[-1]["file"].startswith("#") and default_file:  # e.g. #utility.yul
            out[-1].update(file=default_file, lines=[], code=None,
                           message=out[-1]["message"] + "\n(Mythril located this in compiler-generated code.)")
    return out
