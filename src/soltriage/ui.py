"""Local web UI. Listens on 127.0.0.1 only and requires a random per-run token.

Protections: loopback only; Host header must be 127.0.0.1/localhost with our port (blocks DNS rebinding); every call
needs the secret token (so other websites cannot drive it); Origin must match when sent; strict CSP with a nonce;
uploads are written to a private temp folder with sanitised names and deleted after the scan.
"""
import json
import os
import re
import secrets
import shutil
import sys
import tempfile
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from . import __version__
from .brand import BRAND_CSS_VARS, FOOTER_HTML, font_css, logo_img, logo_uri
from .engines import ENGINES, detect, ensure_image
from .report import render_html, render_markdown, to_json
from .runner import CancelToken, docker_status
from .sarif import to_sarif
from .scanner import Config, ScanError, scan
from .solc import CompilerError, CompilerStore, host_platform

MAX_BODY = 25 * 1024 * 1024
MAX_UPLOAD_FILES = 3000
_BAD_PART = re.compile(r'[<>:"|?*\x00-\x1f]')
MAX_JOBS_KEPT = 8


def safe_relpath(name):
    """Upload names come from the browser: keep only plain relative paths to .sol files or remappings.txt."""
    name = (name or "").replace("\\", "/").strip("/")
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." or _BAD_PART.search(p) or p != p.strip(" .") for p in parts):
        return None
    if not (parts[-1].endswith(".sol") or parts[-1] == "remappings.txt"):
        return None
    if any(p == ".git" for p in parts):
        return None
    return os.path.join(*parts)


class Job:
    def __init__(self, kind):
        self.id = secrets.token_hex(8)
        self.kind = kind
        self.status = "running"
        self.events = []
        self.files = {}
        self.result = None
        self.reports = {}
        self.error = None
        self.cancel = CancelToken()
        self.started = time.time()
        self.lock = threading.Lock()

    def add(self, text):
        with self.lock:
            self.events.append(time.strftime("%H:%M:%S ") + text)
            if len(self.events) > 2000:
                self.events = self.events[-1500:]


class UIState:
    def __init__(self, port):
        self.port = port
        self.token = secrets.token_urlsafe(24)
        self.jobs = {}
        self.current = None
        self.lock = threading.Lock()
        self._engines_cache = (0, None)

    def _keep(self, job):
        """Register a job and forget the oldest finished ones (reports live in memory)."""
        self.jobs[job.id] = job
        self.current = job
        for old_id in list(self.jobs)[:-MAX_JOBS_KEPT]:
            if self.jobs[old_id].status != "running":
                del self.jobs[old_id]

    def host_ok(self, host):
        return host in (f"127.0.0.1:{self.port}", f"localhost:{self.port}")

    def busy(self):
        return self.current is not None and self.current.status == "running"

    # ---------------- engines
    def engines(self, refresh=False):
        ts, data = self._engines_cache
        if data and not refresh and time.time() - ts < 30:
            return data
        ok, detail = docker_status()
        out = {"docker": {"ok": ok, "detail": detail}, "engines": {}, "solc": {}}
        for name in ENGINES:
            s = detect(name, "auto", None, ok, detail)
            out["engines"][name] = {"runner": s.kind or "unavailable", "describe": s.describe(), "needs_pull": s.needs_pull,
                                    "version": s.version, "image": s.image}
        for label, plat in (("docker", "linux-amd64"), ("local", None)):
            try:
                st = CompilerStore(plat or host_platform())
                out["solc"][label] = len(st.installed_versions())
            except CompilerError:
                out["solc"][label] = 0
        self._engines_cache = (time.time(), out)
        return out

    # ---------------- jobs
    def start_scan(self, data):
        src = data.get("source")
        engines = [e for e in (data.get("engines") or []) if e in ENGINES]
        if not engines:
            raise ValueError("Pick at least one engine.")
        mode = data.get("mode") if data.get("mode") in ("auto", "docker", "local") else "auto"
        solc = (data.get("solc") or "").strip().lstrip("v")
        if solc and not re.match(r"^\d+\.\d+\.\d+$", solc):
            raise ValueError("Compiler version must look like 0.8.30, or stay empty.")
        try:
            mt = min(3600, max(10, int(data.get("mythril_timeout") or 120)))
            tx = min(3, max(1, int(data.get("mythril_tx") or 2)))
            jobs = min(8, max(1, int(data.get("jobs") or 2)))
        except (TypeError, ValueError):
            raise ValueError("Time limit, depth and parallel jobs must be numbers.")
        upload_dir = None
        if src == "path":
            path = os.path.expanduser((data.get("path") or "").strip().strip('"'))
            if not path or not os.path.exists(path):
                raise ValueError("That path does not exist on this computer.")
            targets = [path]
        elif src == "upload":
            files = data.get("files") or []
            if not files:
                raise ValueError("Choose at least one .sol file.")
            if len(files) > MAX_UPLOAD_FILES:
                raise ValueError(f"Too many files (limit {MAX_UPLOAD_FILES}).")
            upload_dir = tempfile.mkdtemp(prefix="soltriage-upload-")
            written = 0
            for f in files:
                rel = safe_relpath(f.get("name"))
                if rel is None or not isinstance(f.get("data"), str):
                    continue
                dest = os.path.join(upload_dir, rel)
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                with open(dest, "w", encoding="utf-8", newline="") as fh:
                    fh.write(f["data"])
                written += 1
            if not written:
                shutil.rmtree(upload_dir, ignore_errors=True)
                raise ValueError("No usable .sol files in the upload.")
            # a folder upload arrives as <folder>/...; scan inside it so paths read naturally
            entries = [e for e in os.listdir(upload_dir)]
            root = os.path.join(upload_dir, entries[0]) if len(entries) == 1 and os.path.isdir(os.path.join(upload_dir, entries[0])) else upload_dir
            targets = [root]
        else:
            raise ValueError("Choose files to upload or enter a folder path.")
        cfg = Config(targets, engines=engines, mode=mode, solc=solc or None, mythril_timeout=mt, mythril_tx=tx, jobs=jobs,
                     include_tests=bool(data.get("include_tests")))
        job = Job("scan")
        with self.lock:
            if self.busy():
                if upload_dir:
                    shutil.rmtree(upload_dir, ignore_errors=True)
                raise RuntimeError("A scan is already running.")
            self._keep(job)
        threading.Thread(target=self._run_scan, args=(job, cfg, upload_dir), daemon=True).start()
        return job

    def _run_scan(self, job, cfg, upload_dir):
        def progress(ev):
            t = ev["type"]
            if t == "log":
                job.add(ev["msg"])
            elif t == "engines":
                for n, v in ev["engines"].items():
                    job.add(f"{n}: {v['runner']} {v.get('version') or v.get('image') or ''} {('- ' + v['detail']) if v['runner'] == 'unavailable' else ''}".strip())
            elif t == "plan":
                with job.lock:
                    for f in ev["files"]:
                        job.files[f["path"]] = {"solc": f["solc"], "error": f["error"], "engines": {e: "queued" for e in cfg.engines}}
                job.add(f"{len(ev['files'])} file(s) to scan")
            elif t == "engine-start":
                with job.lock:
                    job.files.setdefault(ev["file"], {"engines": {}})["engines"][ev["engine"]] = "running"
            elif t == "engine-done":
                with job.lock:
                    job.files.setdefault(ev["file"], {"engines": {}})["engines"][ev["engine"]] = ev["status"]
                job.add(f"{ev['engine']} {ev['status']} {ev['file']} ({ev['findings']} alerts, {ev['seconds']}s)"
                        + (f": {ev['detail'].splitlines()[0][:160]}" if ev["status"] != "ok" and ev.get("detail") else ""))
        try:
            res = scan(cfg, progress=progress, cancel=job.cancel)
            if upload_dir:  # do not show the private temp path
                res["target"] = ["uploaded files"]
                res["root"] = "uploaded files"
            job.result = res
            job.reports = {"html": render_html(res), "json": to_json(res), "sarif": to_sarif(res), "md": render_markdown(res)}
            job.status = "cancelled" if res["status"] == "cancelled" else "done"
            job.add(f"finished: {res['summary']['findings']} findings, status {res['status']}")
        except ScanError as e:
            job.error, job.status = str(e), "error"
            job.add("error: " + str(e))
        except Exception as e:  # keep the server alive, show a short message
            job.error, job.status = f"Unexpected error: {type(e).__name__}: {e}", "error"
            job.add(job.error)
        finally:
            if upload_dir:
                shutil.rmtree(upload_dir, ignore_errors=True)

    def start_setup(self):
        job = Job("setup")
        with self.lock:
            if self.busy():
                raise RuntimeError("Something is already running.")
            self._keep(job)

        def work():
            try:
                ok, detail = docker_status()
                if not ok:
                    raise RuntimeError(detail)
                for name in ENGINES:
                    s = detect(name, "docker", None, ok, detail)
                    if s.needs_pull:
                        job.add(f"pulling {s.image} (can take several minutes)")
                        err = ensure_image(s, cancel=job.cancel)
                        job.add(err or f"{s.image}: ready")
                    else:
                        job.add(f"{s.image}: already present")
                job.status = "done"
            except Exception as e:
                job.error, job.status = str(e), "error"
                job.add("error: " + str(e))
            self._engines_cache = (0, None)

        threading.Thread(target=work, daemon=True).start()
        return job

    def job_view(self, job, since=0):
        with job.lock:
            view = {"id": job.id, "kind": job.kind, "status": job.status, "error": job.error,
                    "events": job.events[since:], "next": len(job.events), "files": job.files,
                    "elapsed": round(time.time() - job.started)}
        if job.result:
            r = job.result
            view["summary"] = dict(r["summary"], status=r["status"])
        return view


PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SolTriage by Rahimsec</title><link rel="icon" href="__LOGO__"><style>__FONTS____VARS__
*{box-sizing:border-box}html{color-scheme:dark}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.6 var(--f-body);padding:28px 18px 40px;
background-image:radial-gradient(ellipse at 85% -10%,rgba(51,71,255,.07),transparent 55%),radial-gradient(ellipse at 10% 110%,rgba(175,255,0,.04),transparent 50%);background-attachment:fixed}
main{max-width:1080px;margin:0 auto}header{display:flex;align-items:center;gap:14px;margin-bottom:6px}header img{display:block}
h1{font:700 28px var(--f-head);margin:0;letter-spacing:-.01em}h1 em{color:var(--neon);font-style:normal}h1 small{font:400 13px var(--f-mono);color:var(--mut);margin-left:8px}
.sub{color:var(--mut);margin:0 0 18px}.warn{border:1px solid var(--line);border-left:3px solid var(--org);color:#ffd9a8;padding:9px 14px;margin-bottom:18px;font-size:13px}
.card{background:var(--card);border:1px solid var(--line);border-left:3px solid var(--neon);padding:16px 18px;margin-bottom:16px}
.card h2{font:600 13px var(--f-head);text-transform:uppercase;letter-spacing:.07em;color:var(--neon);margin:0 0 10px;display:flex;justify-content:space-between;align-items:center}
.eng{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}.eng div{border:1px solid var(--line);padding:10px 12px;background:#080808}
.eng b{display:block;font:600 13px var(--f-head)}.eng span{font:12px var(--f-mono);color:var(--mut);word-break:break-word}
.ok{color:var(--grn)!important}.bad{color:var(--red)!important}.mid{color:var(--yel)!important}
.seg{display:inline-flex;border:1px solid var(--line);margin-bottom:12px;flex-wrap:wrap}.seg button{background:transparent;color:var(--mut);border:0;padding:8px 16px;font:600 13px var(--f-head);cursor:pointer}
.seg button.on{background:var(--neon);color:#000}.seg button:not(.on):hover{color:var(--ink)}
label{display:block;font-weight:600;font-size:13px;margin:12px 0 4px}.hint{color:var(--mut);font-weight:400;font-size:12.5px}
input[type=text],input[type=number],select{width:100%;background:#050505;color:var(--ink);border:1px solid var(--line);padding:9px 11px;font:13px var(--f-mono)}
input:focus,select:focus{outline:1px solid var(--neon);border-color:var(--neon)}
input[type=file]{width:100%;background:#050505;border:1px dashed var(--line);padding:14px;color:var(--ink2);font:13px var(--f-body)}
.row{display:flex;gap:12px;flex-wrap:wrap}.row>div{flex:1;min-width:150px}
.chk{display:flex;gap:9px;align-items:center;margin:8px 18px 0 0}.chk input{accent-color:#afff00}.chk label{margin:0;font-weight:500}
.btn{background:transparent;color:var(--neon);border:1px solid var(--neon);padding:7px 14px;font:600 12.5px var(--f-head);cursor:pointer}
.btn:hover{background:rgba(175,255,0,.1)}.btn:disabled{opacity:.5;cursor:default}
.go{background:var(--neon);color:#000;border:0;padding:12px 26px;font:700 14px var(--f-head);cursor:pointer}.go:disabled{opacity:.5;cursor:wait}
.stop{background:transparent;color:var(--red);border:1px solid var(--red);padding:11px 18px;font:600 13px var(--f-head);cursor:pointer;margin-left:10px}
#msg{margin:12px 0;white-space:pre-wrap;font-size:14px}#msg.err{color:var(--red)}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{border-bottom:1px solid var(--line);text-align:left;padding:6px 8px}
th{color:var(--mut);font:600 11px var(--f-head);text-transform:uppercase;letter-spacing:.06em}td.m{font:12px var(--f-mono);word-break:break-all}
.s-ok{color:var(--grn)}.s-error{color:var(--red)}.s-timeout,.s-partial,.s-cancelled{color:var(--yel)}.s-running{color:var(--neon)}.s-queued,.s-unavailable{color:var(--gry)}
#log{background:#050505;border:1px solid var(--line);font:12px/1.5 var(--f-mono);color:var(--mut);padding:10px;max-height:220px;overflow:auto;white-space:pre-wrap;margin-top:10px}
.chips{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin-bottom:10px}.chips div{border:1px solid var(--line);padding:10px 12px;background:#080808}
.chips b{display:block;font:700 24px var(--f-head)}.chips span{font-size:11.5px;color:var(--mut);text-transform:uppercase;letter-spacing:.06em}
.dl{display:flex;gap:10px;flex-wrap:wrap;margin:8px 0}.dl a{border:1px solid var(--neon);color:var(--neon);padding:7px 14px;text-decoration:none;font:600 13px var(--f-head)}.dl a:hover{background:rgba(175,255,0,.1)}
iframe{width:100%;height:82vh;border:1px solid var(--line);background:#000}[hidden]{display:none!important}
footer{color:var(--mut);font-size:12.5px;margin-top:24px;border-top:1px solid var(--line);padding-top:14px}footer b{color:var(--neon);font-weight:600}
@media(max-width:760px){.eng{grid-template-columns:1fr}.chips{grid-template-columns:repeat(3,1fr)}}
</style></head><body><main>
<header>__LOGOIMG__<h1>Sol<em>Triage</em><small>v__VER__</small></h1></header>
<p class="sub">Run Slither and Mythril on Solidity code, merge what they find, get one ranked report. Runs only on this computer.</p>
<div class="warn">Scan only code you are allowed to test. Files are analysed on this computer; engines in Docker run without network access.</div>

<div class="card"><h2>1. Engines <button class="btn" id="refresh" type="button">Check again</button></h2>
<div class="eng"><div><b>Docker</b><span id="e-docker">checking...</span></div><div><b>Slither</b><span id="e-slither">checking...</span></div><div><b>Mythril</b><span id="e-mythril">checking...</span></div></div>
<div id="pullrow" hidden style="margin-top:10px"><button class="btn" id="pull" type="button">Download engine images (one time)</button> <span class="hint">Pulls the official Slither and Mythril Docker images.</span></div></div>

<div class="card"><h2>2. Contracts</h2>
<div class="seg" id="srcseg"><button type="button" data-src="files" class="on">Upload files</button><button type="button" data-src="folder">Upload a folder</button><button type="button" data-src="path">Folder path</button></div>
<div id="src-files"><input type="file" id="files" multiple accept=".sol"><div class="hint">One or more .sol files. Files that import each other should be uploaded together.</div></div>
<div id="src-folder" hidden><input type="file" id="folder" webkitdirectory multiple><div class="hint">A whole project folder. Only .sol files and remappings.txt are sent; .git is skipped.</div></div>
<div id="src-path" hidden><input type="text" id="path" placeholder="C:\audits\project\contracts  or  /home/me/project"><div class="hint">A .sol file or folder on this computer. Folders are scanned recursively (node_modules, lib, test and script folders are skipped).</div></div>
<div class="hint" id="picked"></div></div>

<div class="card"><h2>3. Options</h2>
<div class="row"><div class="chk"><input type="checkbox" id="en-slither" checked><label for="en-slither">Slither (static, fast)</label></div>
<div class="chk"><input type="checkbox" id="en-mythril" checked><label for="en-mythril">Mythril (symbolic, slow)</label></div>
<div class="chk"><input type="checkbox" id="tests"><label for="tests">Include test and script files</label></div></div>
<div class="row"><div><label>Run engines with</label><select id="mode"><option value="auto">Auto: local install, else Docker</option><option value="docker">Docker only</option><option value="local">Local install only</option></select></div>
<div><label>Mythril time limit <span class="hint">seconds per file</span></label><input type="number" id="mt" value="120" min="10" max="3600"></div>
<div><label>Mythril depth <span class="hint">transactions</span></label><select id="tx"><option>1</option><option selected>2</option><option>3</option></select></div>
<div><label>Parallel runs</label><input type="number" id="jobs" value="2" min="1" max="8"></div>
<div><label>Compiler <span class="hint">optional</span></label><input type="text" id="solc" placeholder="from pragma"></div></div>
<p style="margin:16px 0 0"><button class="go" id="go" type="button">Start scan</button><button class="stop" id="stop" type="button" hidden>Stop</button></p>
<div id="msg"></div></div>

<div class="card" id="progress" hidden><h2>Progress <span class="hint" id="elapsed"></span></h2>
<table><thead><tr><th>File</th><th>solc</th><th>Slither</th><th>Mythril</th></tr></thead><tbody id="ptable"></tbody></table><div id="log"></div></div>

<div class="card" id="results" hidden><h2>Results</h2><div class="chips" id="chips"></div>
<div class="dl" id="dl"></div><iframe id="frame" title="SolTriage report"></iframe></div>
<footer>__FOOTER__</footer></main>
<script nonce="__NONCE__">
const T="__TOKEN__";let src="files",job=null,since=0,timer=null;
const $=id=>document.getElementById(id);
function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
async function api(path,body){const o={headers:{"X-SolTriage-Token":T}};if(body!==undefined){o.method="POST";o.headers["Content-Type"]="application/json";o.body=JSON.stringify(body)}
const r=await fetch(path+(path.includes("?")?"&":"?")+"t="+encodeURIComponent(T),o);const j=await r.json().catch(()=>({error:"bad response"}));if(!r.ok)throw new Error(j.error||r.status);return j}
async function engines(refresh){try{const e=await api("/api/engines"+(refresh?"?refresh=1":""));
$("e-docker").textContent=e.docker.detail;$("e-docker").className=e.docker.ok?"ok":"mid";
for(const n of ["slither","mythril"]){const v=e.engines[n];const el=$("e-"+n);el.textContent=v.describe;el.className=v.runner==="unavailable"?"bad":(v.needs_pull?"mid":"ok")}
$("pullrow").hidden=!(e.docker.ok&&(e.engines.slither.needs_pull||e.engines.mythril.needs_pull))}catch(x){$("e-docker").textContent=x.message}}
$("refresh").onclick=()=>engines(true);
document.querySelectorAll("#srcseg button").forEach(b=>b.onclick=()=>{src=b.dataset.src;document.querySelectorAll("#srcseg button").forEach(x=>x.classList.toggle("on",x===b));
for(const k of ["files","folder","path"])$("src-"+k).hidden=k!==src;pickedInfo()});
function chosen(){const inp=src==="files"?$("files"):$("folder");return [...(inp.files||[])].filter(f=>{const p=(f.webkitRelativePath||f.name);return (p.endsWith(".sol")||p.endsWith("remappings.txt"))&&!p.includes("/.git/")})}
function pickedInfo(){if(src==="path"){$("picked").textContent="";return}const fs=chosen();const size=fs.reduce((a,f)=>a+f.size,0);
$("picked").textContent=fs.length?`${fs.length} file(s), ${(size/1024).toFixed(0)} KB selected`:""}
$("files").onchange=pickedInfo;$("folder").onchange=pickedInfo;
function msg(t,err){$("msg").textContent=t;$("msg").className=err?"err":""}
$("go").onclick=async()=>{msg("");const body={engines:[],mode:$("mode").value,mythril_timeout:+$("mt").value,mythril_tx:+$("tx").value,jobs:+$("jobs").value,solc:$("solc").value,include_tests:$("tests").checked};
if($("en-slither").checked)body.engines.push("slither");if($("en-mythril").checked)body.engines.push("mythril");
if(src==="path"){body.source="path";body.path=$("path").value}else{body.source="upload";const fs=chosen();if(!fs.length){msg("Choose at least one .sol file.",true);return}
let total=0;for(const f of fs)total+=f.size;if(total>20*1024*1024){msg("Upload is larger than 20 MB. Use 'Folder path' instead.",true);return}
body.files=await Promise.all(fs.map(f=>f.text().then(d=>({name:f.webkitRelativePath||f.name,data:d}))))}
$("go").disabled=true;try{const r=await api("/api/scan",body);start(r.job)}catch(x){msg(x.message,true);$("go").disabled=false}};
$("pull").onclick=async()=>{try{const r=await api("/api/setup",{});$("pull").disabled=true;start(r.job,true)}catch(x){msg(x.message,true)}};
$("stop").onclick=async()=>{if(job)try{await api("/api/cancel",{job});msg("Stopping engines...")}catch(x){msg(x.message,true)}};
function start(id,setup){job=id;since=0;$("log").textContent="";$("ptable").innerHTML="";$("progress").hidden=false;$("results").hidden=true;$("stop").hidden=false;
if(timer)clearInterval(timer);timer=setInterval(()=>poll(setup),1000);poll(setup)}
const S={ok:"ok",partial:"partial",error:"failed",timeout:"timeout",unavailable:"n/a",skipped:"skipped",cancelled:"cancelled",queued:"queued",running:"running..."};
async function poll(setup){let v;try{v=await api("/api/job?id="+job+"&since="+since)}catch(x){msg(x.message,true);clearInterval(timer);return}
since=v.next;if(v.events.length){$("log").textContent+=v.events.join("\n")+"\n";$("log").scrollTop=1e9}
$("elapsed").textContent=v.elapsed+"s";
$("ptable").innerHTML=Object.entries(v.files).map(([p,f])=>`<tr><td class="m">${esc(p)}</td><td class="m">${esc(f.solc||"-")}</td>`+
["slither","mythril"].map(n=>{const s=(f.engines||{})[n];return `<td class="s-${esc(s||"queued")}">${esc(s?S[s]||s:"-")}</td>`}).join("")+"</tr>").join("");
if(v.status==="running")return;clearInterval(timer);$("go").disabled=false;$("stop").hidden=true;
if(setup){engines(true);msg(v.status==="done"?"Engine images are ready.":("Setup failed: "+(v.error||"")),v.status!=="done");return}
if(v.status==="error"){msg(v.error||"Scan failed",true);return}
const s=v.summary,b=s.by_severity;
$("chips").innerHTML=`<div><b class="bad">${b.high}</b><span>High</span></div><div><b class="mid">${b.medium}</b><span>Medium</span></div><div><b>${b.low}</b><span>Low</span></div><div><b>${b.info}</b><span>Info</span></div><div><b class="ok">${s.confirmed}</b><span>Both engines</span></div>`;
msg(`${s.files} file(s), ${s.analysed} fully analysed${s.incomplete?`, ${s.incomplete} incomplete (see Coverage in the report)`:""}. ${s.raw_alerts} raw alerts became ${s.findings} findings.`+
(s.status!=="complete"?"\nIncomplete or cancelled scan: missing results are not evidence that the code is safe.":"")+"\nSolTriage only suggests. Confirm every finding by hand.",s.status!=="complete");
const q="id="+job+"&t="+encodeURIComponent(T);
$("dl").innerHTML=`<a href="/download/html?${q}">HTML report</a><a href="/download/json?${q}">JSON</a><a href="/download/sarif?${q}">SARIF</a><a href="/download/md?${q}">Markdown</a><a href="/report?${q}" target="_blank" rel="noopener">Open report (print to PDF)</a>`;
$("frame").src="/report?"+q;$("results").hidden=false}
engines(false);
</script></body></html>"""

DOWNLOADS = {"html": ("soltriage-report.html", "text/html; charset=utf-8"), "json": ("soltriage-results.json", "application/json"),
             "sarif": ("soltriage-results.sarif", "application/sarif+json"), "md": ("soltriage-report.md", "text/markdown; charset=utf-8")}


def make_handler(state):
    class H(BaseHTTPRequestHandler):
        server_version = "SolTriageUI"

        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype="text/html; charset=utf-8", csp=None, extra=None):
            b = body if isinstance(body, bytes) else body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(b)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "SAMEORIGIN")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            if csp:
                self.send_header("Content-Security-Policy", csp)
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(b)

        def _json(self, code, obj):
            self._send(code, json.dumps(obj), "application/json")

        def _guard(self, token):
            if not state.host_ok(self.headers.get("Host", "")):
                self._json(403, {"error": "Bad Host header."})
                return False
            origin = self.headers.get("Origin")
            if origin and origin not in (f"http://127.0.0.1:{state.port}", f"http://localhost:{state.port}"):
                self._json(403, {"error": "Bad Origin."})
                return False
            if not token or not secrets.compare_digest(token, state.token):
                self._json(403, {"error": "Missing or wrong token. Open the exact link printed in the terminal."})
                return False
            return True

        def _job(self, q):
            job = state.jobs.get((q.get("id") or [""])[0])
            if job is None:
                self._json(404, {"error": "No such job."})
            return job

        def do_GET(self):
            u = urlsplit(self.path)
            q = parse_qs(u.query)
            if not self._guard((q.get("t") or [""])[0]):
                return
            if u.path == "/":
                nonce = secrets.token_urlsafe(12)
                page = (PAGE.replace("__FONTS__", font_css()).replace("__VARS__", BRAND_CSS_VARS).replace("__LOGOIMG__", logo_img(40))
                        .replace("__LOGO__", logo_uri()).replace("__FOOTER__", FOOTER_HTML)
                        .replace("__TOKEN__", state.token).replace("__NONCE__", nonce).replace("__VER__", __version__))
                return self._send(200, page, csp=f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; "
                                                 "font-src data:; img-src data:; connect-src 'self'; frame-src 'self'; "
                                                 "form-action 'none'; base-uri 'none'; frame-ancestors 'none'")
            if u.path == "/api/engines":
                return self._json(200, state.engines(refresh=bool(q.get("refresh"))))
            if u.path == "/api/job":
                job = self._job(q)
                if job:
                    try:
                        since = max(0, int((q.get("since") or ["0"])[0]))
                    except ValueError:
                        since = 0
                    self._json(200, state.job_view(job, since))
                return
            if u.path == "/report":
                job = self._job(q)
                if job:
                    if "html" not in job.reports:
                        return self._json(404, {"error": "No report yet."})
                    self._send(200, job.reports["html"], csp="default-src 'none'; style-src 'unsafe-inline'; font-src data:; "
                                                             "img-src data:; frame-ancestors 'self'; base-uri 'none'")
                return
            if u.path.startswith("/download/"):
                kind = u.path.rsplit("/", 1)[-1]
                job = self._job(q)
                if job:
                    if kind not in DOWNLOADS or kind not in job.reports:
                        return self._json(404, {"error": "No such report."})
                    name, ctype = DOWNLOADS[kind]
                    self._send(200, job.reports[kind], ctype, csp="default-src 'none'; style-src 'unsafe-inline'; font-src data:; img-src data:",
                               extra={"Content-Disposition": f'attachment; filename="{name}"'})
                return
            self._json(404, {"error": "not found"})

        def do_POST(self):
            u = urlsplit(self.path)
            if not self._guard(self.headers.get("X-SolTriage-Token", "")):
                return
            if "application/json" not in self.headers.get("Content-Type", ""):
                return self._json(415, {"error": "JSON only."})
            try:
                n = int(self.headers.get("Content-Length", 0))
                if n > MAX_BODY:
                    return self._json(413, {"error": "Upload too large (25 MB limit). Use 'Folder path' instead."})
                data = json.loads(self.rfile.read(n) or b"{}")
                if not isinstance(data, dict):
                    raise ValueError
            except ValueError:
                return self._json(400, {"error": "Bad JSON."})
            try:
                if u.path == "/api/scan":
                    return self._json(200, {"job": state.start_scan(data).id})
                if u.path == "/api/setup":
                    return self._json(200, {"job": state.start_setup().id})
                if u.path == "/api/cancel":
                    job = state.jobs.get(str(data.get("job") or ""))
                    if not job:
                        return self._json(404, {"error": "No such job."})
                    job.cancel.cancel()
                    return self._json(200, {"ok": True})
            except (ValueError, ScanError) as e:
                return self._json(400, {"error": str(e)})
            except RuntimeError as e:
                return self._json(429, {"error": str(e)})
            self._json(404, {"error": "not found"})

    return H


def make_server(port=8766):
    state = UIState(port)
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(state))
    state.port = srv.server_address[1]
    return srv, state


def serve_ui(port=8766, open_browser=True):
    try:
        srv, state = make_server(port)
    except OSError as e:
        print(f"soltriage: cannot start the UI on port {port}: {e}", file=sys.stderr)
        return 2
    url = f"http://127.0.0.1:{state.port}/?t={state.token}"
    print(f"SolTriage UI {__version__} is running. Open this link (it contains a secret token):\n\n  {url}\n\n"
          "Listening on 127.0.0.1 only. Press Ctrl+C to stop.")
    if open_browser:
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
        if state.current is not None:
            state.current.cancel.cancel()
    finally:
        srv.server_close()
    return 0
