"""Command line: soltriage scan | engines | setup | ui"""
import argparse
import os
import sys

from . import __version__
from .engines import DEFAULT_IMAGES, ENGINES, detect, ensure_image
from .pdf import html_to_pdf
from .pragma import vkey
from .report import STATUS_TEXT, render_html, render_markdown, render_terminal, to_json
from .runner import CancelToken, docker_status
from .sarif import to_sarif
from .scanner import Config, ScanError, scan, severity_at_least
from .solc import CompilerError, CompilerStore, home, host_platform

EXIT_OK, EXIT_FINDINGS, EXIT_USAGE, EXIT_INCOMPLETE, EXIT_INTERRUPTED = 0, 1, 2, 3, 130

BANNER = "SolTriage {v}  |  Slither + Mythril, one triaged report  |  scan only code you are allowed to test"


def _engines_arg(text):
    items = [x.strip().lower() for x in text.split(",") if x.strip()]
    bad = [x for x in items if x not in ENGINES]
    if bad or not items:
        raise argparse.ArgumentTypeError(f"engines must be a comma list of: {', '.join(ENGINES)}")
    return items


def _version_arg(text):
    t = text.strip().lstrip("v")
    try:
        vkey(t)
    except ValueError:
        raise argparse.ArgumentTypeError("use a full version like 0.8.30")
    if len(t.split(".")) != 3:
        raise argparse.ArgumentTypeError("use a full version like 0.8.30")
    return t


def build_parser():
    p = argparse.ArgumentParser(prog="soltriage", description="Run Slither and Mythril on Solidity code, merge and rank what "
                                "they find, and write one report (terminal, HTML, PDF, JSON, SARIF, Markdown).")
    p.add_argument("--version", action="version", version=f"soltriage {__version__}")
    sub = p.add_subparsers(dest="cmd")

    s = sub.add_parser("scan", help="scan .sol files or folders")
    s.add_argument("targets", nargs="+", help=".sol files and/or folders (folders are scanned recursively)")
    g = s.add_argument_group("engines")
    g.add_argument("--engines", type=_engines_arg, default=list(ENGINES), help="slither,mythril (default: both)")
    g.add_argument("--mode", choices=["auto", "docker", "local"], default="auto",
                   help="auto: local install if found, else Docker (default) | docker | local")
    g.add_argument("--mythril-timeout", type=int, default=120, metavar="SEC", help="Mythril execution limit per file (default 120)")
    g.add_argument("--mythril-tx", type=int, default=2, choices=[1, 2, 3], help="Mythril transaction depth (default 2)")
    g.add_argument("--slither-timeout", type=int, default=600, metavar="SEC", help="hard limit per Slither run (default 600)")
    g.add_argument("--jobs", type=int, default=2, help="engine runs in parallel (default 2; Mythril needs ~1 GB RAM each)")
    g.add_argument("--slither-image", default=DEFAULT_IMAGES["slither"], help="Docker image for Slither")
    g.add_argument("--mythril-image", default=DEFAULT_IMAGES["mythril"], help="Docker image for Mythril")
    g.add_argument("--docker-platform", default=None, help="e.g. linux/amd64 (Apple Silicon)")
    c = s.add_argument_group("compiler")
    c.add_argument("--solc", type=_version_arg, help="force one solc version for every file (default: from each file's pragma)")
    c.add_argument("--remap", action="append", default=[], metavar="PREFIX=PATH",
                   help="import remapping, repeatable (default: remappings.txt and node_modules/@scopes)")
    c.add_argument("--offline", action="store_true", help="never download compilers; use only the cache")
    sel = s.add_argument_group("what to scan")
    sel.add_argument("--include-tests", action="store_true", help="also scan test/ and script/ folders and *.t.sol / *.s.sol")
    sel.add_argument("--include-deps", action="store_true", help="keep findings inside node_modules/ and lib/")
    o = s.add_argument_group("output")
    o.add_argument("-o", "--out-dir", help="write report.html, results.json, results.sarif and report.md here")
    o.add_argument("--html", help="write the HTML report to this file")
    o.add_argument("--pdf", help="write a PDF report (needs Chrome, Edge or Chromium installed)")
    o.add_argument("--json", dest="json_out", help="write full results as JSON")
    o.add_argument("--sarif", help="write SARIF 2.1.0 (GitHub code scanning)")
    o.add_argument("--md", help="write a Markdown report")
    o.add_argument("--show-info", action="store_true", help="list informational findings in the terminal too")
    o.add_argument("--fail-on", choices=["high", "medium", "low", "info", "none"], default="high",
                   help="exit code 1 if a finding at or above this severity exists (default high)")
    o.add_argument("--no-color", action="store_true")
    o.add_argument("-q", "--quiet", action="store_true", help="no live progress, only the summary")

    e = sub.add_parser("engines", help="show which engines, Docker images and compilers are ready")
    e.add_argument("--mode", choices=["auto", "docker", "local"], default="auto")

    st = sub.add_parser("setup", help="pull the Docker images and/or download compilers ahead of time")
    st.add_argument("--pull", action="store_true", help="pull the Slither and Mythril Docker images")
    st.add_argument("--solc", default="", help="comma list of compiler versions to download, e.g. 0.8.30,0.4.26")
    st.add_argument("--for", dest="target", choices=["docker", "local"], default="docker",
                    help="download Linux compilers for Docker (default) or this computer's own builds")

    u = sub.add_parser("ui", help="open the local web interface (127.0.0.1 only)")
    u.add_argument("--port", type=int, default=8766)
    u.add_argument("--no-browser", action="store_true")
    return p


def _write(path, text):
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def cmd_scan(a):
    color = ((sys.stdout.isatty() or bool(os.environ.get("FORCE_COLOR"))) and not a.no_color
             and os.environ.get("NO_COLOR") is None)
    err = sys.stderr
    cfg = Config(a.targets, engines=a.engines, mode=a.mode, solc=a.solc, remaps=a.remap, mythril_timeout=a.mythril_timeout,
                 mythril_tx=a.mythril_tx, slither_timeout=a.slither_timeout, jobs=a.jobs, include_tests=a.include_tests,
                 include_deps=a.include_deps, offline=a.offline,
                 images={"slither": a.slither_image, "mythril": a.mythril_image}, docker_platform=a.docker_platform,
                 stream_pull=not a.quiet)
    cancel = CancelToken()
    if not a.quiet:
        print(BANNER.format(v=__version__), file=err)

    def progress(ev):
        if a.quiet:
            return
        t = ev["type"]
        if t == "log":
            print(f"  .. {ev['msg']}", file=err)
        elif t == "engines":
            print("  engines  " + "   ".join(f"{n}: {v['detail'] if v['runner'] == 'unavailable' else (v['runner'] + ' ' + (v.get('version') or v.get('image') or '')).strip()}"
                                          for n, v in ev["engines"].items()), file=err)
        elif t == "plan":
            root = ev["root"]
            try:
                rel = os.path.relpath(root)
                root = rel if not rel.startswith("..") else root
            except ValueError:  # another drive on Windows
                pass
            print(f"  target   {root}  ({len(ev['files'])} file(s))", file=err)
        elif t == "engine-done":
            n = ev["findings"]
            line = f"  {ev['engine']:<8} {STATUS_TEXT[ev['status']]:<9} {ev['file']}  {n} alert{'s' if n != 1 else ''}  {ev['seconds']}s"
            if ev["status"] != "ok" and ev.get("detail"):
                line += f"\n           {ev['detail'].splitlines()[0][:140]}"
            print(line, file=err)
        err.flush()

    try:
        res = scan(cfg, progress=progress, cancel=cancel)
    except ScanError as e:
        print(f"soltriage: {e}", file=err)
        return EXIT_USAGE
    except KeyboardInterrupt:
        cancel.cancel()
        print("\nsoltriage: interrupted, engines stopped.", file=err)
        return EXIT_INTERRUPTED

    print(render_terminal(res, show_info=a.show_info, color=color))
    outputs = []
    html_text = None
    if a.out_dir:
        os.makedirs(a.out_dir, exist_ok=True)
        a.html = a.html or os.path.join(a.out_dir, "report.html")
        a.json_out = a.json_out or os.path.join(a.out_dir, "results.json")
        a.sarif = a.sarif or os.path.join(a.out_dir, "results.sarif")
        a.md = a.md or os.path.join(a.out_dir, "report.md")
    if a.html or a.pdf:
        html_text = render_html(res)
    if a.html:
        _write(a.html, html_text)
        outputs.append(a.html)
    if a.json_out:
        _write(a.json_out, to_json(res))
        outputs.append(a.json_out)
    if a.sarif:
        _write(a.sarif, to_sarif(res))
        outputs.append(a.sarif)
    if a.md:
        _write(a.md, render_markdown(res))
        outputs.append(a.md)
    if a.pdf:
        msg = html_to_pdf(html_text, a.pdf)
        if msg:
            print(f"  PDF not written: {msg}", file=err)
        else:
            outputs.append(a.pdf)
    if outputs:
        print("  reports  " + "  ".join(outputs))
    if severity_at_least(res["findings"], a.fail_on):
        return EXIT_FINDINGS
    if res["status"] != "complete":
        return EXIT_INCOMPLETE
    return EXIT_OK


def cmd_engines(a):
    ok, detail = docker_status()
    print(f"SolTriage {__version__}")
    print(f"  docker    {'ready' if ok else 'not ready'}: {detail}")
    for name in ENGINES:
        s = detect(name, a.mode, None, ok, detail)
        print(f"  {name:<9} {s.describe()}")
        if s.kind == "docker" and s.needs_pull:
            print("            run 'soltriage setup --pull' to download it now (otherwise the first scan pulls it)")
    for label, plat in (("docker", "linux-amd64"), ("local", None)):
        try:
            st = CompilerStore(plat or host_platform())
            inst = st.installed_versions()
            print(f"  solc ({label}) {st.dir}: {len(inst)} cached" + (f" ({', '.join(inst[-6:])}{' ...' if len(inst) > 6 else ''})" if inst else ""))
        except CompilerError as e:
            print(f"  solc ({label}) {e}")
    print(f"  home      {home()}  (set SOLTRIAGE_HOME to move it)")
    return EXIT_OK


def cmd_setup(a):
    code = EXIT_OK
    if a.pull:
        ok, detail = docker_status()
        if not ok:
            print(f"soltriage: cannot pull images: {detail}", file=sys.stderr)
            return EXIT_USAGE
        for name in ENGINES:
            s = detect(name, "docker", None, ok, detail)
            if s.needs_pull:
                print(f"pulling {s.image} ...")
                err = ensure_image(s, stream=True)
                print(f"  {'failed: ' + err if err else 'done'}")
                code = code or (EXIT_USAGE if err else EXIT_OK)
            else:
                print(f"{s.image}: already present")
    versions = [v.strip().lstrip("v") for v in a.solc.split(",") if v.strip()]
    if versions:
        try:
            st = CompilerStore("linux-amd64" if a.target == "docker" else host_platform())
        except CompilerError as e:
            print(f"soltriage: {e}", file=sys.stderr)
            return EXIT_USAGE
        for v in versions:
            try:
                path = st.ensure(v, log=lambda m: print("  " + m))
                print(f"solc {v}: {path}")
            except CompilerError as e:
                print(f"solc {v}: {e}", file=sys.stderr)
                code = EXIT_USAGE
    if not a.pull and not versions:
        print("Nothing to do. Use --pull and/or --solc 0.8.30,0.4.26")
    return code


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):  # never crash on a character the console cannot show
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    p = build_parser()
    a = p.parse_args(argv)
    if a.cmd == "scan":
        if a.mythril_timeout < 10 or a.slither_timeout < 10 or a.jobs < 1 or a.jobs > 16:
            p.error("timeouts must be at least 10 seconds and --jobs between 1 and 16")
        for r in a.remap:
            if "=" not in r:
                p.error(f"--remap needs PREFIX=PATH, got {r!r}")
        return cmd_scan(a)
    if a.cmd == "engines":
        return cmd_engines(a)
    if a.cmd == "setup":
        return cmd_setup(a)
    if a.cmd == "ui":
        from .ui import serve_ui
        return serve_ui(a.port, not a.no_browser)
    p.print_help()
    return EXIT_USAGE
