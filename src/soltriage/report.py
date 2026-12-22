"""Reports: terminal summary, JSON, Markdown and a branded, print-ready HTML report."""
import html
import json
import os
import textwrap

from .brand import BRAND_CSS_VARS, FOOTER_HTML, REPO_URL, font_css, logo_img

COLORS = {"red": "31", "green": "32", "yellow": "33", "blue": "34", "magenta": "35", "grey": "90", "bold": "1"}
SEV_COLOR = {"high": "red", "medium": "yellow", "low": "blue", "info": "grey"}
STATUS_COLOR = {"ok": "green", "partial": "yellow", "error": "red", "timeout": "yellow", "unavailable": "grey", "skipped": "grey", "cancelled": "yellow"}
STATUS_TEXT = {"ok": "ok", "partial": "PARTIAL", "error": "FAILED", "timeout": "TIMEOUT", "unavailable": "n/a", "skipped": "skipped", "cancelled": "cancelled"}


def _first_line(text, limit=200):
    """The headline of an engine message (the code frame goes in its own block)."""
    line = (text or "").strip().splitlines()[0] if (text or "").strip() else ""
    return line if len(line) <= limit else line[:limit].rstrip() + " ..."


def _c(text, color, on):
    return f"\033[{COLORS[color]}m{text}\033[0m" if on else str(text)


def display_target(res):
    """Targets as the user typed them where possible (relative to where the scan ran), not full local paths."""
    out = []
    base = res.get("base") or ""
    for t in res.get("target", []):
        try:
            rel = os.path.relpath(t, base) if base and os.path.isabs(t) else t
            out.append(t if rel.startswith("..") else rel.replace(os.sep, "/"))
        except ValueError:
            out.append(t)
    return ", ".join(out)


def location(f):
    return f"{f['file']}:{f['line']}" if f.get("line") else f["file"]


def engines_text(f):
    return " + ".join(e.capitalize() for e in f["engines"])


def tx_path(f):
    for ev in f["evidence"]:
        if ev.get("tx_sequence"):
            return " -> ".join(ev["tx_sequence"])
    return ""


# ---------------------------------------------------------------- terminal
def render_terminal(res, show_info=False, color=True):
    s = res["summary"]
    out = ["", _c("COVERAGE", "bold", color)]
    width = min(44, max([len(f["path"]) for f in res["files"]] + [4]) + 2)
    names = list(res["engines"].keys())
    out.append(" " + "file".ljust(width) + "solc".ljust(9) + "".join(n.ljust(11) for n in names) + "findings")
    for f in res["files"]:
        cells = "".join(_c(STATUS_TEXT[f["engines"][n]["status"]].ljust(11), STATUS_COLOR[f["engines"][n]["status"]], color)
                        for n in names)
        out.append(" " + f["path"][-width + 1:].ljust(width) + str(f["solc"] or "-").ljust(9) + cells + str(f["findings"]))
        for n in names:
            e = f["engines"][n]
            if e["status"] not in ("ok", "skipped") and e["detail"]:
                out.append(_c(f"     {n}: {e['detail'].splitlines()[0][:150]}", "grey", color))
    shown = [f for f in res["findings"] if show_info or f["severity"] != "info"]
    hidden = len(res["findings"]) - len(shown)
    out.append("")
    out.append(_c("FINDINGS", "bold", color) + (_c(f"   ({hidden} informational hidden, add --show-info)", "grey", color) if hidden else ""))
    if not shown:
        out.append("  none" + ("" if res["status"] == "complete" else _c("  (but the scan is incomplete, see above)", "yellow", color)))
    for f in shown:
        sev = _c(f["severity"].upper().ljust(6), SEV_COLOR[f["severity"]], color)
        out.append(f" {f['id']}  {sev} {f['title']}")
        meta = [location(f)]
        if f.get("where"):
            meta.append(f["where"])
        out.append(_c("          " + "   ".join(meta), "grey", color))
        tag = _c("confirmed by Slither + Mythril", "green", color) if f["confirmed"] else f"{engines_text(f)} only"
        extra = f" | {len(f['evidence'])} alerts merged" if len(f["evidence"]) > 1 else ""
        swc = f" | {', '.join(f['swc'])}" if f["swc"] else ""
        out.append(f"          {tag} | confidence {f['confidence']}{extra}{swc}")
        path = tx_path(f)
        if path:
            out.append(_c(f"          Mythril path: {path}", "grey", color))
        out.append(textwrap.fill(f"Fix: {f['recommendation']}", width=112, initial_indent=" " * 10, subsequent_indent=" " * 15))
    bs = s["by_severity"]
    out.append("")
    out.append(_c("SUMMARY", "bold", color) + f"  {s['files']} file(s): {s['analysed']} fully analysed"
               + (_c(f", {s['incomplete']} incomplete", "yellow", color) if s["incomplete"] else ""))
    out.append(f"  {bs['high']} high, {bs['medium']} medium, {bs['low']} low, {bs['info']} info"
               f" | {s['confirmed']} confirmed by both engines"
               f" | {s['raw_alerts']} raw alerts -> {s['findings']} findings")
    if res["status"] == "incomplete":
        out.append(_c("  Incomplete scan: some files were not fully analysed by every engine. Do not read this as 'clean'.", "yellow", color))
    elif res["status"] == "cancelled":
        out.append(_c("  Scan cancelled: results are partial.", "yellow", color))
    for n in res.get("notes", []):
        out.append(_c("  note: " + n, "grey", color))
    out.append(_c("  SolTriage only suggests. Confirm every finding by hand before you report it.", "grey", color))
    return "\n".join(out)


# ---------------------------------------------------------------- JSON
def to_json(res):
    return json.dumps(res, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------- Markdown
def _md(text):
    return (text or "").replace("|", "\\|").replace("\n", " ")


def render_markdown(res):
    s, bs = res["summary"], res["summary"]["by_severity"]
    out = ["# SolTriage report", "",
           f"- **Target:** `{display_target(res)}`",
           f"- **Date:** {res['created']} | **SolTriage** {res['version']} | **Status:** {res['status']}",
           "- **Engines:** " + ", ".join(f"{n} ({e['runner']}{' ' + e['version'] if e.get('version') else ''}"
                                         f"{' ' + e['image'] if e.get('image') else ''})" for n, e in res["engines"].items()),
           "", "| High | Medium | Low | Info | Confirmed by both |", "|---|---|---|---|---|",
           f"| {bs['high']} | {bs['medium']} | {bs['low']} | {bs['info']} | {s['confirmed']} |", ""]
    if res["status"] != "complete":
        out += [f"> **{res['status'].capitalize()} scan:** {s['incomplete']} of {s['files']} file(s) were not fully analysed by every "
                "engine. Missing results are not evidence that the code is safe.", ""]
    out += ["## Coverage", "", "| File | solc | " + " | ".join(n.capitalize() for n in res["engines"]) + " | Findings |",
            "|---|---|" + "---|" * len(res["engines"]) + "---|"]
    for f in res["files"]:
        cells = []
        for n in res["engines"]:
            e = f["engines"][n]
            cells.append(e["status"] + (f" ({_md(_first_line(e['detail']))})" if e["status"] != "ok" and e["detail"] else ""))
        out.append(f"| `{f['path']}` | {f['solc'] or '-'} | " + " | ".join(cells) + f" | {f['findings']} |")
    out += ["", "## Findings", ""]
    main = [f for f in res["findings"] if f["severity"] != "info"]
    info = [f for f in res["findings"] if f["severity"] == "info"]
    if not main:
        out.append("No high, medium or low findings.")
    for f in main:
        out += [f"### {f['id']} [{f['severity'].upper()}] {f['title']}", "",
                f"- **Location:** `{location(f)}`" + (f" ({f['where']})" if f.get("where") else ""),
                f"- **Engines:** {engines_text(f)}" + (" (confirmed by both)" if f["confirmed"] else "")
                + f" | confidence {f['confidence']}" + (f" | {', '.join(f['swc'])}" if f["swc"] else "")]
        if tx_path(f):
            out.append(f"- **Mythril transaction path:** `{tx_path(f)}`")
        out += ["", f["description"].replace("\t", "  "), ""]
        if f.get("snippet"):
            sn = f["snippet"]
            out += ["```solidity"] + [f"{sn['start'] + i:>4} {l}" for i, l in enumerate(sn["lines"])] + ["```", ""]
        out += [f"**Fix:** {f['recommendation']}", ""]
        if f["references"]:
            out.append("**References:** " + ", ".join(f"[{r['label']}]({r['url']})" for r in f["references"]))
            out.append("")
    if info:
        out += ["## Informational", "", "| ID | Title | Location |", "|---|---|---|"]
        out += [f"| {f['id']} | {_md(f['title'])} | `{location(f)}` |" for f in info]
        out.append("")
    out += ["---", f"Generated by [SolTriage]({REPO_URL}). SolTriage only suggests: confirm every finding by hand."]
    return "\n".join(out)


# ---------------------------------------------------------------- HTML
_CSS = BRAND_CSS_VARS + """
*{box-sizing:border-box;font-variant-ligatures:none;font-feature-settings:"liga" 0,"calt" 0}html{-webkit-print-color-adjust:exact;print-color-adjust:exact}
body{margin:0;background:var(--bg);color:var(--ink);font:14.5px/1.6 var(--f-body)}
main{max-width:1040px;margin:0 auto;padding:36px 26px 30px}
a{color:var(--neon)}code,.mono{font-family:var(--f-mono);font-size:12.5px}
.cover{border:1px solid var(--line);background:linear-gradient(135deg,#0b0b0b,#050505);padding:26px 28px;position:relative;margin-bottom:22px}
.cover:before,.cover:after{content:"";position:absolute;width:18px;height:18px;border-color:var(--neon);border-style:solid}
.cover:before{top:-1px;left:-1px;border-width:2px 0 0 2px}.cover:after{bottom:-1px;right:-1px;border-width:0 2px 2px 0}
.brand{display:flex;align-items:center;gap:14px}.brand img{display:block}
h1{font:700 30px var(--f-head);margin:0;letter-spacing:-.01em}h1 em,h2 em{color:var(--neon);font-style:normal}
.kicker{font:600 11px var(--f-head);letter-spacing:.16em;text-transform:uppercase;color:var(--neon);margin:16px 0 4px}
.meta{display:grid;grid-template-columns:repeat(4,1fr);gap:10px 18px;margin-top:16px}
.meta div{font-size:12.5px;color:var(--mut)}.meta b{display:block;color:var(--ink2);font:400 12.5px var(--f-mono);overflow-wrap:anywhere}
h2{font:700 19px var(--f-head);margin:30px 0 12px;padding-bottom:6px;border-bottom:1px solid var(--line)}
h3{font:600 15.5px var(--f-head);margin:0}
.banner{border:1px solid var(--line);border-left:4px solid var(--neon);padding:11px 15px;margin:0 0 18px;background:var(--card)}
.banner.warn{border-left-color:var(--org);color:#ffd9a8}.banner.bad{border-left-color:var(--red);color:#ffc2c2}
.chips{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin:4px 0 8px}
.chip{border:1px solid var(--line);background:var(--card);padding:12px 14px}.chip b{display:block;font:700 26px var(--f-head);line-height:1.1}
.chip span{font-size:12px;color:var(--mut);text-transform:uppercase;letter-spacing:.06em}
.c-high b{color:var(--red)}.c-medium b{color:var(--org)}.c-low b{color:var(--blu)}.c-info b{color:var(--gry)}.c-conf b{color:var(--neon)}
.funnel{color:var(--mut);font-size:13px;margin:6px 0 0}
table{border-collapse:collapse;width:100%;font-size:13px;margin:6px 0 4px}
th,td{border-bottom:1px solid var(--line);text-align:left;padding:7px 8px;vertical-align:top}
th{color:var(--mut);font:600 11.5px var(--f-head);text-transform:uppercase;letter-spacing:.06em}
td.m{font-family:var(--f-mono);font-size:12px;overflow-wrap:anywhere}table.cov td:first-child{width:34%}table.cov td:nth-child(2){width:13%;white-space:nowrap}
.pill{display:inline-block;font:600 11px var(--f-mono);padding:2px 8px;border:1px solid currentColor;letter-spacing:.04em;text-transform:uppercase;white-space:nowrap}
.sev-high{color:var(--red)}.sev-medium{color:var(--org)}.sev-low{color:var(--blu)}.sev-info{color:var(--gry)}
.st-ok{color:var(--grn)}.st-error{color:var(--red)}.st-timeout,.st-partial,.st-cancelled{color:var(--yel)}.st-unavailable,.st-skipped{color:var(--gry)}
.detail{display:block;color:var(--mut);font:12px var(--f-mono);margin-top:3px;white-space:pre-wrap;word-break:break-word}
.badge{display:inline-block;font:600 11px var(--f-head);padding:2px 9px;background:var(--neon);color:#000;letter-spacing:.03em}
.badge.one{background:transparent;color:var(--mut);border:1px solid var(--line)}
.finding{border:1px solid var(--line);border-left:4px solid var(--gry);background:var(--card);padding:16px 18px;margin:0 0 16px;break-inside:avoid-page}
.finding.f-high{border-left-color:var(--red)}.finding.f-medium{border-left-color:var(--org)}.finding.f-low{border-left-color:var(--blu)}
.finding .top{display:flex;gap:10px;align-items:center;flex-wrap:wrap;color:var(--ink)}
.fid{font:600 12px var(--f-mono);color:var(--mut)}
.loc{color:var(--mut);font:12.5px var(--f-mono);margin:6px 0 10px}
.label{font:600 11px var(--f-head);text-transform:uppercase;letter-spacing:.08em;color:var(--neon);margin:12px 0 4px}
.desc{white-space:pre-wrap;color:var(--ink2);font-size:13.5px}
pre.code{color:var(--ink2);background:#050505;border:1px solid var(--line);margin:6px 0 0;padding:8px 0;overflow-x:auto;font:12px/1.55 var(--f-mono)}
pre.code span{display:block;padding:0 12px;white-space:pre}pre.code span.hl{background:rgba(175,255,0,.10);box-shadow:inset 3px 0 0 var(--neon)}
pre.code i{color:#5a5a5a;font-style:normal;display:inline-block;width:3.2em;user-select:none}
.ev{border-top:1px dashed var(--line);padding:8px 0 2px;font-size:13px}.ev b{font-family:var(--f-mono);font-size:12px}
.ev .msg{color:var(--mut);white-space:pre-wrap;font-size:12.5px;margin-top:2px;max-height:none}
.fix{background:rgba(175,255,0,.06);border:1px solid rgba(175,255,0,.25);padding:9px 12px;font-size:13.5px}
.refs a{margin-right:12px;font-size:12.5px;word-break:break-all}
.small{font-size:12.5px;color:var(--mut)}ul.plain{margin:6px 0;padding-left:18px}ul.plain li{margin:3px 0}
footer{color:var(--mut);font-size:12px;margin-top:30px;border-top:1px solid var(--line);padding-top:12px}footer b{color:var(--neon)}
@media(max-width:760px){.meta{grid-template-columns:1fr 1fr}.chips{grid-template-columns:repeat(3,1fr)}}
td.id{white-space:nowrap}
h3.errs{margin:20px 0 4px}pre.err{margin:4px 0 10px;padding:8px 12px;background:#050505;border:1px solid var(--line);color:var(--ink2);font:12px/1.5 var(--f-mono);white-space:pre-wrap;word-break:break-word}
@page{size:A4;margin:14mm 12mm}
@media print{
:root{--bg:#fff;--card:#fff;--card2:#f6f6f6;--line:#d9d9d9;--ink:#111;--ink2:#222;--mut:#5f5f5f;--neon:#4f7a00;--red:#c62828;
--org:#d35400;--yel:#9a7400;--grn:#2e7d32;--blu:#1565c0;--gry:#616161}
body{font-size:11.5px;background:#fff;color:#111}main{max-width:none;padding:0}
.cover{background:#fff;border-color:#cfcfcf}.cover:before,.cover:after{border-color:#afff00}
h1 em,h2 em{color:#4f7a00}.badge{background:#afff00;color:#000}
pre.code{background:#f6f8fa;color:#1f1f1f;overflow:visible}pre.code span{display:flex;white-space:pre-wrap;word-break:break-all}pre.code i{flex:none}pre.err{background:#f6f8fa;color:#1f1f1f}pre.code span.hl{background:rgba(175,255,0,.28);box-shadow:inset 3px 0 0 #4f7a00}pre.code i{color:#9a9a9a}
.fix{background:#f4fbe6;border-color:#c5e39a}.banner.warn{color:#7a4100;background:#fff7ec}.banner.bad{color:#8e1b1b;background:#fff0f0}
h2{break-after:avoid}.finding{break-inside:auto}.finding .top,.finding .loc{break-after:avoid}tr{break-inside:avoid}a{text-decoration:none}
.chips{grid-template-columns:repeat(5,1fr)}.cover img.logo{background:#000;padding:5px 6px;border-radius:6px}}
"""


def _pill(cls, text):
    return f"<span class='pill {cls}'>{html.escape(text)}</span>"


def _snippet_html(sn):
    if not sn:
        return ""
    e = html.escape
    rows = []
    for i, line in enumerate(sn["lines"]):
        n = sn["start"] + i
        hl = " class='hl'" if n in sn.get("highlight", []) else ""
        rows.append(f"<span{hl}><i>{n}</i>{e(line)}</span>")
    return "<pre class='code'>" + "".join(rows) + "</pre>"


def render_html(res, title=None):
    e = html.escape
    s, bs = res["summary"], res["summary"]["by_severity"]
    target = display_target(res)
    short_target = target if len(target) < 70 else "..." + target[-67:]
    def eng_detail(v):  # no local paths in a report that may be shared
        if v["runner"] == "local":
            return "installed on the scanning computer"
        if v["runner"] == "docker":
            return "official Docker image, run without network access"
        return v.get("detail") or ""

    eng_rows = "".join(
        f"<tr><td>{e(n.capitalize())}</td><td>{e(v['runner'])}</td><td class='m'>{e(v.get('version') or v.get('image') or '-')}</td>"
        f"<td class='small'>{e(eng_detail(v))}</td></tr>" for n, v in res["engines"].items())
    st = res["settings"]

    if res["status"] == "complete" and not res["findings"]:
        banner = ("<div class='banner'>Both engines finished on every file and reported nothing. That is not proof the code "
                  "is safe: these tools cannot see business-logic, economic or access-design flaws.</div>")
    elif res["status"] == "complete":
        banner = ("<div class='banner'>Every file was analysed by every enabled engine. Findings are ranked by severity, then by "
                  "whether both engines agree. Confirm each one by hand before reporting it.</div>")
    elif res["status"] == "cancelled":
        banner = "<div class='banner bad'><b>Cancelled scan.</b> The results below are partial.</div>"
    else:
        banner = (f"<div class='banner warn'><b>Incomplete scan.</b> {s['incomplete']} of {s['files']} file(s) were not fully analysed "
                  "by every engine (see Coverage). Missing results are not evidence that the code is safe.</div>")

    cov, errs = [], []
    for f in res["files"]:
        cells = []
        for n in res["engines"]:
            v = f["engines"][n]
            d = ""
            if v["status"] != "ok" and v.get("detail"):
                d = f"<span class='detail'>{e(_first_line(v['detail']))}</span>"
                if "\n" in v["detail"].strip():
                    errs.append(f"<div class='ev'><b class='mono'>{e(f['path'])}</b> · {e(n.capitalize())}"
                                f"<pre class='err'>{e(v['detail'][:1500])}</pre></div>")
            t = f" <span class='small'>{v['seconds']}s</span>" if v.get("seconds") else ""
            cells.append(f"<td>{_pill('st-' + v['status'], STATUS_TEXT[v['status']])}{t}{d}</td>")
        why = (f"<span class='detail'>pragma {e(' and '.join(f['pragmas']))}</span>" if f.get("pragmas")
               else (f"<span class='detail'>{e(f['solc_reason'])}</span>" if f.get("solc_reason") else ""))
        cov.append(f"<tr><td class='m'>{e(f['path'])}</td><td class='m'>{e(f['solc'] or '-')}{why}</td>{''.join(cells)}"
                   f"<td>{f['findings']}</td></tr>")

    main = [f for f in res["findings"] if f["severity"] != "info"]
    info = [f for f in res["findings"] if f["severity"] == "info"]
    idx_rows = "".join(
        f"<tr><td class='m id'><a href='#{e(f['id'])}'>{e(f['id'])}</a></td><td>{_pill('sev-' + f['severity'], f['severity'])}</td>"
        f"<td>{e(f['title'])}</td><td class='m'>{e(location(f))}</td>"
        f"<td>{'<span class=badge>both engines</span>' if f['confirmed'] else e(engines_text(f))}</td><td>{e(f['confidence'])}</td></tr>"
        for f in main)

    cards = []
    for f in main:
        evid = []
        for ev in f["evidence"]:
            path = f"<div class='small'>Mythril transaction path: <code>{e(' -> '.join(ev['tx_sequence']))}</code></div>" if ev.get("tx_sequence") else ""
            lines = f" line {', '.join(map(str, ev['lines'][:6]))}" if ev.get("lines") else ""
            evid.append(f"<div class='ev'>{e(ev['engine'].capitalize())} <b>{e(ev['rule'])}</b> {e(ev.get('rule_title') or '')}"
                        f" <span class='small'>({e(str(ev.get('engine_severity') or ''))}{e(lines)})</span>"
                        f"<div class='msg'>{e((ev.get('message') or '')[:1200])}</div>{path}</div>")
        refs = "".join(f"<a href='{e(r['url'])}' target='_blank' rel='noopener noreferrer'>{e(r['label'])}</a>" for r in f["references"])
        badge = ("<span class='badge'>Confirmed by Slither + Mythril</span>" if f["confirmed"]
                 else f"<span class='badge one'>{e(engines_text(f))} only</span>")
        cards.append(
            f"<div class='finding f-{f['severity']}' id='{e(f['id'])}'><div class='top'><span class='fid'>{e(f['id'])}</span>"
            f"{_pill('sev-' + f['severity'], f['severity'])}<h3>{e(f['title'])}</h3>{badge}</div>"
            f"<div class='loc'>{e(location(f))}{(' &middot; ' + e(f['where'])) if f.get('where') else ''} &middot; confidence "
            f"{e(f['confidence'])}{(' &middot; ' + e(', '.join(f['swc']))) if f['swc'] else ''}</div>"
            f"{_snippet_html(f.get('snippet'))}"
            f"<div class='label'>What the engines say ({len(f['evidence'])} alert{'s' if len(f['evidence']) != 1 else ''})</div>{''.join(evid)}"
            f"<div class='label'>How to fix</div><div class='fix'>{e(f['recommendation'])}</div>"
            + (f"<div class='label'>References</div><div class='refs'>{refs}</div>" if refs else "") + "</div>")

    info_html = ""
    if info:
        info_html = ("<h2>Informational <em>&amp;</em> code quality</h2><p class='small'>Style, gas and compiler notes. Usually not "
                     "security issues on their own.</p><table><tr><th>ID</th><th>Title</th><th>Location</th><th>Engine</th></tr>"
                     + "".join(f"<tr><td class='m'>{e(f['id'])}</td><td>{e(f['title'])}</td><td class='m'>{e(location(f))}</td>"
                               f"<td>{e(engines_text(f))}</td></tr>" for f in info) + "</table>")

    notes = "".join(f"<li>{e(n)}</li>" for n in res.get("notes", []))
    doc_title = title or f"SolTriage report - {res['created']}"
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(doc_title)}</title><style>{font_css()}{_CSS}</style></head><body><main>
<section class="cover"><div class="brand">{logo_img(42)}<h1>Sol<em>Triage</em> report</h1></div>
<div class="kicker">Smart-contract triage &middot; Slither + Mythril</div>
<div class="meta"><div>Target<b>{e(short_target)}</b></div><div>Date<b>{e(res['created'])}</b></div>
<div>Files<b>{s['files']} ({s['analysed']} fully analysed)</b></div><div>SolTriage<b>v{e(res['version'])} &middot; {res['duration']}s</b></div></div></section>
{banner}
<h2>Summary</h2>
<div class="chips"><div class="chip c-high"><b>{bs['high']}</b><span>High</span></div><div class="chip c-medium"><b>{bs['medium']}</b><span>Medium</span></div>
<div class="chip c-low"><b>{bs['low']}</b><span>Low</span></div><div class="chip c-info"><b>{bs['info']}</b><span>Info</span></div>
<div class="chip c-conf"><b>{s['confirmed']}</b><span>Both engines</span></div></div>
<p class="funnel">{s['raw_alerts']} raw engine alerts became {s['findings']} findings: {s['duplicates_removed']} duplicate{'' if s['duplicates_removed'] == 1 else 's'} removed,
alerts with the same root cause in the same function merged{f", {s['dependency_alerts_hidden']} alerts in dependencies hidden" if s['dependency_alerts_hidden'] else ''}.</p>
{('<h2>Findings</h2><table><tr><th>ID</th><th>Severity</th><th>Title</th><th>Location</th><th>Engines</th><th>Confidence</th></tr>' + idx_rows + '</table>') if main else '<h2>Findings</h2><p>No high, medium or low findings.</p>'}
{''.join(cards)}
{info_html}
<h2>Coverage</h2><p class="small">Each file is compiled with the newest official solc release that matches its pragma. Only "ok" means the engine finished.</p>
<table class='cov'><tr><th>File</th><th>solc</th>{''.join(f'<th>{e(n.capitalize())}</th>' for n in res['engines'])}<th>Findings</th></tr>{''.join(cov)}</table>{("<h3 class='errs'>Engine errors</h3><p class='small'>Full compiler output for the files that failed. Fix these and scan again.</p>" + ''.join(errs)) if errs else ''}
<h2>Engines <em>&amp;</em> settings</h2>
<table><tr><th>Engine</th><th>Runs as</th><th>Version / image</th><th>Detail</th></tr>{eng_rows}</table>
<p class="small">Mythril execution limit {st.get('mythril_timeout')}s per file, {st.get('mythril_tx')} transaction(s) deep &middot; parallel jobs {st.get('jobs')}
{(' &middot; remappings: ' + e(', '.join(st.get('remaps') or []))) if st.get('remaps') else ''}</p>
{f'<ul class="plain small">{notes}</ul>' if notes else ''}
<h2>Method <em>&amp;</em> limits</h2>
<ul class="plain small"><li>Slither (static analysis) and Mythril (symbolic execution) run on a private copy of the code. Containers run without network access.</li>
<li>Alerts that point at the same root cause in the same function are merged. A finding reported by both engines is marked "confirmed" and ranked higher.</li>
<li>Severity is the highest severity any engine gave the finding. Confidence is "high" when both engines agree, otherwise the engine's own confidence.</li>
<li>These tools miss business-logic, economic, oracle-manipulation and access-design flaws, and can report false positives. A manual review is still needed.</li></ul>
<footer>{FOOTER_HTML}</footer></main></body></html>"""
