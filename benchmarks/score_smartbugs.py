"""Score SolTriage on SmartBugs Curated (https://github.com/smartbugs/smartbugs-curated).

A labelled vulnerability counts as caught when an alert or finding of the same DASP category points at one of its
labelled lines in the same file (exact line match, the method used by the SmartBugs authors). Slither alerts that
name a whole function count with every line of that function, as Slither itself reports them.

    python benchmarks/score_smartbugs.py --dataset smartbugs-curated --raw raw.json --results results.json --out benchmarks

--raw and --results can be given more than once (e.g. one Slither run and one Mythril run); they are merged.
"""
import argparse
import collections
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from soltriage import __version__  # noqa: E402
from soltriage import knowledge as K  # noqa: E402
from soltriage.srcindex import SourceIndex  # noqa: E402
from soltriage.triage import triage  # noqa: E402

CATS = ["access_control", "arithmetic", "bad_randomness", "denial_of_service", "front_running", "reentrancy",
        "short_addresses", "time_manipulation", "unchecked_low_level_calls", "other"]
LABEL = {"access_control": "Access control", "arithmetic": "Arithmetic", "bad_randomness": "Bad randomness",
         "denial_of_service": "Denial of service", "front_running": "Front running", "reentrancy": "Reentrancy",
         "short_addresses": "Short addresses", "time_manipulation": "Time manipulation",
         "unchecked_low_level_calls": "Unchecked low-level calls", "other": "Other"}


def ds_path(p):
    p = p.replace("\\", "/")
    i = p.find("dataset/")
    return p[i:] if i >= 0 else p


def load_json(paths):
    out = []
    for p in paths:
        with open(p, encoding="utf-8") as f:
            out.append(json.load(f))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--raw", action="append", required=True)
    ap.add_argument("--results", action="append", required=True)
    ap.add_argument("--out", default=".")
    ap.add_argument("--note", default="")
    a = ap.parse_args()

    with open(os.path.join(a.dataset, "vulnerabilities.json"), encoding="utf-8") as f:
        labels = json.load(f)
    vulns = [{"file": e["path"], "cat": v["category"], "lines": set(v["lines"])} for e in labels for v in e["vulnerabilities"]]

    raw = []
    for chunk in load_json(a.raw):
        raw.extend(chunk)
    for r in raw:
        r["file"] = ds_path(r["file"])
        r["dasp"] = K.category_info(r["category"])["dasp"]

    status = collections.defaultdict(dict)  # file -> engine -> status
    details = {}                              # (file, engine) -> detail, for runs that did not finish
    settings = {}
    for res in load_json(a.results):           # later --results override earlier ones for the engines they ran
        settings.setdefault("engines", {}).update(res["engines"])
        if "mythril" in res["settings"].get("engines", []) or "settings" not in settings:
            settings["settings"] = res["settings"]
        for fl in res["files"]:
            for eng, v in fl["engines"].items():
                status[ds_path(fl["path"])][eng] = v["status"]
                details[(ds_path(fl["path"]), eng)] = v.get("detail") or ""

    index = {}
    for r in raw:
        if r["file"] not in index:
            try:
                with open(os.path.join(a.dataset, r["file"]), encoding="utf-8", errors="replace") as f:
                    index[r["file"]] = SourceIndex(f.read())
            except OSError:
                index[r["file"]] = None
    findings, stats = triage([dict(r) for r in raw], index)

    def hit(items, v, lines_of):
        return any(x["file"] == v["file"] and x["dasp"] == v["cat"] and v["lines"] & set(lines_of(x)) for x in items)

    by_engine = {e: [r for r in raw if r["engine"] == e] for e in ("slither", "mythril")}
    for f in findings:
        f["_lines"] = sorted({l for ev in f["evidence"] for l in ev.get("lines", [])} | set(f["lines"]))
    confirmed = [f for f in findings if f["confirmed"]]

    rows, tot = [], collections.Counter()
    for c in CATS:
        vs = [v for v in vulns if v["cat"] == c]
        if not vs:
            continue
        n = len(vs)
        s = sum(hit(by_engine["slither"], v, lambda x: x["lines"]) for v in vs)
        m = sum(hit(by_engine["mythril"], v, lambda x: x["lines"]) for v in vs)
        u = sum(hit(findings, v, lambda x: x["_lines"]) for v in vs)
        cf = sum(hit(confirmed, v, lambda x: x["_lines"]) for v in vs)
        rows.append((c, n, s, m, u, cf))
        tot.update({"n": n, "s": s, "m": m, "u": u, "c": cf})

    def matches_label(f):
        return any(f["file"] == v["file"] and f["dasp"] == v["cat"] and v["lines"] & set(f["_lines"]) for v in vulns)

    real = [f for f in findings if f["severity"] != "info"]
    single = [f for f in real if not f["confirmed"]]
    conf_real = [f for f in real if f["confirmed"]]
    pct = lambda a_, b_: f"{(100.0 * a_ / b_):.0f}%" if b_ else "-"
    hit_conf = sum(matches_label(f) for f in conf_real)
    hit_single = sum(matches_label(f) for f in single)

    eng_status = {e: collections.Counter(st.get(e, "missing") for st in status.values()) for e in ("slither", "mythril")}
    files_total = len(status)
    sev = collections.Counter(f["severity"] for f in findings)

    summary = {"soltriage": __version__, "dataset": "smartbugs-curated", "files": files_total, "labelled_vulnerabilities": tot["n"],
               "caught": {"slither": tot["s"], "mythril": tot["m"], "soltriage_union": tot["u"], "confirmed_by_both": tot["c"]},
               "per_category": [dict(zip(("category", "labelled", "slither", "mythril", "soltriage", "confirmed"), r)) for r in rows],
               "raw_alerts": len(raw), "findings": len(findings), "findings_by_severity": dict(sev),
               "label_match_rate": {"confirmed": [hit_conf, len(conf_real)], "single_engine": [hit_single, len(single)]},
               "engine_status": {e: dict(c) for e, c in eng_status.items()}, "settings": settings.get("settings"),
               "engines": {n: {"runner": v.get("runner"), "version": v.get("version"), "image": v.get("image")}
                           for n, v in (settings.get("engines") or {}).items()}}

    md = ["# Benchmark: SmartBugs Curated", "",
          f"SolTriage {__version__} on [SmartBugs Curated](https://github.com/smartbugs/smartbugs-curated) "
          f"({files_total} contracts, {tot['n']} labelled vulnerabilities, DASP categories). {a.note}".strip(), "",
          "## How many labelled vulnerabilities were found", "",
          "| Category | Labelled | Slither | Mythril | SolTriage (merged) | Confirmed by both |", "|---|---:|---:|---:|---:|---:|"]
    for c, n, s, m, u, cf in rows:
        md.append(f"| {LABEL[c]} | {n} | {s} | {m} | {u} | {cf} |")
    md += [f"| **Total** | **{tot['n']}** | **{tot['s']} ({pct(tot['s'], tot['n'])})** | **{tot['m']} ({pct(tot['m'], tot['n'])})** | "
           f"**{tot['u']} ({pct(tot['u'], tot['n'])})** | **{tot['c']} ({pct(tot['c'], tot['n'])})** |", "",
           "## Noise and ranking", "",
           f"- The engines raised **{len(raw)} raw alerts**. After removing duplicates and merging alerts with the same root cause "
           f"in the same function, SolTriage reported **{len(findings)} findings** "
           f"({sev.get('high', 0)} high, {sev.get('medium', 0)} medium, {sev.get('low', 0)} low, {sev.get('info', 0)} informational).",
           f"- **Findings confirmed by both engines point at a labelled vulnerability {pct(hit_conf, len(conf_real))} of the time "
           f"({hit_conf} of {len(conf_real)})**, against {pct(hit_single, len(single))} ({hit_single} of {len(single)}) for findings "
           "from one engine (high, medium and low only). This is why SolTriage ranks confirmed findings first.",
           "- Unmatched findings are not all false positives: the labels cover the vulnerability each contract was collected "
           "for, not every issue in it.", "",
           "## Engine coverage", "", "| Engine | ok | partial | failed | timeout | other |", "|---|---:|---:|---:|---:|---:|"]
    for e, cnt in eng_status.items():
        other = sum(v for k, v in cnt.items() if k not in ("ok", "partial", "error", "timeout"))
        md.append(f"| {e.capitalize()} | {cnt.get('ok', 0)} | {cnt.get('partial', 0)} | {cnt.get('error', 0)} | {cnt.get('timeout', 0)} | {other} |")
    st = settings.get("settings") or {}

    def reason(f, e):
        d = details.get((f, e), "")
        if status[f][e] == "timeout":
            return "hit the hard time limit"
        if "no compiler release" in d:
            return "no official compiler build matches its pragma"
        if "engine crashed" in d:
            return "the engine crashed on it (internal engine error)"
        if "compile error" in d:
            return "compile error"
        return d[:80] or status[f][e]

    fails = [(f, e, reason(f, e)) for f in sorted(status) for e in ("slither", "mythril") if status[f].get(e) not in (None, "ok", "partial")]
    md += ["", "Partial: Mythril used its whole execution limit, so it may have found more with more time. Its findings are counted.",
           "", "Runs that did not finish, reported as such and never as clean:", ""]
    md += [f"- `{f}`: {e.capitalize()}: {why}" for f, e, why in fails] or ["- none"]
    summary["not_finished"] = [{"file": f, "engine": e, "reason": why} for f, e, why in fails]
    md += ["",
           "## Method", "",
           "- Compiler: newest official solc release matching each file's pragma, chosen automatically.",
           f"- Mythril: {st.get('mythril_timeout')} s execution limit per file, {st.get('mythril_tx')} transactions deep. "
           "More time finds more; this run favours a realistic laptop budget.",
           "- Engines: " + ", ".join(f"{n} {v.get('version') or v.get('image') or ''}".strip()
                                     for n, v in (settings.get("engines") or {}).items()) + ".",
           "- A vulnerability is caught when an alert of the same DASP category hits one of its labelled lines in the same file. "
           "Slither alerts that name a whole function count with all of its lines, as Slither reports them.",
           "- A merged SolTriage finding counts with every line its alerts point at, so a confirmed finding can match a label "
           "that the Mythril alert alone, on a neighbouring line of the same function, did not.",
           "- Labels are exact lines. Several categories (bad randomness especially) label the line where a seed is created, while "
           "the engines flag the line where it is used, which is why those counts are low.",
           "- Reproduce: `benchmarks/run_smartbugs.sh` (see the script header).", ""]
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "RESULTS.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(md))
    with open(os.path.join(a.out, "results-summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print("\n".join(md))


if __name__ == "__main__":
    main()
