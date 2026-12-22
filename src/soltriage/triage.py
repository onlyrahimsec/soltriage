"""Turn raw engine alerts into a short list of findings a tester can act on.

1. drop alerts inside dependencies (node_modules, lib) unless asked to keep them
2. drop exact duplicates (the same file scanned through an import, the same alert twice)
3. group alerts with the same root cause in the same function: e.g. Slither 'reentrancy-eth' plus Mythril's
   'State access after external call' in withdraw() become one finding, confirmed by both engines
4. rank: severity, then confirmed-by-both, then confidence, then location
"""
import hashlib

from . import knowledge as K

DEP_DIRS = ("node_modules/", "lib/", ".deps/")


def is_dependency(path):
    p = "/" + path.replace("\\", "/").lstrip("./")
    return any(f"/{d}" in p for d in DEP_DIRS)


def _dedupe_key(r):
    return (r["engine"], r["rule"], r["file"], tuple(r["lines"]), r.get("signature") or r.get("function"), r.get("rule_title"))


def group_key(r, index):
    """Alerts with the same key describe one issue. Function scope comes from our source index, so a one-line
    Mythril alert and a whole-function Slither alert land in the same group."""
    fam = K.family(r["category"])
    fn = None
    ix = index.get(r["file"])
    lines = r["lines"] or ([r["span"][0]] if r.get("span") else [])
    if ix is not None and lines:
        fn = ix.function_at(lines[0])
    elif ix is not None and r.get("function"):
        fn = ix.find(r.get("contract"), r["function"])
    if fn is not None:
        return (r["file"], fam, "fn", fn["contract"], fn["start"])
    if r.get("function") and r.get("contract"):
        return (r["file"], fam, "named", r["contract"], r["function"])
    return (r["file"], fam, "line", r["rule"], lines[0] if lines else 0)


def triage(raw, index, include_deps=False):
    """raw: list of engine alerts with paths already relative to the report base.
    index: {path: SourceIndex}. Returns (findings, stats)."""
    stats = {"raw_alerts": len(raw), "dependency_alerts_hidden": 0, "duplicates_removed": 0}
    kept, seen = [], set()
    for r in raw:
        if not include_deps and (r.get("is_dependency") or is_dependency(r["file"])):
            stats["dependency_alerts_hidden"] += 1
            continue
        k = _dedupe_key(r)
        if k in seen:
            stats["duplicates_removed"] += 1
            continue
        seen.add(k)
        kept.append(r)

    groups = {}
    for r in kept:
        groups.setdefault(group_key(r, index), []).append(r)

    findings = []
    for key, items in groups.items():
        items.sort(key=lambda r: (K.SEV_RANK[r["severity"]], r["engine"] != "slither", K.CONF_RANK[r["confidence"]]))
        lead = items[0]
        engines = sorted({r["engine"] for r in items})
        severity = lead["severity"]
        confirmed = len(engines) > 1
        if confirmed:
            confidence = "high"
        else:
            confidence = min((r["confidence"] for r in items), key=lambda c: K.CONF_RANK[c])
        info = K.category_info(lead["category"])
        ix = index.get(lead["file"])
        lines = sorted({l for r in items for l in r["lines"]})
        fn = None
        if ix is not None and lines:
            fn = ix.function_at(lines[0])
        elif ix is not None and lead.get("function"):
            fn = ix.find(lead.get("contract"), lead["function"])
            lines = [fn["start"]] if fn else lines
        contract = (fn or {}).get("contract") or lead.get("contract")
        function = (fn or {}).get("name") or lead.get("function")
        where = f"{contract}.{function}()" if (contract and function) else (contract or "")
        title = info["title"] if len(items) > 1 or lead["engine"] == "mythril" else lead["rule_title"]
        if lead["category"] in ("code-quality", "gas", "other", "compiler", "assembly"):
            title = lead["rule_title"]
        elif engines == ["mythril"] and K.family(lead["category"]) == "reentrancy":
            title = lead["rule_title"]  # SWC-107 covers several patterns; Mythril's own wording is more exact
        swc = sorted({s for r in items for s in K.category_info(r["category"])["swc"]})
        refs, seen_refs = [], set()
        for r in items:
            if r.get("url") and r["url"] not in seen_refs:
                seen_refs.add(r["url"])
                refs.append({"label": f"{r['engine'].capitalize()}: {r['rule']}", "url": r["url"]})
        for s in swc:
            u = K.SWC_URL.format(s)
            if u not in seen_refs:
                seen_refs.add(u)
                refs.append({"label": s, "url": u})
        # stable across runs: no line numbers when the finding sits in a named function
        fp_src = "|".join([lead["file"], K.family(lead["category"]), contract or "", function or "",
                           "" if function else f"{lead['rule']}:{lines[0] if lines else 0}"])
        findings.append({
            "id": None, "fingerprint": hashlib.sha1(fp_src.encode()).hexdigest()[:16],
            "title": title, "where": where, "category": lead["category"], "dasp": info["dasp"], "swc": swc,
            "severity": severity, "confidence": confidence, "confirmed": confirmed, "engines": engines,
            "file": lead["file"], "line": (lead["lines"] or lines or [0])[0], "lines": lines,
            "contract": contract, "function": function,
            "description": lead["message"], "recommendation": info["fix"], "references": refs,
            "evidence": [{k: r.get(k) for k in ("engine", "rule", "rule_title", "engine_severity", "confidence", "lines",
                                                  "message", "tx_sequence", "code") if r.get(k) not in (None, [], "")}
                         for r in items],
        })
    findings.sort(key=lambda f: (K.SEV_RANK[f["severity"]], not f["confirmed"], K.CONF_RANK[f["confidence"]],
                                 f["file"], f["line"]))
    width = max(3, len(str(len(findings))))
    for n, f in enumerate(findings, 1):
        f["id"] = f"ST-{n:0{width}d}"
    stats["findings"] = len(findings)
    stats["confirmed"] = sum(1 for f in findings if f["confirmed"])
    return findings, stats


def summarize(findings):
    out = {s: 0 for s in K.SEVERITIES}
    for f in findings:
        out[f["severity"]] += 1
    return out
