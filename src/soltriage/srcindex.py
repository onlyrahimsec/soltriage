"""Light Solidity source index: which contract and function each line belongs to.

Used to group engine alerts that point at the same function, even when one engine gives a single line and the
other the whole function, and to show code snippets in reports. It does not need the compiler.
"""
import re

from .pragma import strip_comments

_CONTAINER = re.compile(r"\b(contract|library|interface)\s+([A-Za-z_$][\w$]*)")
# named function | constructor/fallback/receive | modifier | unnamed function (pre-0.6 fallback)
_FUNC = re.compile(r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\(|\b(constructor|fallback|receive)\s*\(|\bmodifier\s+([A-Za-z_$][\w$]*)"
                   r"|\bfunction\s*\(")


def _blank_strings(text):
    """Replace string contents with spaces so braces inside strings do not count (keeps positions)."""
    out, i, n = list(text), 0, len(text)
    while i < n:
        c = text[i]
        if c in "\"'":
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":
                if text[j] == "\\":
                    out[j] = " "
                    j += 1
                    if j < n:
                        out[j] = " "
                    j += 1
                    continue
                out[j] = " "
                j += 1
            i = j + 1
        else:
            i += 1
    return "".join(out)


def _match_brace(text, open_pos):
    depth = 0
    for k in range(open_pos, len(text)):
        if text[k] == "{":
            depth += 1
        elif text[k] == "}":
            depth -= 1
            if depth == 0:
                return k
    return len(text) - 1


class SourceIndex:
    def __init__(self, source):
        self.source = source
        self.lines = source.splitlines()
        text = _blank_strings(strip_comments(source))
        self._line_starts = [0]
        for m in re.finditer("\n", text):
            self._line_starts.append(m.end())
        self.containers = []   # (name, start_line, end_line)
        self.functions = []    # dict(contract, name, kind, start, end)
        for m in _CONTAINER.finditer(text):
            brace = text.find("{", m.end())
            semi = text.find(";", m.end())
            if brace < 0 or (0 <= semi < brace):
                continue
            end = _match_brace(text, brace)
            self.containers.append((m.group(2), self._line(m.start()), self._line(end)))
        for m in _FUNC.finditer(text):
            kind = "modifier" if m.group(3) else (m.group(2) or "function")
            name = m.group(1) or m.group(2) or m.group(3) or "fallback"
            # body starts at the first '{' after the parameter list, unless a ';' (declaration only) comes first
            depth, k = 0, m.end() - 1
            while k < len(text):
                ch = text[k]
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                elif depth == 0 and ch in "{;":
                    break
                k += 1
            if k >= len(text) or text[k] == ";":
                continue
            end = _match_brace(text, k)
            start_line = self._line(m.start())
            self.functions.append({"contract": self.contract_at(start_line), "name": name, "kind": kind,
                                   "start": start_line, "end": self._line(end)})

    def _line(self, pos):
        lo, hi = 0, len(self._line_starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if self._line_starts[mid] <= pos:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1

    def contract_at(self, line):
        best = None
        for name, s, e in self.containers:
            if s <= line <= e and (best is None or s >= best[1]):
                best = (name, s, e)
        return best[0] if best else None

    def function_at(self, line):
        """Innermost function (or modifier/constructor) that contains `line`, or None."""
        best = None
        for f in self.functions:
            if f["start"] <= line <= f["end"] and (best is None or f["start"] >= best["start"]):
                best = f
        return best

    def find(self, contract, name):
        """Function by contract and name (for alerts that carry a name but no usable line)."""
        hits = [f for f in self.functions if f["name"] == name and (contract is None or f["contract"] == contract)]
        return hits[0] if len(hits) == 1 else None

    def snippet(self, lines, context=2, limit=14):
        """A few source lines around the given line numbers, for reports."""
        if not lines or not self.lines:
            return None
        lo = max(1, min(lines) - context)
        hi = min(len(self.lines), max(lines) + context)
        if hi - lo + 1 > limit:
            hi = lo + limit - 1
        return {"start": lo, "lines": self.lines[lo - 1:hi], "highlight": sorted(set(l for l in lines if lo <= l <= hi))}
