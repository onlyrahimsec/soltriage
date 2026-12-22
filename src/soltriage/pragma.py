"""Read `pragma solidity` lines and pick a compiler release that satisfies them.

Solidity version pragmas use npm-style ranges: ^0.8.0, >=0.6.0 <0.9.0, 0.4.24, ~0.5.0, 0.8, 0.7.x, ranges joined with ||.
We pick the newest released compiler that satisfies every pragma of the file and of the local files it imports.
"""
import os
import re

_PRAGMA = re.compile(r"pragma\s+solidity\s+([^;]+);")
_IMPORT = re.compile(r"""import\s+(?:[^;'"]*?\bfrom\s+)?["']([^"']+)["']""")
_VERSION = re.compile(r"^v?(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?$")


def vkey(version):
    """'0.8.39' -> (0, 8, 39)."""
    return tuple(int(p) for p in version.split("."))


def strip_comments(source):
    """Remove // and /* */ comments but keep string literals (so `"http://x"` is not cut)."""
    out, i, n = [], 0, len(source)
    while i < n:
        c = source[i]
        if c in "\"'":
            j = i + 1
            while j < n and source[j] != c:
                j += 2 if source[j] == "\\" else 1
            out.append(source[i:j + 1])
            i = j + 1
        elif source.startswith("//", i):
            j = source.find("\n", i)
            i = n if j < 0 else j
        elif source.startswith("/*", i):
            j = source.find("*/", i + 2)
            out.append("\n" * source.count("\n", i, n if j < 0 else j))  # keep line numbers stable
            i = n if j < 0 else j + 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def find_pragmas(source):
    return [" ".join(m.group(1).split()) for m in _PRAGMA.finditer(strip_comments(source))]


def find_imports(source):
    return [m.group(1) for m in _IMPORT.finditer(strip_comments(source))]


def _parse_partial(text):
    m = _VERSION.match(text.strip())
    if not m:
        raise ValueError(f"not a version: {text!r}")
    parts = []
    for g in m.groups():
        if g is None or g in ("x", "X", "*"):
            break
        parts.append(int(g))
    return parts  # 0 to 3 numbers; missing parts are wildcards


def _pad(parts):
    return tuple(parts + [0] * (3 - len(parts)))


def _bump(parts):
    """Upper bound for a partial version: [0, 8] -> (0, 9, 0); [1] -> (2, 0, 0)."""
    p = list(parts)
    p[-1] += 1
    return _pad(p)


def _comparators(op, parts):
    """Turn one comparator into a list of (op, version-tuple) with op in >=, <, <=, >, ==."""
    if not parts:  # '*' or 'x'
        return [(">=", (0, 0, 0))]
    full = len(parts) == 3
    lo = _pad(parts)
    if op == "^":
        if parts[0] > 0 or len(parts) == 1:
            hi = (parts[0] + 1, 0, 0)
        elif parts[1] > 0 or len(parts) == 2:
            hi = (0, parts[1] + 1, 0)
        else:
            hi = (0, 0, parts[2] + 1)
        return [(">=", lo), ("<", hi)]
    if op == "~":
        hi = (parts[0] + 1, 0, 0) if len(parts) == 1 else (parts[0], parts[1] + 1, 0)
        return [(">=", lo), ("<", hi)]
    if op in ("", "="):
        return [("==", lo)] if full else [(">=", lo), ("<", _bump(parts))]
    if op == ">=":
        return [(">=", lo)]
    if op == "<":
        return [("<", lo)]
    if op == ">":
        return [(">", lo)] if full else [(">=", _bump(parts))]
    if op == "<=":
        return [("<=", lo)] if full else [("<", _bump(parts))]
    raise ValueError(f"unknown operator {op!r}")


def parse_range(expr):
    """Parse a pragma expression into OR-groups of AND-comparators. Raises ValueError on syntax it does not know."""
    groups = []
    for alt in expr.split("||"):
        alt = alt.strip()
        if not alt:
            raise ValueError("empty range")
        hy = re.match(r"^(\S+)\s+-\s+(\S+)$", alt)
        if hy:  # hyphen range: 0.4.0 - 0.5.0 (inclusive)
            lo, hi = _parse_partial(hy.group(1)), _parse_partial(hy.group(2))
            upper = [("<=", _pad(hi))] if len(hi) == 3 else [("<", _bump(hi))]
            groups.append([(">=", _pad(lo))] + upper)
            continue
        comps = []
        tokens = re.findall(r"(\^|~|>=|<=|>|<|=)?\s*(v?[\dxX*][\w.*]*)", alt)
        if not tokens:
            raise ValueError(f"cannot read range {alt!r}")
        for op, ver in tokens:
            comps.extend(_comparators(op, _parse_partial(ver)))
        groups.append(comps)
    return groups


_OPS = {">=": lambda a, b: a >= b, "<": lambda a, b: a < b, "<=": lambda a, b: a <= b,
        ">": lambda a, b: a > b, "==": lambda a, b: a == b}


def satisfies(version, expr):
    v = vkey(version) if isinstance(version, str) else version
    return any(all(_OPS[op](v, ref) for op, ref in group) for group in parse_range(expr))


def choose_version(pragmas, available):
    """Newest version in `available` that satisfies every pragma. None if there is none.

    Unreadable pragmas raise ValueError so the caller can tell the user instead of guessing.
    """
    ordered = sorted(set(available), key=vkey, reverse=True)
    for v in ordered:
        if all(satisfies(v, p) for p in pragmas):
            return v
    return None


def collect_pragmas(path, root, remaps=(), _seen=None):
    """Pragmas of a file plus those of the local files it imports (relative imports and remapped/library imports
    that exist under `root`). Returns (pragmas, missing_imports)."""
    seen = _seen if _seen is not None else set()
    path = os.path.normpath(path)
    if path in seen:
        return [], []
    seen.add(path)
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            src = f.read()
    except OSError:
        return [], [path]
    pragmas, missing = find_pragmas(src), []
    for imp in find_imports(src):
        target = resolve_import(imp, path, root, remaps)
        if target is None:
            missing.append(imp)
            continue
        p, m = collect_pragmas(target, root, remaps, seen)
        pragmas.extend(p)
        missing.extend(m)
    # keep order, drop duplicates
    return list(dict.fromkeys(pragmas)), list(dict.fromkeys(missing))


def resolve_import(imp, importer, root, remaps=()):
    """Find the file an import points to, the way solc would with base path = root. None if not found."""
    candidates = []
    if imp.startswith("./") or imp.startswith("../"):
        candidates.append(os.path.join(os.path.dirname(importer), imp))
    else:
        for remap in remaps:
            prefix, _, target = remap.partition("=")
            prefix = prefix.split(":")[-1]  # drop optional context
            if prefix and imp.startswith(prefix):
                candidates.append(os.path.join(root, target + imp[len(prefix):]))
        candidates += [os.path.join(root, imp), os.path.join(root, "node_modules", imp), os.path.join(root, "lib", imp)]
    for c in candidates:
        if os.path.isfile(c):
            return os.path.normpath(c)
    return None
