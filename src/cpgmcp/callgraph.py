"""Name-based call graph with simple import hints."""
from __future__ import annotations

from .index import Index


def _split(symbol: str) -> tuple[str, str]:
    parts = symbol.replace("::", ".").split(".")
    return ".".join(parts[:-1]), parts[-1]


def callers_of(idx: Index, name: str, qual: str = ""):
    """Return list of (Call, FileIndex) whose callee last segment == name, import-filtered."""
    defs = [f for fi in idx.all_files() for f in fi.funcs if f.name == name]
    if qual:
        q = qual.split(".")
        narrowed = [d for d in defs if d.cls == q[-1] or q[-1] in d.file.replace("/", ".")]
        if narrowed:
            defs = narrowed
    res = []
    for fi in idx.all_files():
        for c in fi.calls:
            if c.name != name:
                continue
            if qual and "." in c.callee and not c.callee.rsplit(".", 1)[0].endswith(qual.split(".")[-1]) \
                    and c.callee.split(".")[0] not in ("self", "this", "cls"):
                # qualified call to a different receiver; keep only if the receiver is a known import alias
                if not any(qual.split(".")[-1] in imp for imp in fi.imports):
                    continue
            res.append((c, fi))
    return defs, res


def get_callers(idx: Index, symbol: str, depth: int = 2, limit: int = 30) -> str:
    symbol = symbol.strip()
    if not symbol:
        return "empty symbol; pass a function name like 'run_cmd' or 'Cls.method'"
    depth = max(1, min(int(depth), 4))
    limit = max(1, min(int(limit), 100))
    qual, name = _split(symbol)
    defs, _ = callers_of(idx, name, qual)
    out: list[str] = []
    total = 0
    seen = {name}

    def walk(nm: str, ql: str, d: int, indent: int):
        nonlocal total
        _, calls = callers_of(idx, nm, ql)
        rows = sorted({(fi.rel, c.line, c.func) for c, fi in calls})
        for rel, line, fn in rows:
            total += 1
            if len(out) < limit:
                out.append(f"{'  ' * indent}{rel}:{line} {fn}")
            if d > 1 and fn not in ("<module>", "<anon>") and fn not in seen:
                seen.add(fn)
                walk(fn, "", d - 1, indent + 1)

    walk(name, qual, depth, 0)
    head = f"{name}: {len(defs)} def(s)" + (f", AMBIGUOUS across {len({d.file for d in defs})} files; qualify as Cls.{name}" if len(defs) > 1 else "")
    if not defs:
        head = f"{name}: no def found (external or dynamic)"
    if not out:
        return head + "\nno callers found by name"
    if total > len(out):
        out.append(f"+{total - len(out)} more, lower depth= or raise limit=")
    return head + "\n" + "\n".join(out)
