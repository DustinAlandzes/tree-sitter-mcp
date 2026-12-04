"""Intraprocedural backward/forward def-use slice, extended one level via callers."""
from __future__ import annotations

import re

from .callgraph import callers_of
from .index import Index, FileIndex
from .sinks import RULES

SOURCE_RX = re.compile(
    r"\binput\(|\braw_input\(|\brequest\.|\breq\.|\bos\.environ|\bgetenv\(|\bsys\.argv|\bprocess\.(env|argv)"
    r"|\.(GET|POST|args|form|values|cookies|headers|files|query|params|body)\b|\.read(Line|lines)?\(|readFileSync\(|"
    r"\blocation\.(search|hash|href)|document\.(cookie|URL|referrer)|\bwindow\.name|\.recv\(|\.getParameter\(")
FREE_SOURCES = {"request", "req", "argv", "environ", "event", "ctx", "params", "query", "body", "args"}
SANITIZER_RX = re.compile(
    r"shlex\.quote|\bquote\(|escape|sanitiz|\bint\(|\bfloat\(|parseInt|Number\(|realpath|secure_filename|"
    r"normpath|abspath|startswith\(|isalnum|isdigit|fullmatch|validate|safe_load|bleach|DOMPurify|encodeURI|"
    r"parameteri|\?\s*,|%s.*,\s*\(|literal_eval|resolve\(")


def _short(fi: FileIndex, line: int, width: int = 100) -> str:
    return fi.src(line, width)


def _seeds(fi: FileIndex, line: int, func: str):
    calls = [c for c in fi.calls if c.line == line]
    sink_calls = [c for c in calls if any(rx.search(c.callee) for _, rx in RULES.values()) and c.all_uses]
    chosen = sink_calls or [c for c in calls if c.all_uses]
    if chosen:
        return set().union(*(c.all_uses for c in chosen))
    ds = [d for d in fi.defs if d.line == line and d.text != "PARAM"]
    if ds:
        return set().union(*(d.uses for d in ds))
    return set()


def _resolve_line(fi: FileIndex, target: str, direction: str):
    t = str(target).strip()
    if re.fullmatch(r"\d+", t):
        return int(t), None
    cands = [c for c in fi.calls if c.name == t or c.callee == t]
    if cands:
        cands.sort(key=lambda c: (not any(c.args), c.line))
        return cands[0].line, None
    ds = [d for d in fi.defs if t in d.targets and d.text != "PARAM"]
    if ds:
        return (ds[-1].line if direction == "backward" else ds[0].line), t
    return None, t


def get_taint_slice(idx: Index, file: str, line_or_symbol: str, direction: str = "backward",
                    max_lines: int = 40) -> str:
    if direction not in ("backward", "forward"):
        return "direction must be 'backward' or 'forward'"
    max_lines = max(5, min(int(max_lines), 200))
    p = idx.confine(file)
    if not p.is_file() or p.suffix not in (".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"):
        return f"not a supported source file: {file}; use find_sinks to locate candidates"
    fi = idx.file(p)
    line, var = _resolve_line(fi, line_or_symbol, direction)
    if line is None:
        return f"'{line_or_symbol}' not found in {file}; pass a line number from find_sinks"
    f = fi.func_at(line)
    fname = f.name if f else "<module>"
    lo, hi = (f.start, f.end) if f else (1, len(fi.lines))
    defs = [d for d in fi.defs if lo <= d.line <= hi]
    if direction == "backward":
        body = _backward(idx, fi, f, fname, defs, line, var)
    else:
        body = _forward(fi, defs, line, var)
    head = f"fn {fname} {lo}-{hi}"
    lines = body["lines"]
    out = [head]
    shown = lines[:max_lines]
    out.extend(shown)
    if len(lines) > max_lines:
        out.append(f"+{len(lines) - max_lines} more lines truncated, raise max_lines=")
    out.extend(body["notes"])
    return "\n".join(out)


def _backward(idx, fi, f, fname, defs, line, var):
    seeds = {var} if var else _seeds(fi, line, fname)
    need = [(s, line) for s in sorted(seeds)]
    seen_vars: set[tuple[str, int]] = set()
    slice_lines: dict[int, str] = {line: _short(fi, line)}
    notes: list[str] = []
    params_hit: list[str] = []
    param_set = set(f.params) if f else set()
    while need:
        v, at = need.pop()
        if (v, at) in seen_vars:
            continue
        seen_vars.add((v, at))
        ds = [d for d in defs if v in d.targets and d.text != "PARAM" and d.line <= at]
        if ds:
            for d in ds:
                if d.line not in slice_lines:
                    slice_lines[d.line] = _short(fi, d.line)
                txt = d.text
                if SOURCE_RX.search(txt):
                    notes.append(f"SRC: {d.line} {SOURCE_RX.search(txt).group(0).strip('(').rstrip('.')}")
                if SANITIZER_RX.search(txt):
                    notes.append(f"SANITIZER?: {d.line} {SANITIZER_RX.search(txt).group(0)}")
                for u in sorted(d.uses):
                    need.append((u, d.line))
        elif v in param_set:
            if v not in params_hit:
                params_hit.append(v)
        elif v in FREE_SOURCES:
            notes.append(f"SRC: free var '{v}'")
    # sanitizer or source on the sink line itself
    txt = fi.lines[line - 1] if line <= len(fi.lines) else ""
    m = SOURCE_RX.search(txt)
    if m:
        notes.append(f"SRC: {line} {m.group(0).strip('(')}")
    m = SANITIZER_RX.search(txt)
    if m:
        notes.append(f"SANITIZER?: {line} {m.group(0)}")
    if f and f.start not in slice_lines and params_hit:
        slice_lines[f.start] = _short(fi, f.start)
    for pn in params_hit:
        notes.append(f"SRC: param '{pn}' of {fname}")
        # one level interprocedural
        try:
            pos = f.params.index(pn)
        except ValueError:
            continue
        _, calls = callers_of(idx, f.name, f.cls)
        shown = 0
        for c, cfi in calls:
            if shown >= 3:
                notes.append(f"  +{len(calls) - 3} more callers, use get_callers")
                break
            if pos < len(c.args):
                a = ", ".join(sorted(c.args[pos])) or "const"
                notes.append(f"  CALLER {cfi.rel}:{c.line} arg{pos}<-{a}: {_short(cfi, c.line, 80)}")
                shown += 1
    uniq: list[str] = []
    for n in notes:
        if n not in uniq:
            uniq.append(n)
    if any(n.startswith("SRC: ") and not n.startswith("SRC: free") for n in uniq):
        uniq = [n for n in uniq if not n.startswith("SRC: free")]
    return {"lines": [f"{k}: {v}" for k, v in sorted(slice_lines.items())], "notes": uniq}


def _forward(fi, defs, line, var):
    tainted: set[str] = set()
    if var:
        tainted.add(var)
    else:
        for d in defs:
            if d.line == line and d.text != "PARAM":
                tainted |= d.targets
        if not tainted:
            for d in defs:
                if d.line == line:
                    tainted |= d.targets
    slice_lines: dict[int, str] = {line: _short(fi, line)}
    notes: list[str] = []
    changed = True
    while changed:
        changed = False
        for d in defs:
            if d.line > line and d.text != "PARAM" and d.uses & tainted and not d.targets <= tainted:
                tainted |= d.targets
                slice_lines[d.line] = _short(fi, d.line)
                changed = True
    for c in fi.calls:
        if c.line >= line and c.all_uses & tainted and c.line not in slice_lines:
            slice_lines[c.line] = _short(fi, c.line)
            if any(rx.search(c.callee) for _, rx in RULES.values()):
                notes.append(f"SINK?: {c.line} {c.callee}")
    return {"lines": [f"{k}: {v}" for k, v in sorted(slice_lines.items())], "notes": notes}
