"""CodeQL backend for Python and JavaScript/TypeScript.

Databases and SARIF results are cached per checkout under CPGMCP_CACHE
(default ~/.cache/cpgmcp). The bundle ships the query packs used here, so no
`codeql pack download` is needed; with a bare CLI the first analyze needs network
access to fetch codeql/<lang>-queries and fails with a short error when offline.
"""
from __future__ import annotations

import fcntl
import contextlib
import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Callable

from .index import Index
from .sinks import KINDS, RULES
from .taint import get_taint_slice as _ts_slice

# language id -> (file suffixes, security suite)
LANGS: dict[str, tuple[tuple[str, ...], str]] = {
    "python": ((".py",), "codeql/python-queries:codeql-suites/python-security-extended.qls"),
    "javascript-typescript": ((".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"),
                             "codeql/javascript-queries:codeql-suites/javascript-security-extended.qls"),
}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".tox", ".mypy_cache"}

# rule id suffix (after "<lang>/") -> kind
RULE_KIND = {
    "command-line-injection": "shell", "shell-command-injection-from-environment": "shell",
    "indirect-command-line-injection": "shell", "shell-command-constructed-from-input": "shell",
    "code-injection": "exec", "unsafe-eval": "exec", "eval-like-call": "exec", "bad-code-sanitization": "exec",
    "unsafe-deserialization": "deser", "unsafe-deserialization-with-flow": "deser",
    "sql-injection": "sql", "nosql-injection": "sql",
    "path-injection": "path", "zipslip": "path", "tarslip": "path", "http-to-file-access": "path",
    "full-ssrf": "ssrf", "partial-ssrf": "ssrf", "request-forgery": "ssrf",
    "xxe": "xxe", "xxe-local-file": "xxe",
    "redos": "regex", "polynomial-redos": "regex", "regex-injection": "regex", "regexp-injection": "regex",
    "url-redirection": "redirect", "server-side-unvalidated-url-redirection": "redirect",
    "client-side-unvalidated-url-redirection": "redirect",
    "jinja2/autoescape-false": "template", "template-injection": "template",
    "template-object-injection": "template", "server-side-template-injection": "template",
    "reflective-xss": "xss", "stored-xss": "xss", "xss": "xss", "xss-through-dom": "xss",
    "reflected-xss": "xss", "html-constructed-from-input": "xss", "unsafe-html-construction": "xss",
}
CWE_KIND = {
    78: "shell", 77: "shell", 88: "shell", 94: "exec", 95: "exec", 502: "deser", 89: "sql", 943: "sql",
    22: "path", 23: "path", 36: "path", 73: "path", 99: "path", 918: "ssrf", 611: "xxe", 776: "xxe",
    730: "regex", 400: "regex", 1333: "regex", 601: "redirect", 1336: "template",
    79: "xss", 80: "xss", 116: "xss",
}
WEIGHT = {k: v[0] for k, v in RULES.items()} | {"xss": 8}

Runner = Callable[[list[str]], "tuple[int, str, str]"]


class CodeQLError(RuntimeError):
    pass


def default_runner(args: list[str], timeout: int = 600) -> tuple[int, str, str]:
    env = None
    home = Path.home()
    if not os.access(home / ".codeql", os.W_OK) and not os.access(home, os.W_OK):
        # CodeQL writes a compile cache under ~/.codeql; redirect it when HOME is read-only
        env = {**os.environ, "HOME": str(cache_dir() / "home")}
        (cache_dir() / "home").mkdir(parents=True, exist_ok=True)
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        raise CodeQLError(f"codeql timed out after {timeout}s: {' '.join(args[1:3])}") from None
    return p.returncode, p.stdout, p.stderr


def find_cli(root: Path | None = None) -> str | None:
    """Locate the codeql CLI. The audited checkout (`root`) and the current directory are never
    searched: they hold untrusted code. `root` is accepted only for call compatibility."""
    env = os.environ.get("CPGMCP_CODEQL")
    if env:
        return env if Path(env).is_file() else None
    found = shutil.which("codeql")
    if found:
        return found
    for base in Path(__file__).resolve().parents:
        c = base / ".tools" / "codeql" / "codeql"
        if c.is_file():
            return str(c)
    return None


def cache_dir() -> Path:
    return Path(os.environ.get("CPGMCP_CACHE") or Path.home() / ".cache" / "cpgmcp")


def manifest(root: Path, lang: str) -> list[tuple[str, int, int]]:
    suffixes = LANGS[lang][0]
    rows = []
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in SKIP_DIRS)
        for fn in sorted(fns):
            if fn.endswith(suffixes):
                p = Path(dp) / fn
                try:
                    st = p.stat()
                except OSError:
                    continue
                rows.append((p.relative_to(root).as_posix(), st.st_mtime_ns, st.st_size))
    return rows


def cache_key(root: Path, lang: str) -> str:
    h = hashlib.sha256()
    h.update(str(root.resolve()).encode())
    h.update(b"\0" + lang.encode())
    for row in manifest(root, lang):
        h.update(("\0%s:%d:%d" % row).encode())
    return h.hexdigest()[:20]


def detect_languages(root: Path) -> list[str]:
    counts = {l: 0 for l in LANGS}
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            for l, (sfx, _) in LANGS.items():
                if fn.endswith(sfx):
                    counts[l] += 1
    return [l for l, n in sorted(counts.items(), key=lambda kv: -kv[1]) if n]


def lang_for_file(path: str) -> str | None:
    for l, (sfx, _) in LANGS.items():
        if path.endswith(sfx):
            return l
    return None


# ---------------------------------------------------------------- SARIF reduction

def _loc(loc: dict) -> tuple[str, int]:
    pl = loc.get("physicalLocation", loc)
    uri = pl.get("artifactLocation", {}).get("uri", "")
    return uri.removeprefix("file://"), int(pl.get("region", {}).get("startLine", 0))


def _rules(run: dict) -> dict[str, dict]:
    rules = {}
    drv = run.get("tool", {}).get("driver", {})
    for r in drv.get("rules", []):
        rules[r["id"]] = r
    for ext in run.get("tool", {}).get("extensions", []):
        for r in ext.get("rules", []):
            rules.setdefault(r["id"], r)
    return rules


def rule_kind(rule_id: str, tags: list[str] | None = None) -> str | None:
    tail = rule_id.split("/", 1)[1] if "/" in rule_id else rule_id
    if tail in RULE_KIND:
        return RULE_KIND[tail]
    for t in tags or []:
        m = re.search(r"cwe-(\d+)", t.lower())
        if m and int(m.group(1)) in CWE_KIND:
            return CWE_KIND[int(m.group(1))]
    return None


def parse_sarif(text: str) -> list[dict]:
    """Return [{rule, kind, sev, file, line, msg, flows}] for results that map to a known kind.
    flows: list of [(file, line, text)] steps, source first."""
    data = json.loads(text)
    out = []
    for run in data.get("runs", []):
        rules = _rules(run)
        for res in run.get("results", []):
            rid = res.get("ruleId", "")
            rule = rules.get(rid, {})
            props = rule.get("properties", {})
            kind = rule_kind(rid, props.get("tags"))
            if not kind or not res.get("locations"):
                continue
            f, ln = _loc(res["locations"][0])
            flows = []
            for cf in res.get("codeFlows", []):
                for tf in cf.get("threadFlows", []):
                    steps = []
                    for tl in tf.get("locations", []):
                        l = tl.get("location", {})
                        sf, sl = _loc(l)
                        snip = l.get("physicalLocation", {}).get("region", {}).get("snippet", {}).get("text", "")
                        steps.append((sf, sl, (snip or l.get("message", {}).get("text", "")).strip()))
                    if steps:
                        flows.append(steps)
            try:
                sev = float(props.get("security-severity", 0))
            except (TypeError, ValueError):
                sev = 0.0
            out.append({"rule": rid, "kind": kind, "sev": sev, "file": f, "line": ln,
                        "msg": res.get("message", {}).get("text", ""), "flows": flows})
    return out


_IDENT = re.compile(r"^[A-Za-z_$][\w$]*$")

# One static query per language dumps every def and call as (kind, file, line, enclosing fn, name).
# It runs once per database and the decoded rows are cached next to the database.
Q_PY = """import python
predicate row(string kind, string file, int line, string fn, string name) {
  exists(Function f | kind = "def" and name = f.getName() and fn = name and
    file = f.getLocation().getFile().getRelativePath() and line = f.getLocation().getStartLine())
  or
  exists(Call c, Scope s | s = c.getScope() and kind = "call" and
    (name = c.getFunc().(Name).getId() or name = c.getFunc().(Attribute).getName()) and
    file = c.getLocation().getFile().getRelativePath() and line = c.getLocation().getStartLine() and
    (if s instanceof Function then fn = s.(Function).getName() else fn = "<module>"))
}
from string kind, string file, int line, string fn, string name
where row(kind, file, line, fn, name)
select kind, file, line, fn, name
"""
Q_JS = """import javascript
predicate row(string kind, string file, int line, string fn, string name) {
  exists(Function f | kind = "def" and name = f.getName() and name != "" and fn = name and
    file = f.getLocation().getFile().getRelativePath() and line = f.getLocation().getStartLine())
  or
  exists(InvokeExpr c | kind = "call" and name = c.getCalleeName() and
    file = c.getFile().getRelativePath() and line = c.getLocation().getStartLine() and
    (if exists(c.getEnclosingFunction()) then
       (if c.getEnclosingFunction().getName() = "" then fn = "<anon>" else fn = c.getEnclosingFunction().getName())
     else fn = "<module>"))
}
from string kind, string file, int line, string fn, string name
where row(kind, file, line, fn, name)
select kind, file, line, fn, name
"""
QL_PACKS = {"python": ("codeql/python-all", Q_PY), "javascript-typescript": ("codeql/javascript-all", Q_JS)}


def _csv_rows(text: str) -> list[list[str]]:
    import csv
    import io
    return [r for r in csv.reader(io.StringIO(text)) if r]


# ---------------------------------------------------------------- backend

class CodeQLBackend:
    name = "codeql"

    def __init__(self, index: Index, runner: Runner | None = None, cli: str | None = None,
                 cache: Path | None = None):
        self.index = index
        self.root = index.root
        self._run = runner or default_runner
        self._cli = cli
        self._cache = Path(cache) if cache else None
        self._sarif: dict[str, list[dict]] = {}
        self._graph_rows: list | None = None

    # ---- plumbing
    @property
    def cli(self) -> str:
        if self._cli is None:
            self._cli = find_cli(self.root)
        if not self._cli:
            raise CodeQLError("codeql CLI not found; set CPGMCP_CODEQL or put codeql on PATH")
        return self._cli

    @property
    def cache(self) -> Path:
        return self._cache or cache_dir()

    def _exec(self, *args: str) -> str:
        rc, out, err = self._run([self.cli, *args])
        if rc != 0:
            tail = (err or out).strip().splitlines()[-1:] or ["unknown error"]
            raise CodeQLError(f"codeql {args[0]} {args[1] if len(args) > 1 else ''} failed: {tail[0][:120]}")
        return out

    @contextlib.contextmanager
    def _lock(self, key: str):
        self.cache.mkdir(parents=True, exist_ok=True)
        with open(self.cache / f"{key}.lock", "w") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh, fcntl.LOCK_UN)

    def _prune(self, lang: str, keep: str) -> None:
        """Remove databases of earlier manifests for the same (root, lang)."""
        for meta in self.cache.glob("*/cpgmcp-meta.json"):
            if meta.parent.name == keep:
                continue
            try:
                m = json.loads(meta.read_text())
            except (OSError, ValueError):
                continue
            if m.get("root") == str(self.root.resolve()) and m.get("lang") == lang:
                shutil.rmtree(meta.parent, ignore_errors=True)

    def db_for(self, lang: str) -> Path:
        """Return the database dir for lang, building it once per (root, lang, file manifest).
        A database counts as complete only once cpgmcp-meta.json exists, which is written after
        `database create` succeeds. Builds on one key are serialized with a file lock."""
        key = cache_key(self.root, lang)
        db = self.cache / key
        done = db / "cpgmcp-meta.json"
        if done.is_file():
            return db
        with self._lock(key):
            if done.is_file():  # another process finished while we waited
                return db
            if db.exists():
                shutil.rmtree(db, ignore_errors=True)
            self._exec("database", "create", str(db), f"--language={lang}", f"--source-root={self.root}",
                       "--build-mode=none", "--overwrite")
            done.write_text(json.dumps({"root": str(self.root.resolve()), "lang": lang}))
            self._prune(lang, key)
        return db

    def sarif_for(self, lang: str) -> list[dict]:
        db = self.db_for(lang)
        key = str(db)
        if key in self._sarif:
            return self._sarif[key]
        sf = db / "cpgmcp-results.sarif"
        if not sf.is_file():
            self._exec("database", "analyze", str(db), LANGS[lang][1], "--format=sarif-latest",
                       f"--output={sf}", "--sarif-add-snippets", "--threads=0")
        self._sarif[key] = parse_sarif(sf.read_text())
        return self._sarif[key]

    def _all(self) -> list[dict]:
        langs = detect_languages(self.root)
        if not langs:
            return []
        res: list[dict] = []
        for l in langs:
            res.extend(self.sarif_for(l))
        return res

    def _fn_callee(self, rel: str, line: int) -> tuple[str, str]:
        try:
            fi = self.index.file(self.index.confine(rel))
        except Exception:
            fi = None
        if not fi:
            return "<module>", "?"
        f = fi.func_at(line)
        calls = [c for c in fi.calls if c.line == line]
        hit = [c for c in calls if any(rx.search(c.callee) for _, rx in RULES.values())] or calls
        return (f.name if f else "<module>"), (hit[0].callee if hit else "?")

    # ---- tools
    def find_sinks(self, path: str = ".", kinds: list[str] | None = None, limit: int = 30) -> str:
        bad = [k for k in (kinds or []) if k not in KINDS]
        if bad:
            return f"unknown kinds {bad}; valid: {','.join(KINDS)}"
        limit = max(1, min(int(limit), 100))
        base = self.index.confine(path)
        prefix = "" if base == self.root else self.index.rel(base)
        rows = []
        for r in self._all():
            if kinds and r["kind"] not in kinds:
                continue
            if prefix and not (r["file"] == prefix or r["file"].startswith(prefix.rstrip("/") + "/")):
                continue
            rows.append(r)
        if not rows:
            return "no sinks with non-constant args" + (f" for kinds={kinds}" if kinds else "")
        rows.sort(key=lambda r: (-WEIGHT.get(r["kind"], 0), -r["sev"], r["file"], r["line"]))
        seen, lines = set(), []
        for r in rows:
            key = (r["file"], r["line"], r["kind"])
            if key in seen:
                continue
            seen.add(key)
            fn, callee = self._fn_callee(r["file"], r["line"])
            lines.append(f"{r['file']}:{r['line']} {fn} {r['kind']} {callee}")
        shown = lines[:limit]
        if len(lines) > limit:
            shown.append(f"+{len(lines) - limit} more, narrow with kinds= or path=")
        return "\n".join(shown)

    def get_taint_slice(self, file: str, line_or_symbol: str, direction: str = "backward",
                        max_lines: int = 40) -> str:
        if direction not in ("backward", "forward"):
            return "direction must be 'backward' or 'forward'"
        max_lines = max(5, min(int(max_lines), 200))
        p = self.index.confine(file)
        rel = self.index.rel(p) if p.is_file() else file
        lang = lang_for_file(rel)
        if not p.is_file() or not lang:
            return f"not a supported source file: {file}; use find_sinks to locate candidates"
        t = str(line_or_symbol).strip()
        flows = []
        for r in self.sarif_for(lang):
            for steps in r["flows"]:
                end = steps[0] if direction == "forward" else steps[-1]
                if end[0] != rel:
                    continue
                if t.isdigit():
                    ok = end[1] == int(t)
                else:
                    fn, callee = self._fn_callee(end[0], end[1])
                    ok = t in (fn, callee, callee.rsplit('.', 1)[-1]) or bool(re.search(r"\b%s\b" % re.escape(t), end[2]))
                if ok:
                    flows.append((r, steps))
        if not flows:
            fb = _ts_slice(self.index, file, line_or_symbol, direction, max_lines)
            return f"no codeql flow at {rel}:{t} (ts-fallback)\n{fb}"
        r, steps = flows[0]
        lines, last = [], None
        for f, ln, txt in steps:
            if (f, ln) == last:
                continue
            last = (f, ln)
            lines.append(f"{'SRC ' if not lines else ''}{f}:{ln} {self._src(f, ln) or txt[:100]}")
        out = [f"flow {r['rule']} {r['kind']}"]
        out.extend(lines[:max_lines])
        if len(lines) > max_lines:
            out.append(f"+{len(lines) - max_lines} more lines truncated, raise max_lines=")
        if len(flows) > 1:
            out.append(f"+{len(flows) - 1} more flow(s) to this location")
        return "\n".join(out)

    def _src(self, rel: str, line: int) -> str:
        try:
            fi = self.index.file(self.index.confine(rel))
            return fi.src(line, 100) if fi else ""
        except Exception:
            return ""

    def _graph(self) -> list[tuple[str, str, int, str, str]]:
        """All (kind, file, line, enclosing fn, name) rows across languages; one query run per database."""
        if self._graph_rows is not None:
            return self._graph_rows
        rows = []
        for lang in detect_languages(self.root):
            db = self.db_for(lang)
            cf = db / "cpgmcp-callgraph.csv"
            if not cf.is_file():
                pack, text = QL_PACKS[lang]
                qdir = self.cache / "queries" / lang
                with self._lock(f"queries-{lang}"):
                    qdir.mkdir(parents=True, exist_ok=True)
                    (qdir / "qlpack.yml").write_text(
                        f"name: cpgmcp/callgraph-{lang}\nversion: 0.0.1\ndependencies:\n  {pack}: \"*\"\n")
                    ql = qdir / "callgraph.ql"
                    ql.write_text(text)
                    bqrs = db / "cpgmcp-callgraph.bqrs"
                    self._exec("query", "run", f"--database={db}", f"--output={bqrs}", str(ql))
                    tmp = db / "cpgmcp-callgraph.csv.tmp"
                    tmp.write_text(self._exec("bqrs", "decode", "--format=csv", "--no-titles", str(bqrs)))
                    tmp.replace(cf)
            for r in _csv_rows(cf.read_text()):
                if len(r) >= 5 and r[2].isdigit():
                    rows.append((r[0], r[1], int(r[2]), r[3], r[4]))
        self._graph_rows = rows
        return rows

    def _callers_rows(self, name: str) -> list[tuple[str, str, int, str]]:
        return [(k, f, ln, fn) for k, f, ln, fn, nm in self._graph() if nm == name]

    def get_callers(self, symbol: str, depth: int = 2, limit: int = 30) -> str:
        symbol = symbol.strip()
        if not symbol:
            return "empty symbol; pass a function name like 'run_cmd' or 'Cls.method'"
        depth = max(1, min(int(depth), 4))
        limit = max(1, min(int(limit), 100))
        name = symbol.replace("::", ".").split(".")[-1]
        if not _IDENT.match(name):
            return f"bad symbol '{symbol[:40]}'; pass a plain function name like 'run_cmd' or 'Cls.method'"
        rows = self._callers_rows(name)
        defs = sorted({(f, ln) for k, f, ln, _ in rows if k == "def"})
        out: list[str] = []
        total = 0
        seen = {name}

        def walk(nm: str, rws, d: int, indent: int):
            nonlocal total
            calls = sorted({(f, ln, fn) for k, f, ln, fn in rws if k == "call"})
            for f, ln, fn in calls:
                total += 1
                if len(out) < limit:
                    out.append(f"{'  ' * indent}{f}:{ln} {fn}")
                if d > 1 and fn not in ("<module>", "<anon>") and fn not in seen:
                    seen.add(fn)
                    walk(fn, self._callers_rows(fn) if _IDENT.match(fn) else [], d - 1, indent + 1)

        walk(name, rows, depth, 0)
        nfiles = len({f for f, _ in defs})
        head = f"{name}: {len(defs)} def(s)" + (
            f", AMBIGUOUS across {nfiles} files; callers matched by name" if len(defs) > 1 else "")
        if not defs:
            head = f"{name}: no def found (external or dynamic)"
        if not out:
            return head + "\nno callers found by name"
        if total > len(out):
            out.append(f"+{total - len(out)} more, lower depth= or raise limit=")
        return head + "\n" + "\n".join(out)
