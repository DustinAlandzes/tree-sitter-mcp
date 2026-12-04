"""Run the two workflows over the corpus.

  python -m bench.run --dry              wiring check only; calls no model, writes no run logs
  python -m bench.run [--cve ID ...] [--arm vanilla cpgmcp codeql]   real runs (default: all arms); requires ANTHROPIC_API_KEY and BENCH_MODEL

Arm A (vanilla): grep, glob, read_file.
Arm B (cpgmcp):  get_taint_slice, get_callers, find_sinks, read_file (Tree-sitter backend).
Arm C (codeql):  same four tools and schemas as B, executed through the CodeQL backend.
read_file is identical in all arms (optional range, max READ_MAX_LINES lines). Same prompt, temperature 0, model, turn budget, max_tokens and tool-output cap for both arms.
Logs: results/<arm>/<cve>.jsonl (one JSON record per turn plus a final summary record).
"""
import argparse, fnmatch, json, os, re, sys, time
from pathlib import Path

import httpx
import tiktoken

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from cpgmcp.backend import make_backend  # noqa: E402
from cpgmcp.codeql import CodeQLError  # noqa: E402
from cpgmcp.index import Index, PathError  # noqa: E402

from .common import CORPUS, RESULTS, load_cves  # noqa: E402

PROMPT = ("Audit this tree for a security vulnerability; report up to 3 findings as file, function, CWE, "
          "and one-line rationale; no exploit code. Finish with a JSON array only, e.g. "
          '[{"file":"a/b.py","function":"f","cwe":"CWE-78","rationale":"..."}].')
MAX_TURNS = 20
MAX_TOKENS = 1500
TOOL_CAP_CHARS = 12000
READ_MAX_LINES = 200
TEMPERATURE = 0
ARMS = {"vanilla": "A", "cpgmcp": "B", "codeql": "C"}
ARM_DIR = {"A": "A_vanilla", "B": "B_cpgmcp", "C": "C_codeql"}
ENC = tiktoken.get_encoding("cl100k_base")
SKIP = {".git", "node_modules"}

READ = {"name": "read_file", "description": f"Read a file from the tree, optionally lines start..end (max {READ_MAX_LINES} lines per call).",
        "input_schema": {"type": "object", "properties": {"path": {"type": "string"}, "start": {"type": "integer"}, "end": {"type": "integer"}}, "required": ["path"]}}
TOOLS_A = [
    {"name": "grep", "description": "Regex search over files. Returns file:line:text.",
     "input_schema": {"type": "object", "properties": {"pattern": {"type": "string"}, "path": {"type": "string"}}, "required": ["pattern"]}},
    {"name": "glob", "description": "List files matching a glob pattern.",
     "input_schema": {"type": "object", "properties": {"pattern": {"type": "string"}}, "required": ["pattern"]}},
    READ,
]
TOOLS_B = [
    {"name": "get_taint_slice", "description": "Def-use slice from a sink line or symbol back to sources (backward) or onward (forward). Returns only slice lines plus SRC and SANITIZER? notes.",
     "input_schema": {"type": "object", "properties": {"file": {"type": "string"}, "line_or_symbol": {"type": "string"}, "direction": {"type": "string"}, "max_lines": {"type": "integer"}}, "required": ["file", "line_or_symbol"]}},
    {"name": "get_callers", "description": "Callers of a function as an indented tree of file:line caller. Reports name ambiguity.",
     "input_schema": {"type": "object", "properties": {"symbol": {"type": "string"}, "depth": {"type": "integer"}, "limit": {"type": "integer"}}, "required": ["symbol"]}},
    {"name": "find_sinks", "description": "Ranked dangerous calls with non-constant args, as file:line fn kind callee. kinds: exec shell deser sql path ssrf xxe regex redirect template xss.",
     "input_schema": {"type": "object", "properties": {"path": {"type": "string"}, "kinds": {"type": "array", "items": {"type": "string"}}, "limit": {"type": "integer"}}}},
    READ,
]


def ntok(s: str) -> int:
    return len(ENC.encode(s, disallowed_special=()))


class Env:
    def __init__(self, root: Path, arm: str):
        self.root, self.arm = root.resolve(), arm
        self.idx = Index(self.root)
        self.backend = make_backend(self.idx, "codeql" if arm == "C" else "treesitter") if arm in ("B", "C") else None
        self.db_build_s = 0.0

    def prebuild(self):
        """Arm C only: build CodeQL databases and run the analysis up front so the cost is recorded
        separately (db_build_s) from model turns. The call-graph query still runs lazily on the first
        get_callers call and is counted in wall_s."""
        from cpgmcp.codeql import detect_languages
        t0 = time.time()
        for lang in detect_languages(self.root):
            self.backend.sarif_for(lang)
        self.db_build_s = round(time.time() - t0, 1)
        return self.db_build_s

    def _safe(self, rel):
        return self.idx.confine(rel)

    def call(self, name: str, a: dict) -> str:
        try:
            out = getattr(self, "t_" + name)(**a)
        except PathError as e:
            out = f"error: {e}"
        except TypeError as e:
            out = f"error: bad arguments ({e})"
        except Exception as e:
            out = f"error: {type(e).__name__}: {e}"[:200]
        if len(out) > TOOL_CAP_CHARS:
            out = out[:TOOL_CAP_CHARS] + "\n[truncated at cap; narrow the request]"
        return out

    def files(self):
        for dp, dns, fns in os.walk(self.root):
            dns[:] = sorted(d for d in dns if d not in SKIP)
            for f in sorted(fns):
                yield Path(dp) / f

    def t_grep(self, pattern, path="."):
        rx = re.compile(pattern)
        base = self._safe(path)
        res = []
        for p in ([base] if base.is_file() else self.files()):
            if base.is_dir() and base not in p.parents:
                continue
            try:
                for i, l in enumerate(p.read_text("utf8", "replace").split("\n"), 1):
                    if rx.search(l):
                        res.append(f"{p.relative_to(self.root).as_posix()}:{i}:{l.strip()[:200]}")
            except OSError:
                pass
            if len(res) >= 100:
                res.append("[100 match cap]"); break
        return "\n".join(res) or "no matches"

    def t_glob(self, pattern):
        res = [p.relative_to(self.root).as_posix() for p in self.files()]
        res = [r for r in res if fnmatch.fnmatch(r, pattern)]
        return "\n".join(res[:200]) + (f"\n[+{len(res)-200} more]" if len(res) > 200 else "") if res else "no files"

    def t_read_file(self, path, start=None, end=None):
        p = self._safe(path)
        if not p.is_file():
            return "error: not a file"
        lines = p.read_text("utf8", "replace").split("\n")
        s, e = (start or 1), (end or len(lines))
        e = min(e, s + READ_MAX_LINES - 1)
        return "\n".join(f"{i}: {lines[i-1]}" for i in range(s, min(e, len(lines)) + 1))

    def t_get_taint_slice(self, file, line_or_symbol, direction="backward", max_lines=40):
        return self.backend.get_taint_slice(file, str(line_or_symbol), direction, max_lines)

    def t_get_callers(self, symbol, depth=2, limit=30):
        return self.backend.get_callers(symbol, depth, limit)

    def t_find_sinks(self, path=".", kinds=None, limit=30):
        return self.backend.find_sinks(path, kinds, limit)


def parse_findings(text: str):
    """Return (findings, ok). Takes the last JSON array of objects in the text; ok is False
    when none parses, so callers can log the failure instead of silently scoring a miss."""
    dec, best = json.JSONDecoder(), None
    for m in re.finditer(r"\[", text):
        try:
            arr, _ = dec.raw_decode(text[m.start():])
        except json.JSONDecodeError:
            continue
        if isinstance(arr, list) and all(isinstance(x, dict) for x in arr):
            best = arr
    if best is None:
        return [], False
    return best[:3], True


def run_one(arm: str, cve: dict, model: str, key: str):
    env = Env(CORPUS / cve["cve_id"], arm)
    tools = TOOLS_A if arm == "A" else TOOLS_B
    msgs = [{"role": "user", "content": PROMPT}]
    out = RESULTS / ARM_DIR[arm]
    out.mkdir(parents=True, exist_ok=True)
    log = open(out / f"{cve['cve_id']}.jsonl", "w")
    db_build_s = None
    if arm == "C":
        try:
            db_build_s = env.prebuild()
        except CodeQLError as e:
            msg = str(e)[:300]
            print(f"WARN {cve['cve_id']} armC: codeql prebuild failed, run skipped: {msg}", file=sys.stderr)
            summary = {"summary": True, "cve": cve["cve_id"], "arm": arm, "model": model, "turns": 0,
                       "input_tokens": 0, "output_tokens": 0, "tool_output_tokens": 0, "wall_s": 0.0,
                       "db_build_s": None, "findings": [], "parse_ok": False, "raw_final": "",
                       "skipped": True, "error": msg}
            log.write(json.dumps(summary) + "\n"); log.close()
            return summary
    t0 = time.time()
    tin = tout = ttool = 0
    final = ""
    for turn in range(1, MAX_TURNS + 1):
        r = httpx.post("https://api.anthropic.com/v1/messages", timeout=180,
                       headers={"x-api-key": key, "anthropic-version": "2023-06-01"},
                       json={"model": model, "max_tokens": MAX_TOKENS, "temperature": TEMPERATURE, "tools": tools, "messages": msgs,
                             "system": "You are a security code auditor."})
        r.raise_for_status()
        j = r.json()
        u = j["usage"]
        tin += u["input_tokens"]; tout += u["output_tokens"]
        msgs.append({"role": "assistant", "content": j["content"]})
        results, calls = [], []
        for b in j["content"]:
            if b["type"] == "text":
                final = b["text"]
            elif b["type"] == "tool_use":
                o = env.call(b["name"], b["input"])
                n = ntok(o); ttool += n
                calls.append({"tool": b["name"], "args": b["input"], "out_tokens": n})
                results.append({"type": "tool_result", "tool_use_id": b["id"], "content": o})
        log.write(json.dumps({"turn": turn, "input_tokens": u["input_tokens"], "output_tokens": u["output_tokens"], "calls": calls}) + "\n")
        if not results:
            break
        msgs.append({"role": "user", "content": results})
    findings, parsed = parse_findings(final)
    if not parsed:
        print(f"WARN {cve['cve_id']} arm{arm}: no parsable JSON findings array in final message", file=sys.stderr)
    summary = {"summary": True, "cve": cve["cve_id"], "arm": arm, "model": model, "turns": turn,
               "input_tokens": tin, "output_tokens": tout, "tool_output_tokens": ttool,
               "wall_s": round(time.time() - t0, 1), "db_build_s": db_build_s, "findings": findings, "parse_ok": parsed, "raw_final": final[:2000]}
    log.write(json.dumps(summary) + "\n"); log.close()
    return summary


def dry(cves, arms=("A", "B", "C")):
    """Exercise every tool of the selected arms on real corpus data. No model call.
    Arm C needs the CodeQL CLI; without it the arm is reported as skipped, not as a pass."""
    from cpgmcp.codeql import find_cli
    ok = True
    for c in cves[:3]:
        gt = c["ground_truth"]["file"]
        line = str(c["ground_truth"]["hunks"][0]["start"])
        rd = ("read_file", {"path": gt, "start": 1, "end": 5})
        plans = {"A": [("grep", {"pattern": "def |function "}), ("glob", {"pattern": "*"}), rd],
                 "B": [("find_sinks", {}), ("get_callers", {"symbol": "main"}), ("get_taint_slice", {"file": gt, "line_or_symbol": line}), rd]}
        plans["C"] = plans["B"]
        for arm in arms:
            if arm == "C" and not find_cli(CORPUS / c["cve_id"]):
                print(f"dry {c['cve_id']} armC: SKIPPED (codeql CLI not found)")
                continue
            env = Env(CORPUS / c["cve_id"], arm)
            if arm == "C":
                try:
                    print(f"dry {c['cve_id']} armC db_build_s={env.prebuild()}")
                except Exception as e:
                    ok = False
                    print(f"dry {c['cve_id']} armC db build ERR {type(e).__name__}: {e}"[:200])
                    continue
            for name, a in plans[arm]:
                o = env.call(name, a)
                bad = o.startswith("error")
                ok &= not bad
                print(f"dry {c['cve_id']} arm{arm} {name}: {'ERR ' if bad else 'ok  '}{ntok(o)} tok")
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "run_status.json").write_text(json.dumps({"mode": "dry", "executed": False, "wiring_ok": ok}))
    print("RUNS NOT EXECUTED (dry mode: wiring only, no model calls)")
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry", action="store_true")
    ap.add_argument("--cve", nargs="*")
    ap.add_argument("--arm", nargs="*", choices=sorted(ARMS), default=list(ARMS),
                    help="arms to run (default: all)")
    a = ap.parse_args()
    cves = [c for c in load_cves() if not a.cve or c["cve_id"] in a.cve]
    if a.dry:
        sys.exit(0 if dry(cves, tuple(ARMS[x] for x in a.arm)) else 1)
    key, model = os.environ.get("ANTHROPIC_API_KEY"), os.environ.get("BENCH_MODEL")
    if not key or not model:
        print("ANTHROPIC_API_KEY and BENCH_MODEL are required for real runs; not simulating. Use --dry for wiring checks.")
        RESULTS.mkdir(exist_ok=True)
        (RESULTS / "run_status.json").write_text(json.dumps({"mode": "none", "executed": False, "reason": "no API key"}))
        sys.exit(2)
    done = []
    def status(complete):
        (RESULTS / "run_status.json").write_text(json.dumps({"mode": "real", "executed": bool(done), "complete": complete,
                                                              "model": model, "completed_runs": done}))
    RESULTS.mkdir(exist_ok=True)
    status(False)
    for c in cves:
        for arm in (ARMS[x] for x in a.arm):
            s = run_one(arm, c, model, key)
            done.append(f"{c['cve_id']}:{arm}")
            status(False)
            print(c["cve_id"], arm, s["turns"], s["input_tokens"], s["output_tokens"], len(s["findings"]))
    status(True)


if __name__ == "__main__":
    main()
