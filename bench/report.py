"""Generate REPORT.md from results/. Never invents numbers: absent data is reported as 'not measured'."""
import csv, json, os
from types import SimpleNamespace
from pathlib import Path

from .common import ROOT, RESULTS, load_cves
from .score import probe_sinks, score_arm

ARMS = (("A_vanilla", "A: grep/glob/read_file"), ("B_cpgmcp", "B: cpgmcp (Tree-sitter) + ranged read_file"),
        ("C_codeql", "C: cpgmcp (CodeQL backend) + ranged read_file"))
CSV = ROOT / "bench" / "kiro_usage.csv"


def credits_for(arm, rows):
    """Return (value|None, source). CSV is exact; per-1k rate is derived; otherwise not measured."""
    if CSV.exists():
        use = [r for r in csv.DictReader(CSV.open()) if r["arm"] == arm]
        if use:
            return sum(float(r["credits"]) for r in use), f"measured (bench/kiro_usage.csv, {len(use)} rows)"
    rate = os.environ.get("KIRO_CREDITS_PER_1K_TOKENS")
    if rate and rows:
        tok = sum(r["input_tokens"] + r["output_tokens"] for r in rows)
        return tok / 1000 * float(rate), f"derived from user-supplied rate {rate}/1k tokens (not a Kiro meter reading)"
    return None, "not measured"


def arm_table(cves):
    status = json.loads((RESULTS / "run_status.json").read_text()) if (RESULTS / "run_status.json").exists() else {}
    executed = bool(status.get("executed"))
    lines = []
    if not executed:
        lines += ["**RUNS NOT EXECUTED.** No `ANTHROPIC_API_KEY` or `BENCH_MODEL` was available in the build environment, "
                  "so no workflow was run against a model. No discovery, false-positive, token or credit figures exist for the arms. "
                  "The harness wiring was checked with `python -m bench.run --dry` (tool calls only, no model).", ""]
    lines += ["| Metric | " + " | ".join(a[1] for a in ARMS) + " |", "|---|" + "---|" * len(ARMS)]
    data = {}
    for arm, _ in ARMS:
        rows = score_arm(arm, cves) if executed else []
        n = len(rows)
        hits = sum(r["hit"] for r in rows); fp = sum(r["fp"] for r in rows); vn = sum(r["valid_new"] for r in rows)
        findings = sum(r["findings"] for r in rows)
        tot = sum(r["input_tokens"] + r["output_tokens"] for r in rows)
        cr, src = credits_for(arm, rows)
        verified = hits + vn
        data[arm] = SimpleNamespace(n=n, hits=hits, fp=fp, vn=vn, findings=findings, rows=rows, tot=tot, cr=cr, src=src, verified=verified)
    def cell(f):
        return " | ".join(f(data[a]) if data[a].n else "not run" for a, _ in ARMS)
    def wall(d):
        return "%.0f" % sum(r["wall_s"] for r in d.rows)

    def dbb(d):
        v = [r["db_build_s"] for r in d.rows if r.get("db_build_s") is not None]
        return "%.0f" % sum(v) if v else "n/a"

    lines += [
        f"| CVEs run | {cell(lambda d: str(d.n))} |",
        f"| Discovery rate (CVE hits / CVEs) | {cell(lambda d: f'{d.hits}/{d.n} = {d.hits/d.n:.0%}')} |",
        f"| False positives (total, per run) | {cell(lambda d: f'{d.fp}, {d.fp/d.n:.2f}')} |",
        f"| Precision (hits+valid / findings) | {cell(lambda d: f'{d.verified/d.findings:.0%}' if d.findings else 'n/a')} |",
        f"| Reviewed valid new bugs | {cell(lambda d: str(d.vn))} |",
        f"| Input tokens | {cell(lambda d: str(sum(r['input_tokens'] for r in d.rows)))} |",
        f"| Output tokens | {cell(lambda d: str(sum(r['output_tokens'] for r in d.rows)))} |",
        f"| Tool-output tokens (cl100k) | {cell(lambda d: str(sum(r['tool_output_tokens'] for r in d.rows)))} |",
        f"| Wall time (s, model turns and tools) | {cell(wall)} |",
        f"| CodeQL DB build + analyze (s, not in wall time) | {cell(dbb)} |",
        f"| Tokens per verified bug | {cell(lambda d: f'{d.tot/d.verified:.0f}' if d.verified else 'no verified bug')} |",
        "| Kiro credits | " + " | ".join(("not measured" if data[a].cr is None else f"{data[a].cr:.2f} ({data[a].src})") for a, _ in ARMS) + " |",
        "| Kiro credits per verified bug | " + " | ".join(
            ("not measured" if data[a].cr is None else (f"{data[a].cr/data[a].verified:.2f}" if data[a].verified else "no verified bug")) for a, _ in ARMS) + " |",
    ]
    return lines


def sink_coverage_section():
    """Table from results/sink_coverage.json (written by `python -m bench.sink_coverage`), never recomputed here."""
    f = RESULTS / "sink_coverage.json"
    if not f.exists():
        return ["", "## Sink coverage by backend", "", "not measured (run `python -m bench.sink_coverage`)."]
    rows = json.loads(f.read_text())["rows"]
    names = [k for k in ("treesitter", "codeql") if any(k in r for r in rows)]
    def cell(r, b, key):
        v = r.get(b)
        if v is None:
            return "not run"
        if "error" in v:
            return "ERROR"
        return "yes" if v[key]["near_fix"] else "no"
    L = ["", "## Sink coverage by backend (measured, no model)", "",
         "A CVE counts when `find_sinks` lists a record in the fixed file within +-10 lines of a fix hunk. ERROR means the backend failed "
         "on that checkout (counted as a miss, error text in `results/sink_coverage.json`).", "",
         "| CVE | lang | " + " | ".join(f"{b} top-30 | {b} top-500" for b in names) + " |", "|---|---|" + "---|---|" * len(names)]
    for r in rows:
        L.append(f"| {r['cve']} | {r['language']} | " + " | ".join(f"{cell(r, b, '30')} | {cell(r, b, '500')}" for b in names) + " |")
    tot = []
    for b in names:
        for k in ("30", "500"):
            tot.append(f"**{sum(cell(r, b, k) == 'yes' for r in rows)}/{len(rows)}**")
    L.append(f"| **total** | | " + " | ".join(tot) + " |")
    return L


def main():
    cves = load_cves()
    L = ["# cpgmcp vs vanilla search: CVE benchmark report", "", "## Execution status", ""]
    L += arm_table(cves)
    L += ["", "## Kiro credits", "",
          "Kiro credit usage is not observable from this environment (no Kiro metering API, and the harness calls a model API directly, "
          "not Kiro). The report shows `not measured` unless you supply `bench/kiro_usage.csv` (`cve,arm,credits`, exact figures from "
          "Kiro's usage view) or set `KIRO_CREDITS_PER_1K_TOKENS`, which yields a derived estimate labelled as such. "
          "Per-bug cost in tokens is always computed from logged API usage when runs exist.", ""]
    L += ["## Tool-only probe (measured, no model)", "",
          "Does `find_sinks` alone surface the vulnerable region? A row counts when a listed sink in the fixed file lies within "
          "+-10 lines of a fix hunk. This measures tool recall, not agent discovery. 'in file' means any listed sink in the fixed file.", "",
          "| CVE | top-30 near fix | top-30 in file | top-30 tokens | top-500 near fix |", "|---|---|---|---|---|"]
    p30, p500 = probe_sinks(cves, 30), probe_sinks(cves, 500)
    for a, b in zip(p30, p500):
        L.append(f"| {a['cve']} | {'yes' if a['near_fix'] else 'no'} | {'yes' if a['in_file'] else 'no'} | {a['tokens']} | {'yes' if b['near_fix'] else 'no'} |")
    L.append(f"| **total** | **{sum(x['near_fix'] for x in p30)}/{len(p30)}** | **{sum(x['in_file'] for x in p30)}/{len(p30)}** | {sum(x['tokens'] for x in p30)} | **{sum(x['near_fix'] for x in p500)}/{len(p500)}** |")
    L += sink_coverage_section()
    L += ["", "The fix hunk is where the patch landed, which is often the validation site or the source, not the dangerous call; "
          "this under-counts sinks that the patch did not touch.", "",
          "## Corpus", "", "| CVE | Repo | Lang | CWE | Fix commit | Fixed file |", "|---|---|---|---|---|---|"]
    for c in cves:
        L.append(f"| {c['cve_id']} | {c['repo'].split('github.com/')[1]} | {c['language']} | {','.join(c['cwe'])} | {c['fix_commit'][:10]} | {c['ground_truth']['file']} |")
    L += ["", "## Caveats", "",
          "- n=18, one run per arm per CVE, so a difference of a few CVEs is within noise.",
          "- Ground truth leakage: these CVEs are public, so the model may recall them. Commit messages, history and advisory text are stripped from the corpus, but model memory cannot be.",
          "- Scoping leaks the neighborhood of the bug (the corpus is the fixed file's directory, its parent's files and its subdirectories), identically for both arms.",
          "- Ground truth is the fix diff, so a finding at the true sink but outside +-10 lines of the patch and with a different function name counts as a false positive until manually reviewed in `results/review.yaml`.",
          "- The CWE mix is 78, 89, 22, 79, 502, 918, 94, 95, 611, 73. CWE-1321 was in the candidate pool but no entry was selected.",
          "- The Tree-sitter backend is a name-based, intraprocedural approximation of a CPG, not Joern. The CodeQL backend uses the standard security-extended suites; its callers are still matched by name.",
          "- Arms B and C call cpgmcp in process (same functions as the stdio server), so MCP transport overhead is not in the token counts."]
    (ROOT / "REPORT.md").write_text("\n".join(L) + "\n")
    print("wrote REPORT.md")


if __name__ == "__main__":
    main()
