"""No-model sink coverage: does find_sinks list a record within +-10 lines of a fix hunk in the fixed file?

  python -m bench.sink_coverage [--backend treesitter codeql] [--cve ID ...]

Writes results/sink_coverage.json. A CVE whose CodeQL database cannot be built is recorded with an
`error` string and counts as a miss; it is never dropped. Tool recall only, not agent discovery.
"""
import argparse, json, re, sys, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from cpgmcp.backend import make_backend  # noqa: E402

from .common import CORPUS, RESULTS, load_cves  # noqa: E402
from .score import TOL, same_file  # noqa: E402

REC = re.compile(r"^(\S+?):(\d+)\s")
TOPS = (30, 500)


def coverage(out, gt):
    """Return {top: {near_fix, in_file}} from a find_sinks output."""
    recs = [(m.group(1), int(m.group(2))) for m in map(REC.match, out.splitlines()) if m]
    res = {}
    for top in TOPS:
        sel = recs[:top]
        res[str(top)] = {
            "in_file": any(same_file(f, gt["file"]) for f, _ in sel),
            "near_fix": any(same_file(f, gt["file"]) and any(h["start"] - TOL <= ln <= h["end"] + TOL for h in gt["hunks"])
                            for f, ln in sel)}
    res["records"] = len(recs)
    return res


def run(backends, cves):
    rows = []
    for c in cves:
        row = {"cve": c["cve_id"], "language": c["language"]}
        for name in backends:
            t0 = time.time()
            try:
                out = make_backend(CORPUS / c["cve_id"], name).find_sinks(".", None, max(TOPS))
                if out.startswith("error"):
                    raise RuntimeError(out)
                row[name] = coverage(out, c["ground_truth"])
            except Exception as e:
                row[name] = {"error": f"{type(e).__name__}: {e}"[:200]}
            row[name]["seconds"] = round(time.time() - t0, 1)
            print(c["cve_id"], name, json.dumps(row[name]), flush=True)
        rows.append(row)
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--backend", nargs="*", default=["treesitter", "codeql"], choices=["treesitter", "codeql"])
    ap.add_argument("--cve", nargs="*")
    a = ap.parse_args()
    cves = [c for c in load_cves() if not a.cve or c["cve_id"] in a.cve]
    rows = run(a.backend, cves)
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "sink_coverage.json").write_text(json.dumps({"tolerance_lines": TOL, "rows": rows}, indent=1))
    for b in a.backend:
        n = len(rows)
        print(b, "top-30 near fix", sum(r[b].get("30", {}).get("near_fix", False) for r in rows), "/", n,
              "| top-500", sum(r[b].get("500", {}).get("near_fix", False) for r in rows), "/", n,
              "| errors", sum("error" in r[b] for r in rows))


if __name__ == "__main__":
    main()
