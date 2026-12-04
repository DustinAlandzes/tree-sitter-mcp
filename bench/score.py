"""Score findings against ground truth.

Hit: finding file matches the ground-truth file AND the function name matches the enclosing
function of a fix hunk (the prompt asks for file, function, CWE, rationale; no line). Anything else is a false
positive unless results/review.yaml marks it `valid_new_bug` (human verified), in which case
it counts as a verified bug but not as a ground-truth hit.

review.yaml format:
  - {cve: CVE-..., arm: A_vanilla, file: path, function: name, verdict: valid_new_bug}
"""
import json
from pathlib import Path

import yaml

from .common import RESULTS, load_cves

TOL = 10


def _norm(p):
    return (p or "").strip().lstrip("./").replace("\\", "/")


def same_file(a, b):
    a, b = _norm(a), _norm(b)
    return bool(a) and (a == b or a.endswith("/" + b) or b.endswith("/" + a))


def classify(finding, gt, fns, review=()):
    """Return 'hit', 'valid_new' or 'fp'."""
    if same_file(finding.get("file"), gt["file"]):
        fn = (finding.get("function") or "").split(".")[-1].strip().lower()
        if fn and fn in {f.lower() for f in fns}:
            return "hit"
    for r in review:
        if r.get("verdict") == "valid_new_bug" and same_file(r.get("file"), finding.get("file")) \
                and (r.get("function") or "").lower() == (finding.get("function") or "").lower():
            return "valid_new"
    return "fp"


def score_run(cve, findings, fns, review=()):
    kinds = [classify(f, cve["ground_truth"], fns, review) for f in findings]
    return {"cve": cve["cve_id"], "findings": len(findings), "hit": "hit" in kinds,
            "hits": kinds.count("hit"), "fp": kinds.count("fp"), "valid_new": kinds.count("valid_new")}


def load_review(path=RESULTS / "review.yaml"):
    return yaml.safe_load(path.read_text()) or [] if path.exists() else []


def score_arm(arm, cves=None, truth=None, review=None):
    cves = cves or load_cves()
    truth = truth if truth is not None else json.loads((RESULTS / "truth.json").read_text())
    review = load_review() if review is None else review
    rows = []
    for c in cves:
        f = RESULTS / arm / f"{c['cve_id']}.jsonl"
        if not f.exists():
            continue
        summ = [json.loads(l) for l in f.read_text().splitlines() if '"summary"' in l][-1]
        if summ.get("skipped"):  # codeql prebuild failed; no model run happened, so it is not a miss
            continue
        r = score_run(c, summ["findings"], truth.get(c["cve_id"], {}).get("functions", []),
                      [x for x in review if x.get("cve") == c["cve_id"] and x.get("arm") == arm])
        r.update({k: summ[k] for k in ("input_tokens", "output_tokens", "tool_output_tokens", "wall_s")})
        r["db_build_s"] = summ.get("db_build_s")  # arm C only; kept out of wall_s
        rows.append(r)
    return rows


def probe_sinks(cves=None, limit=30):
    """No-model measurement of the cpgmcp find_sinks tool alone: does its default top-`limit`
    list contain a line within +-10 of a fix hunk in the vulnerable file? Tool recall only,
    NOT agent discovery. Returns rows with output size in tokens."""
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
    import re
    import tiktoken
    from cpgmcp.index import Index
    from cpgmcp.sinks import find_sinks
    from .common import CORPUS
    enc = tiktoken.get_encoding("cl100k_base")
    rows = []
    for c in cves or load_cves():
        gt = c["ground_truth"]
        out = find_sinks(Index(CORPUS / c["cve_id"]), ".", None, limit)
        near = infile = False
        for ln in out.splitlines():
            m = re.match(r"(\S+?):(\d+)\s", ln)
            if m and same_file(m.group(1), gt["file"]):
                infile = True
            if m and same_file(m.group(1), gt["file"]) and any(h["start"] - TOL <= int(m.group(2)) <= h["end"] + TOL for h in gt["hunks"]):
                near = True
        rows.append({"cve": c["cve_id"], "near_fix": near, "in_file": infile, "tokens": len(enc.encode(out)), "lines": len(out.splitlines())})
    return rows


if __name__ == "__main__":
    for arm in ("A_vanilla", "B_cpgmcp", "C_codeql"):
        print(arm, score_arm(arm))
