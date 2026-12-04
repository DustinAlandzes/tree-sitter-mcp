"""One-off provenance script: turns curated candidate IDs into bench/cves.yaml.
Ground truth is derived from the fix diff (old-side lines of each hunk) returned
by the GitHub commits API, never typed by hand.

Usage: python -m bench.build_cves results/candidates.json > bench/cves.yaml
"""
import json, re, sys, yaml

SELECTED = """CVE-2025-55156 CVE-2026-26198 CVE-2026-21892 CVE-2026-25130 CVE-2026-102991
CVE-2026-54591 CVE-2026-1839 CVE-2026-107394 CVE-2026-59894 CVE-2026-54386 CVE-2025-6985
CVE-2026-27794 CVE-2026-50289 CVE-2026-32763 CVE-2026-54732 CVE-2026-115897 CVE-2026-82659
CVE-2026-73231""".split()

HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+\d+(?:,\d+)? @@ ?(.*)$")
FN = re.compile(r"(?:def|function|class)\s+([A-Za-z_$][\w$]*)|([A-Za-z_$][\w$]*)\s*(?:\(|=)")


TRIVIAL = re.compile(r"^\s*(import |from \S+ import |const .* = require\(|#|//|\*|/\*|$)")


def hunks(patch):
    """Return [(first_changed_old_line, last_changed_old_line, header_ctx)]."""
    res, cur, old = [], None, 0
    for ln in patch.split("\n"):
        m = HUNK.match(ln)
        if m:
            if cur: res.append(cur)
            old = int(m.group(1)); cur = [None, None, m.group(3).strip(), False]
            continue
        if cur is None: continue
        if ln[:1] in "+-" and not TRIVIAL.match(ln[1:]):
            cur[3] = True
        if ln.startswith("-"):
            cur[0] = old if cur[0] is None else cur[0]; cur[1] = old; old += 1
        elif ln.startswith("+"):
            if cur[0] is None or cur[1] is None or cur[1] < old - 1 or True:
                # additions anchor at the next old line
                if cur[0] is None: cur[0] = old
                cur[1] = max(cur[1] or old, old)
        else:
            old += 1
    if cur: res.append(cur)
    return [h for h in res if h[0] is not None and h[3]]


def fn_name(ctx):
    m = FN.search(ctx or "")
    return (m.group(1) or m.group(2)) if m else None


def main():
    cand = {o["cve_id"]: o for o in json.load(open(sys.argv[1]))}
    out = []
    for cid in SELECTED:
        o = cand[cid]
        o_lang = "python" if o["file"].endswith(".py") else "javascript"
        out.append(dict(
            cve_id=cid, advisory=f"https://github.com/advisories/{o['ghsa']}", published=o["published"][:10],
            repo=f"https://github.com/{o['repo']}", language=o_lang,
            cwe=[c for c in o["cwes"] if c in ("CWE-78","CWE-89","CWE-22","CWE-79","CWE-502","CWE-918","CWE-94","CWE-95","CWE-1321","CWE-611","CWE-73","CWE-77")][:1] or o["cwes"][:1],
            fix_commit=o["fix_commit"], parent_commit=o["parent_commit"],
            ground_truth=dict(file=o["file"], hunks=[dict(start=a, end=b) for a, b, c, _ in hunks(o["patch"])]),
            summary=o["summary"]))
    yaml.safe_dump(out, sys.stdout, sort_keys=False, width=100)


main()
