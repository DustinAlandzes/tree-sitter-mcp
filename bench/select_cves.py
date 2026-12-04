"""Candidate CVE selector. Queries GitHub Security Advisories (reviewed), keeps
advisories with one fix commit on GitHub whose diff is small, and writes
candidates to stdout as JSON. Human review then curates bench/cves.yaml.

Usage: python -m bench.select_cves --since 2025-06-01 > candidates.json
"""
import argparse, json, re, subprocess, sys

CWES = ["78", "89", "22", "79", "502", "918", "94", "1321", "77", "611", "98", "73", "95"]
COMMIT_RE = re.compile(r"https://github\.com/([^/]+)/([^/]+)/commit/([0-9a-f]{40})$")


def gh(path, **params):
    cmd = ["gh", "api", "-X", "GET", path]
    for k, v in params.items():
        cmd += ["-f", f"{k}={v}"]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode:
        return None
    return json.loads(r.stdout)


def is_test(p):
    return bool(re.search(r"(^|/)(tests?|__tests__|spec|docs?)(/|$)|\.test\.|_test\.|test_|\.md$|\.rst$|\.txt$|lock", p))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--since", default="2025-06-01")
    ap.add_argument("--max-lines", type=int, default=40)
    a = ap.parse_args()
    out = []
    for eco in ("pip", "npm"):
        for cwe in CWES:
            adv = gh("advisories", ecosystem=eco, type="reviewed", cwes=cwe,
                     published=f">={a.since}", per_page=100) or []
            for x in adv:
                if not x.get("cve_id"):
                    continue
                commits = {m.group(0): m for r in x["references"] if (m := COMMIT_RE.match(r))}
                if len(commits) != 1:
                    continue
                m = next(iter(commits.values()))
                owner, repo, sha = m.groups()
                c = gh(f"repos/{owner}/{repo}/commits/{sha}")
                if not c or len(c["parents"]) != 1:
                    continue
                src = [f for f in c["files"] if not is_test(f["filename"])
                       and re.search(r"\.(py|js|jsx|ts|tsx|mjs|cjs)$", f["filename"])]
                if len(src) != 1 or "patch" not in src[0]:
                    continue
                f = src[0]
                if f["additions"] + f["deletions"] > a.max_lines:
                    continue
                out.append(dict(cve_id=x["cve_id"], ghsa=x["ghsa_id"], eco=eco, cwes=[w["cwe_id"] for w in x["cwes"]],
                                repo=f"{owner}/{repo}", fix_commit=sha, parent_commit=c["parents"][0]["sha"],
                                file=f["filename"], published=x["published_at"], summary=x["summary"],
                                changed=f["additions"] + f["deletions"], patch=f["patch"]))
            print(f"{eco} CWE-{cwe}: total {len(out)}", file=sys.stderr)
    seen, uniq = set(), []
    for o in out:
        if o["cve_id"] not in seen:
            seen.add(o["cve_id"]); uniq.append(o)
    json.dump(uniq, sys.stdout, indent=1)


if __name__ == "__main__":
    main()
