"""Build the stripped, scoped, history-free corpus.

  python -m bench.fetch            fetch + build every CVE (idempotent)
  python -m bench.fetch --check    verify corpus has no .git and no CVE id / fix hash
  python -m bench.fetch --verify   only verify each fix commit resolves and its parent matches

Scoping rule (identical for both arms, independent of workflow): the corpus
contains source files (.py .js .mjs .cjs .jsx .ts .tsx) that live (a) in the
directory of the fixed file, (b) in that directory's parent (non-recursive), or
(c) in any subdirectory of the fixed file's directory. Test, docs and
vendored directories are excluded. Note this scope necessarily reveals the
neighborhood of the bug; it does not reveal the file.
"""
import argparse, json, os, re, shutil, subprocess, sys, tempfile
from pathlib import Path

from .common import CORPUS, RESULTS, load_cves

EXTS = {".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}
SKIP = {"node_modules", ".git", "tests", "test", "__tests__", "docs", "doc", "dist", "build", "vendor", "examples", "example"}
SCRUB_NAMES = re.compile(r"(changelog|changes|history|news|security|release)", re.I)
MAX_FILES = 400


def git(*a, cwd=None, check=True):
    r = subprocess.run(["git", *a], cwd=cwd, capture_output=True, text=True, timeout=600)
    if check and r.returncode:
        raise RuntimeError(f"git {' '.join(a)}: {r.stderr.strip()[:300]}")
    return r.stdout.strip()


def verify_commit(e):
    """Fix commit must exist on GitHub and have exactly the recorded parent."""
    with tempfile.TemporaryDirectory() as td:
        git("init", "-q", cwd=td)
        git("fetch", "-q", "--depth", "2", e["repo"] + ".git", e["fix_commit"], cwd=td)
        head = git("rev-parse", "FETCH_HEAD", cwd=td)
        parent = git("rev-parse", "FETCH_HEAD^", cwd=td)
        return head == e["fix_commit"] and parent == e["parent_commit"]


def in_scope(rel: Path, fixdir: Path) -> bool:
    if rel.suffix not in EXTS or any(p in SKIP for p in rel.parts[:-1]):
        return False
    d = rel.parent
    return d == fixdir or d == fixdir.parent or fixdir in d.parents


def build(e):
    out = CORPUS / e["cve_id"]
    if out.exists():
        shutil.rmtree(out)
    fixfile = Path(e["ground_truth"]["file"])
    with tempfile.TemporaryDirectory() as td:
        git("init", "-q", cwd=td)
        git("fetch", "-q", "--depth", "1", e["repo"] + ".git", e["parent_commit"], cwd=td)
        git("checkout", "-q", "FETCH_HEAD", cwd=td)
        files = [p.relative_to(td) for p in Path(td).rglob("*")
                 if p.is_file() and ".git" not in p.relative_to(td).parts and in_scope(p.relative_to(td), fixfile.parent)]
        # nearest-first if the scope is too large; the fixed file is always kept
        files.sort(key=lambda p: (p != fixfile, len(os.path.commonpath([p.parent, fixfile.parent]).split("/")) * -1, str(p)))
        for rel in files[:MAX_FILES]:
            dst = out / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(Path(td) / rel, dst)
    return out, len(files[:MAX_FILES]), len(files)


def leaks(e, root: Path):
    needles = [e["cve_id"], e["advisory"].rsplit("/", 1)[1], e["fix_commit"], e["fix_commit"][:7]]
    hits = []
    for p in root.rglob("*"):
        if p.is_file():
            t = p.read_text("utf8", "replace")
            for n in needles:
                if n.lower() in t.lower():
                    hits.append((str(p.relative_to(root)), n))
    return hits


def scrub(e, root: Path):
    """Drop any line mentioning an identifier; report if a code file was touched."""
    n = 0
    for rel, needle in leaks(e, root):
        p = root / rel
        print(f"  scrub {e['cve_id']} {rel}: removing lines containing {needle!r}")
        lines = p.read_text("utf8", "replace").split("\n")
        keep = [l for l in lines if needle.lower() not in l.lower()]
        n += len(lines) - len(keep)
        p.write_text("\n".join(keep))
    return n


def truth(e, root: Path):
    """Resolve the enclosing function of each ground-truth hunk on the pre-patch file."""
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
    from cpgmcp.index import Index
    idx = Index(root)
    fi = idx.file(idx.confine(e["ground_truth"]["file"]))
    names = set()
    for h in e["ground_truth"]["hunks"]:
        for ln in range(h["start"], h["end"] + 1):
            f = fi.func_at(ln)
            if f:
                names.add(f.name)
    return sorted(names)


def check():
    bad = 0
    for e in load_cves():
        root = CORPUS / e["cve_id"]
        if not root.is_dir():
            print(f"MISSING {e['cve_id']}"); bad += 1; continue
        gits = [p for p in root.rglob(".git*")]
        h = leaks(e, root)
        ok = not gits and not h and (root / e["ground_truth"]["file"]).is_file()
        print(f"{'ok  ' if ok else 'FAIL'} {e['cve_id']} files={sum(1 for _ in root.rglob('*') if _.is_file())} git={len(gits)} leaks={len(h)}")
        bad += not ok
    return bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--verify", action="store_true")
    a = ap.parse_args()
    if a.check:
        sys.exit(1 if check() else 0)
    cves = load_cves()
    RESULTS.mkdir(exist_ok=True)
    tf = RESULTS / "truth.json"
    tr = json.loads(tf.read_text()) if tf.exists() else {}
    for e in cves:
        try:
            if not verify_commit(e):
                print(f"VERIFY-FAIL {e['cve_id']}: fix commit/parent mismatch"); continue
            if a.verify:
                print(f"verified {e['cve_id']} {e['fix_commit'][:10]} parent {e['parent_commit'][:10]}"); continue
            out, n, total = build(e)
            scrubbed = scrub(e, out)
            tr[e["cve_id"]] = dict(functions=truth(e, out))
            print(f"built {e['cve_id']} files={n}/{total} scrubbed_lines={scrubbed} fn={tr[e['cve_id']]['functions']}")
        except Exception as ex:
            print(f"ERROR {e['cve_id']}: {ex}")
    if not a.verify:
        tf.write_text(json.dumps(tr, indent=1))
    print("corpus check:", "PASS" if not a.verify and not check() else ("n/a" if a.verify else "FAIL"))


main() if __name__ == "__main__" else None
