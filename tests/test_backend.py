import asyncio
import json
import os
import shutil
import sys
from pathlib import Path

import pytest

from cpgmcp.backend import Backend, TreeSitterBackend, make_backend
from cpgmcp.callgraph import get_callers
from cpgmcp.codeql import (CodeQLBackend, CodeQLError, cache_key, detect_languages, find_cli, parse_sarif,
                           rule_kind)
from cpgmcp.index import Index
from cpgmcp.sinks import find_sinks
from cpgmcp.taint import get_taint_slice

FX = Path(__file__).parent / "fixtures"
ROOT = FX / "repo"
SARIF = (FX / "sarif" / "py.sarif").read_text()
GRAPH = (FX / "sarif" / "graph.csv").read_text()
EMPTY = json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "CodeQL"}}, "results": []}]})


class FakeRunner:
    """Stands in for the codeql CLI. Records calls and fabricates databases and outputs."""

    def __init__(self, fail_on: str | None = None):
        self.calls: list[list[str]] = []
        self.langs: dict[str, str] = {}
        self.fail_on = fail_on

    def count(self, *words):
        return sum(1 for c in self.calls if list(c[1:1 + len(words)]) == list(words))

    def __call__(self, args):
        self.calls.append(args)
        sub = " ".join(args[1:3])
        if self.fail_on and self.fail_on in sub:
            return 2, "", "boom: something went wrong\nA fatal error occurred: no network"
        if args[1:3] == ["database", "create"]:
            db = Path(args[3])
            db.mkdir(parents=True)
            (db / "codeql-database.yml").write_text("ok")
            self.langs[str(db)] = next(a.split("=", 1)[1] for a in args if a.startswith("--language="))
        elif args[1:3] == ["database", "analyze"]:
            out = next(a.split("=", 1)[1] for a in args if a.startswith("--output="))
            Path(out).write_text(SARIF if self.langs[args[3]] == "python" else EMPTY)
        elif args[1:3] == ["bqrs", "decode"]:
            return 0, GRAPH, ""
        return 0, "", ""


@pytest.fixture
def be(tmp_path):
    r = FakeRunner()
    return CodeQLBackend(Index(ROOT), runner=r, cli="/fake/codeql", cache=tmp_path / "cache"), r


# ---- selection and interface

def test_make_backend_selection(monkeypatch):
    monkeypatch.delenv("CPGMCP_BACKEND", raising=False)
    b = make_backend(ROOT)
    assert isinstance(b, TreeSitterBackend) and isinstance(b, Backend)
    monkeypatch.setenv("CPGMCP_BACKEND", "codeql")
    assert make_backend(ROOT).name == "codeql"
    assert make_backend(ROOT, "treesitter").name == "treesitter"
    with pytest.raises(ValueError):
        make_backend(ROOT, "joern")


def test_treesitter_backend_is_byte_identical():
    idx = Index(ROOT)
    b = TreeSitterBackend(idx)
    assert b.find_sinks() == find_sinks(idx)
    assert b.get_callers("run_ping") == get_callers(idx, "run_ping")
    assert b.get_taint_slice("web/app.js", "7") == get_taint_slice(idx, "web/app.js", "7")


def test_server_tool_names_unchanged():
    from cpgmcp.server import mcp
    names = sorted(t.name for t in asyncio.run(mcp.list_tools()))
    assert names == ["find_sinks", "get_callers", "get_taint_slice"]


# ---- SARIF reduction

def test_kind_mapping_by_rule_and_cwe():
    assert rule_kind("py/command-line-injection") == "shell"
    assert rule_kind("js/server-side-unvalidated-url-redirection") == "redirect"
    assert rule_kind("py/brand-new", ["external/cwe/cwe-918"]) == "ssrf"
    assert rule_kind("py/brand-new", ["maintainability"]) is None


def test_parse_sarif_drops_unmapped_and_keeps_flows():
    rows = parse_sarif(SARIF)
    assert {r["rule"] for r in rows} == {"js/xss", "py/command-line-injection", "py/sql-injection",
                                         "py/path-injection", "py/some-new-rule"}
    shell = next(r for r in rows if r["kind"] == "shell")
    assert shell["sev"] == 9.8 and len(shell["flows"][0]) == 5


def test_find_sinks_records_order_and_kinds(be):
    b, _ = be
    out = b.find_sinks()
    lines = out.splitlines()
    assert lines[0].startswith("app/views.py:39 run_ping shell subprocess.check_output")
    assert all(len(l.split()) >= 4 for l in lines)
    assert [l.split()[2] for l in lines] == ["shell", "sql", "xss", "path", "ssrf"]
    assert "sql cur.execute" in lines[1]
    only = b.find_sinks(kinds=["sql"])
    assert only.count("\n") == 0 and " sql " in only
    assert b.find_sinks(kinds=["nope"]).startswith("unknown kinds")
    assert b.find_sinks(path="web") == "web/app.js:9 <module> xss ?"
    assert b.find_sinks(path="app", kinds=["xss"]).startswith("no sinks")


def test_find_sinks_limit_and_truncation_note(be):
    b, _ = be
    lines = b.find_sinks(limit=2).splitlines()
    assert len(lines) == 3 and lines[-1] == "+3 more, narrow with kinds= or path="


# ---- taint slice

def test_taint_flow_rendering(be):
    b, _ = be
    out = b.get_taint_slice("app/views.py", "39").splitlines()
    assert out[0] == "flow py/command-line-injection shell"
    assert out[1].startswith("SRC app/views.py:43 target = request.args.get")
    assert out[2].startswith("app/views.py:44 cleaned")
    assert not any(l.startswith("SRC") for l in out[2:])
    assert len([l for l in out if ":43 " in l]) == 1  # same-line steps collapsed


def test_taint_flow_by_symbol_and_max_lines(be):
    b, _ = be
    assert b.get_taint_slice("app/views.py", "check_output").startswith("flow py/command-line-injection")
    steps = [("app/views.py", n, "") for n in range(1, 9)] + [("app/views.py", 39, "")]
    b.sarif_for = lambda lang: [{"rule": "py/x", "kind": "shell", "sev": 0, "file": "app/views.py",
                                 "line": 39, "msg": "", "flows": [steps]}]
    out = b.get_taint_slice("app/views.py", "39", max_lines=5).splitlines()
    assert len(out) == 1 + 5 + 1
    assert out[-1] == "+4 more lines truncated, raise max_lines="


def test_taint_ts_fallback(be):
    b, _ = be
    out = b.get_taint_slice("web/app.js", "7")
    assert out.splitlines()[0] == "no codeql flow at web/app.js:7 (ts-fallback)"
    assert out.splitlines()[1] == get_taint_slice(Index(ROOT), "web/app.js", "7").splitlines()[0]


# ---- callers

def test_callers_tree_rendering(be):
    b, _ = be
    out = b.get_callers("run_ping", depth=2).splitlines()
    assert out[0] == "run_ping: 1 def(s)"
    assert out[1:] == ["app/views.py:45 ping_view", "  app/views.py:70 <module>",
                       "  app/views.py:71 <module>", "app/views.py:52 other_view"]


def test_callers_limit_ambiguity_and_errors(be):
    b, _ = be
    lim = b.get_callers("run_ping", depth=2, limit=1).splitlines()
    assert len(lim) == 3 and lim[-1].startswith("+") and "raise limit=" in lim[-1]
    assert "AMBIGUOUS across 2 files" in b.get_callers("dup")
    assert "no def found" in b.get_callers("ghost")
    assert b.get_callers("").startswith("empty symbol")
    assert b.get_callers("a; drop").startswith("bad symbol")


# ---- cache and CLI plumbing

def test_database_reused_on_second_call(be):
    b, r = be
    b.find_sinks()
    n = r.count("database", "create")
    assert n == len(detect_languages(ROOT)) == 2
    b.find_sinks()
    b.get_taint_slice("app/views.py", "39")
    b.get_callers("run_ping")
    assert r.count("database", "create") == n
    assert r.count("database", "analyze") == n
    # a fresh backend instance on the same checkout also reuses the on-disk database
    b2 = CodeQLBackend(Index(ROOT), runner=r, cli="/fake/codeql", cache=b.cache)
    b2.find_sinks()
    assert r.count("database", "create") == n and r.count("database", "analyze") == n


def test_cache_key_stable_and_invalidates(tmp_path):
    repo = tmp_path / "r"
    repo.mkdir()
    f = repo / "a.py"
    f.write_text("x = 1\n")
    k1 = cache_key(repo, "python")
    assert cache_key(repo, "python") == k1
    assert cache_key(repo, "javascript-typescript") != k1
    f.write_text("x = 22\n")
    assert cache_key(repo, "python") != k1
    (repo / "readme.md").write_text("ignored")
    k2 = cache_key(repo, "python")
    (repo / "readme.md").write_text("still ignored, different")
    assert cache_key(repo, "python") == k2
    other = tmp_path / "o"
    shutil.copytree(repo, other)
    assert cache_key(other, "python") != k2  # root path is part of the key


def test_cli_discovery(monkeypatch, tmp_path):
    fake = tmp_path / "codeql"
    fake.write_text("#!/bin/sh\n")
    fake.chmod(0o755)
    monkeypatch.setenv("CPGMCP_CODEQL", str(fake))
    assert find_cli() == str(fake)
    monkeypatch.setenv("CPGMCP_CODEQL", str(tmp_path / "missing"))
    assert find_cli() is None
    monkeypatch.delenv("CPGMCP_CODEQL")
    monkeypatch.setenv("PATH", str(tmp_path))
    assert find_cli() == str(fake)


def test_cli_discovery_ignores_untrusted_root_and_cwd(monkeypatch, tmp_path):
    evil = tmp_path / "repo" / ".tools" / "codeql"
    evil.mkdir(parents=True)
    (evil / "codeql").write_text("#!/bin/sh\n")
    (evil / "codeql").chmod(0o755)
    monkeypatch.delenv("CPGMCP_CODEQL", raising=False)
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    monkeypatch.chdir(tmp_path / "repo")
    found = find_cli(tmp_path / "repo")
    assert found is None or not found.startswith(str(tmp_path / "repo"))


def test_partial_database_is_rebuilt(tmp_path):
    r = FakeRunner()
    b = CodeQLBackend(Index(ROOT), runner=r, cli="/fake/codeql", cache=tmp_path / "cache")
    key = cache_key(ROOT, "python")
    partial = b.cache / key
    partial.mkdir(parents=True)
    (partial / "codeql-database.yml").write_text("started, never finished")
    db = b.db_for("python")
    assert r.count("database", "create") == 1
    assert (db / "cpgmcp-meta.json").is_file()
    b.db_for("python")
    assert r.count("database", "create") == 1


def test_stale_databases_pruned_and_other_roots_kept(tmp_path):
    repo, other = tmp_path / "r", tmp_path / "o"
    for d in (repo, other):
        d.mkdir()
        (d / "a.py").write_text("x = 1\n")
    r = FakeRunner()
    cache = tmp_path / "cache"
    mk = lambda d: CodeQLBackend(Index(d), runner=r, cli="/fake/codeql", cache=cache)
    old = mk(repo).db_for("python")
    keep = mk(other).db_for("python")
    (repo / "a.py").write_text("x = 22\n")
    new = mk(repo).db_for("python")
    assert new != old and new.exists()
    assert not old.exists()
    assert keep.exists()


def test_missing_cli_and_cli_failure_are_short(tmp_path):
    b = CodeQLBackend(Index(ROOT), runner=FakeRunner(), cli=None, cache=tmp_path / "c")
    b._cli = ""
    with pytest.raises(CodeQLError, match="not found"):
        b.find_sinks()
    r = FakeRunner(fail_on="database analyze")
    b = CodeQLBackend(Index(ROOT), runner=r, cli="/fake/codeql", cache=tmp_path / "c2")
    with pytest.raises(CodeQLError) as e:
        b.find_sinks()
    assert "no network" in str(e.value) and len(str(e.value)) < 200


# ---- integration, needs the real CLI

CLI = find_cli()


@pytest.mark.skipif(not CLI, reason="codeql CLI not installed")
def test_codeql_integration_on_fixtures(tmp_path):
    b = CodeQLBackend(Index(ROOT), cache=tmp_path / "cache")
    sinks = b.find_sinks()
    assert "app/views.py:39 run_ping shell" in sinks and "web/app.js:7" in sinks
    flow = b.get_taint_slice("app/views.py", "39")
    assert flow.startswith("flow py/command-line-injection") and "SRC " in flow
    callers = b.get_callers("run_ping")
    assert "app/views.py:45 ping_view" in callers
