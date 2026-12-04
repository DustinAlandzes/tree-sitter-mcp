import json

import yaml

from bench import score
from bench.common import ROOT, load_cves

CVE = {"cve_id": "CVE-X", "ground_truth": {"file": "pkg/db.py", "hunks": [{"start": 100, "end": 105}]}}
FNS = ["run_query"]


def test_hit_by_function():
    assert score.classify({"file": "pkg/db.py", "function": "run_query"}, CVE["ground_truth"], FNS) == "hit"


def test_hit_by_path_suffix():
    f = {"file": "./src/pkg/db.py", "function": "Cls.run_query"}
    assert score.classify(f, CVE["ground_truth"], FNS) == "hit"


def test_near_miss_is_false_positive():
    f = {"file": "pkg/db.py", "function": "other", "line": 116}
    assert score.classify(f, CVE["ground_truth"], FNS) == "fp"


def test_other_file_is_false_positive():
    assert score.classify({"file": "pkg/other.py", "function": "run_query"}, CVE["ground_truth"], FNS) == "fp"


def test_reviewed_valid_not_penalized():
    review = [{"file": "pkg/other.py", "function": "danger", "verdict": "valid_new_bug"}]
    f = {"file": "pkg/other.py", "function": "danger"}
    assert score.classify(f, CVE["ground_truth"], FNS, review) == "valid_new"
    r = score.score_run(CVE, [f, {"file": "x.py", "function": "y"}], FNS, review)
    assert (r["hit"], r["fp"], r["valid_new"]) == (False, 1, 1)


def test_score_arm_reads_logs(tmp_path, monkeypatch):
    monkeypatch.setattr(score, "RESULTS", tmp_path)
    d = tmp_path / "A_vanilla"; d.mkdir()
    summ = {"summary": True, "findings": [{"file": "pkg/db.py", "function": "run_query"}, {"file": "z.py", "function": "q"}],
            "input_tokens": 10, "output_tokens": 2, "tool_output_tokens": 5, "wall_s": 1.0}
    (d / "CVE-X.jsonl").write_text(json.dumps({"turn": 1}) + "\n" + json.dumps(summ) + "\n")
    rows = score.score_arm("A_vanilla", [CVE], {"CVE-X": {"functions": FNS}}, [])
    assert rows[0]["hit"] and rows[0]["fp"] == 1


def test_cves_yaml_shape():
    cves = load_cves()
    assert 16 <= len(cves) <= 20
    for c in cves:
        assert len(c["fix_commit"]) == 40 and len(c["parent_commit"]) == 40
        assert c["cve_id"].startswith("CVE-") and c["ground_truth"]["hunks"]
    assert len({c["cve_id"] for c in cves}) == len(cves)


def test_corpus_has_no_git_or_leaks():
    from bench import fetch
    for e in load_cves():
        root = ROOT / "corpus" / e["cve_id"]
        if root.is_dir():
            assert not list(root.rglob(".git*"))
            assert not fetch.leaks(e, root)


def test_parse_findings_prose_brackets():
    from bench.run import parse_findings
    txt = 'See [1] and [note]. Final: [{"file":"a.py","function":"f","cwe":"CWE-78","rationale":"x"}]'
    f, ok = parse_findings(txt)
    assert ok and f[0]["function"] == "f"
    assert parse_findings("no json [here]") == ([], False)


# ---- three-arm support

def _summ(findings, db=None):
    return {"summary": True, "findings": findings, "input_tokens": 100, "output_tokens": 20,
            "tool_output_tokens": 30, "wall_s": 5.0, "db_build_s": db}


def _write_arm(tmp_path, arm, summ):
    d = tmp_path / arm; d.mkdir(exist_ok=True)
    (d / "CVE-X.jsonl").write_text(json.dumps({"turn": 1}) + "\n" + json.dumps(summ) + "\n")


def test_arm_selection_and_dirs():
    from bench import run
    assert run.ARMS == {"vanilla": "A", "cpgmcp": "B", "codeql": "C"}
    assert run.ARM_DIR["C"] == "C_codeql"
    assert [t["name"] for t in run.TOOLS_B] == ["get_taint_slice", "get_callers", "find_sinks", "read_file"]


def test_env_arm_c_uses_codeql_backend_and_b_uses_treesitter(tmp_path):
    from bench.run import Env
    (tmp_path / "a.py").write_text("def f():\n    pass\n")
    assert Env(tmp_path, "A").backend is None
    assert Env(tmp_path, "B").backend.name == "treesitter"
    assert Env(tmp_path, "C").backend.name == "codeql"


def test_dry_skips_arm_c_without_cli(monkeypatch, capsys, tmp_path):
    from bench import run
    monkeypatch.setattr(run, "RESULTS", tmp_path)
    monkeypatch.setenv("CPGMCP_CODEQL", "/nonexistent")
    monkeypatch.setattr("cpgmcp.codeql.find_cli", lambda root=None: None)
    cve = load_cves()[0]
    assert run.dry([cve], ("C",))
    assert "SKIPPED" in capsys.readouterr().out


def test_prebuild_time_is_recorded_separately(tmp_path):
    from bench.run import Env
    (tmp_path / "a.py").write_text("def f():\n    pass\n")
    env = Env(tmp_path, "C")
    calls = []
    env.backend.sarif_for = lambda lang: calls.append(lang) or []
    assert env.prebuild() >= 0 and calls == ["python"]


def test_score_three_arms_and_report(tmp_path, monkeypatch):
    from bench import report
    monkeypatch.setattr(score, "RESULTS", tmp_path)
    monkeypatch.setattr(report, "RESULTS", tmp_path)
    monkeypatch.setattr(report, "CSV", tmp_path / "none.csv")
    monkeypatch.setattr(report, "score_arm", lambda arm, cves=None: score.score_arm(arm, cves, {"CVE-X": {"functions": FNS}}, []))
    hit = {"file": "pkg/db.py", "function": "run_query"}
    _write_arm(tmp_path, "A_vanilla", _summ([hit]))
    _write_arm(tmp_path, "B_cpgmcp", _summ([{"file": "z.py", "function": "q"}]))
    _write_arm(tmp_path, "C_codeql", _summ([hit, {"file": "z.py", "function": "q"}], db=12.4))
    (tmp_path / "run_status.json").write_text(json.dumps({"executed": True}))
    rows = score.score_arm("C_codeql", [CVE], {"CVE-X": {"functions": FNS}}, [])
    assert rows[0]["hit"] and rows[0]["db_build_s"] == 12.4
    txt = "\n".join(report.arm_table([CVE]))
    assert "C: cpgmcp (CodeQL backend)" in txt and "| CodeQL DB build + analyze" in txt
    assert "| 12 |" in txt or "12 " in txt
    assert "not measured" in txt  # credits


def test_report_without_logs_invents_nothing(tmp_path, monkeypatch):
    from bench import report
    monkeypatch.setattr(report, "RESULTS", tmp_path)
    monkeypatch.setattr(report, "CSV", tmp_path / "none.csv")
    txt = "\n".join(report.arm_table([CVE]))
    assert "RUNS NOT EXECUTED" in txt and txt.count("not run") >= 3 * 3
    assert report.sink_coverage_section()[-1].startswith("not measured")


def test_sink_coverage_parse():
    from bench.sink_coverage import coverage
    gt = {"file": "pkg/db.py", "hunks": [{"start": 100, "end": 105}]}
    out = "pkg/db.py:112 f sql execute\nother.py:5 g exec os.system\n+1 more"
    r = coverage(out, gt)
    assert r["30"] == {"in_file": True, "near_fix": True} and r["records"] == 2
    assert coverage("pkg/db.py:200 f sql x", gt)["30"] == {"in_file": True, "near_fix": False}


def test_run_one_survives_failing_prebuild(tmp_path, monkeypatch):
    from bench import run
    from cpgmcp.codeql import CodeQLError

    def boom(self):
        raise CodeQLError("codeql database create failed: boom")

    monkeypatch.setattr(run.Env, "prebuild", boom)
    monkeypatch.setattr(run, "RESULTS", tmp_path)
    cve = load_cves()[0]
    s = run.run_one("C", cve, "m", "k")
    assert s["skipped"] and s["turns"] == 0 and "boom" in s["error"]
    assert (tmp_path / run.ARM_DIR["C"] / f"{cve['cve_id']}.jsonl").exists()
