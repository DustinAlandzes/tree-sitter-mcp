import asyncio
import json
import os
import sys
from pathlib import Path

import pytest
import tiktoken

from cpgmcp.callgraph import get_callers
from cpgmcp.index import Index, PathError
from cpgmcp.sinks import find_sinks
from cpgmcp.taint import get_taint_slice

ROOT = Path(__file__).parent / "fixtures" / "repo"
ENC = tiktoken.get_encoding("cl100k_base")


@pytest.fixture(scope="module")
def idx():
    return Index(ROOT)


def toks(s):
    return len(ENC.encode(s))


def test_find_sinks_python_and_js(idx):
    out = find_sinks(idx)
    assert "app/views.py:" in out and " shell " in out
    assert "web/app.js:" in out and "xss" in out and "exec" in out
    assert "const_call" not in out  # constant args skipped
    assert "SELECT 1" not in out
    lines = out.splitlines()
    assert any(" sql cur.execute" in l and "lookup" in l for l in lines)


def test_find_sinks_kinds_and_cap(idx):
    out = find_sinks(idx, kinds=["sql"])
    assert " sql " in out and " shell " not in out
    capped = find_sinks(idx, limit=2)
    assert capped.splitlines()[-1].startswith("+") and "narrow with kinds=" in capped
    assert "unknown kinds" in find_sinks(idx, kinds=["nope"])


def test_get_callers_tree_and_ambiguity(idx):
    out = get_callers(idx, "run_ping", depth=2)
    assert "views.py" in out and "ping_view" in out
    assert "ambiguous" not in out.lower()
    assert "no def found" in get_callers(idx, "nonexistent_fn")


def test_callers_limit(idx):
    out = get_callers(idx, "run_ping", depth=2, limit=1)
    assert "more, lower depth=" in out or len(out.splitlines()) <= 3


def test_taint_slice_command_injection(idx):
    sinks = find_sinks(idx, kinds=["shell"])
    line = next(l for l in sinks.splitlines() if "run_ping" in l).split(":")[1].split()[0]
    out = get_taint_slice(idx, "app/views.py", line)
    assert "cmd = " in out and "check_output" in out
    assert "SRC: param 'host'" in out
    assert "CALLER app/views.py" in out and "cleaned" in out


def test_taint_slice_source_and_sanitizer(idx):
    src = (ROOT / "app/views.py").read_text().splitlines()
    ln = next(i + 1 for i, l in enumerate(src) if '"ping " + q' in l)
    out = get_taint_slice(idx, "app/views.py", str(ln))
    assert "SRC:" in out and "request.args" in out
    assert "SANITIZER?:" in out and "quote" in out


def test_taint_slice_is_small(idx):
    src = (ROOT / "app/views.py").read_text().splitlines()
    ln = next(i + 1 for i, l in enumerate(src) if '"ping " + q' in l)
    out = get_taint_slice(idx, "app/views.py", str(ln))
    assert toks(out) < 0.15 * toks("\n".join(src))


def test_taint_slice_symbol_forward_and_js(idx):
    out = get_taint_slice(idx, "app/views.py", "target", direction="forward")
    assert "cleaned" in out and "run_ping" in out
    js = get_taint_slice(idx, "web/app.js", "7")
    assert "req.query" in js and "SRC:" in js


def test_max_lines_truncation(idx):
    out = get_taint_slice(idx, "app/views.py", "target", direction="forward", max_lines=5)
    assert "truncated" not in out or "raise max_lines=" in out


def test_traversal_rejected(idx, tmp_path):
    with pytest.raises(PathError):
        get_taint_slice(idx, "../../etc/passwd", "1")
    with pytest.raises(PathError):
        find_sinks(idx, path="../..")


def test_symlink_escape_skipped(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "evil.py").write_text("import os\ndef f(x):\n    os.system(x)\n")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "link.py").symlink_to(outside / "evil.py")
    assert "no sinks" in find_sinks(Index(repo))
    with pytest.raises(PathError):
        get_taint_slice(Index(repo), "link.py", "3")


def test_tool_descriptions_small():
    from cpgmcp.server import mcp
    tools = asyncio.run(mcp.list_tools())
    assert sorted(t.name for t in tools) == ["find_sinks", "get_callers", "get_taint_slice"]
    assert sum(toks(t.description or "") for t in tools) < 150


def test_stdio_round_trip(tmp_path):
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    log = tmp_path / "log.jsonl"

    async def go():
        params = StdioServerParameters(command=sys.executable, args=["-m", "cpgmcp.server"],
                                       env={**os.environ, "CPGMCP_ROOT": str(ROOT), "CPGMCP_LOG": str(log)})
        async with stdio_client(params) as (r, w):
            async with ClientSession(r, w) as s:
                await s.initialize()
                names = sorted(t.name for t in (await s.list_tools()).tools)
                a = await s.call_tool("find_sinks", {"limit": 5})
                b = await s.call_tool("get_callers", {"symbol": "run_ping"})
                c = await s.call_tool("get_taint_slice", {"file": "web/app.js", "line_or_symbol": "7"})
                d = await s.call_tool("get_taint_slice", {"file": "../x", "line_or_symbol": "1"})
                return names, [x.content[0].text for x in (a, b, c, d)]

    names, outs = asyncio.run(go())
    assert names == ["find_sinks", "get_callers", "get_taint_slice"]
    assert all(outs) and outs[3].startswith("error:")
    recs = [json.loads(l) for l in log.read_text().splitlines()]
    assert len(recs) == 4 and all(r["out_tokens"] > 0 and "ms" in r for r in recs)
