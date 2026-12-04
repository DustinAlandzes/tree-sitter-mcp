"""MCP stdio server exposing three compact tools."""
from __future__ import annotations

import functools
import json
import os
import sys
import time

import tiktoken
from mcp.server.fastmcp import FastMCP

from .backend import Backend, make_backend
from .index import PathError

mcp = FastMCP("cpgmcp")
_backend: Backend | None = None
_enc = None


def backend() -> Backend:
    global _backend
    if _backend is None:
        root = os.environ.get("CPGMCP_ROOT") or (sys.argv[1] if len(sys.argv) > 1 else ".")
        _backend = make_backend(root)
    return _backend


def _count(text: str) -> int:
    global _enc
    if _enc is None:
        _enc = tiktoken.get_encoding("cl100k_base")
    return len(_enc.encode(text))


def logged(fn):
    @functools.wraps(fn)
    def wrap(*a, **kw):
        t0 = time.perf_counter()
        try:
            out = fn(*a, **kw)
        except PathError as e:
            out = f"error: {e}"
        except Exception as e:  # keep errors short and actionable
            out = f"error: {type(e).__name__}: {e}"[:200]
        log = os.environ.get("CPGMCP_LOG")
        if log:
            rec = {"tool": fn.__name__, "args": kw or list(a),
                   "backend": _backend.name if _backend else os.environ.get("CPGMCP_BACKEND", "treesitter"),
                   "out_tokens": _count(out),
                   "ms": round((time.perf_counter() - t0) * 1000, 1)}
            with open(log, "a") as fh:
                fh.write(json.dumps(rec) + "\n")
        return out
    return wrap


@mcp.tool()
@logged
def get_taint_slice(file: str, line_or_symbol: str, direction: str = "backward", max_lines: int = 40) -> str:
    """Def-use slice from a sink line or symbol back to sources (backward) or onward (forward). Returns only slice lines plus SRC and SANITIZER? notes."""
    return backend().get_taint_slice(file, line_or_symbol, direction, max_lines)


@mcp.tool()
@logged
def get_callers(symbol: str, depth: int = 2, limit: int = 30) -> str:
    """Callers of a function as an indented tree of file:line caller. Reports name ambiguity."""
    return backend().get_callers(symbol, depth, limit)


@mcp.tool()
@logged
def find_sinks(path: str = ".", kinds: list[str] | None = None, limit: int = 30) -> str:
    """Ranked dangerous calls with non-constant args, as file:line fn kind callee. kinds: exec shell deser sql path ssrf xxe regex redirect template xss."""
    return backend().find_sinks(path, kinds, limit)


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
