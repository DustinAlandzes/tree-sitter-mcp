"""Backend interface. Tree-sitter is the default; CodeQL is selected with CPGMCP_BACKEND=codeql."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Protocol, runtime_checkable

from .callgraph import get_callers as _callers
from .index import Index
from .sinks import find_sinks as _sinks
from .taint import get_taint_slice as _slice

BACKENDS = ("treesitter", "codeql")


@runtime_checkable
class Backend(Protocol):
    name: str
    index: Index

    def get_taint_slice(self, file: str, line_or_symbol: str, direction: str = "backward",
                        max_lines: int = 40) -> str: ...

    def get_callers(self, symbol: str, depth: int = 2, limit: int = 30) -> str: ...

    def find_sinks(self, path: str = ".", kinds: list[str] | None = None, limit: int = 30) -> str: ...


class TreeSitterBackend:
    name = "treesitter"

    def __init__(self, index: Index):
        self.index = index

    def get_taint_slice(self, file, line_or_symbol, direction="backward", max_lines=40):
        return _slice(self.index, file, line_or_symbol, direction, max_lines)

    def get_callers(self, symbol, depth=2, limit=30):
        return _callers(self.index, symbol, depth, limit)

    def find_sinks(self, path=".", kinds=None, limit=30):
        return _sinks(self.index, path, kinds, limit)


def make_backend(root: str | Path | Index, name: str | None = None) -> Backend:
    name = (name or os.environ.get("CPGMCP_BACKEND") or "treesitter").strip().lower()
    if name not in BACKENDS:
        raise ValueError(f"unknown backend '{name}'; valid: {','.join(BACKENDS)}")
    idx = root if isinstance(root, Index) else Index(root)
    if name == "codeql":
        from .codeql import CodeQLBackend
        return CodeQLBackend(idx)
    return TreeSitterBackend(idx)
