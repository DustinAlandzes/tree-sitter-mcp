"""Per-file Tree-sitter parse and lightweight code property graph, cached by mtime."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

import tree_sitter_javascript as tsjs
import tree_sitter_python as tspy
from tree_sitter import Language, Node, Parser

PY = Language(tspy.language())
JS = Language(tsjs.language())
EXT = {".py": ("py", PY), ".js": ("js", JS), ".jsx": ("js", JS), ".mjs": ("js", JS),
       ".cjs": ("js", JS), ".ts": ("js", JS), ".tsx": ("js", JS)}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox"}
MAX_BYTES = 1_000_000

PY_FUNCS = {"function_definition"}
JS_FUNCS = {"function_declaration", "method_definition", "function_expression",
            "arrow_function", "generator_function_declaration", "function"}


class PathError(ValueError):
    pass


@dataclass
class Func:
    name: str
    file: str
    start: int
    end: int
    params: list[str]
    cls: str = ""


@dataclass
class Call:
    file: str
    line: int
    callee: str
    name: str
    func: str  # enclosing function name
    args: list[set[str]]  # identifiers used per argument
    all_uses: set[str]
    node: Node = field(repr=False, default=None)


@dataclass
class Def:
    line: int
    targets: set[str]
    uses: set[str]
    text: str
    func: str


@dataclass
class FileIndex:
    rel: str
    lang: str
    mtime: float
    lines: list[str]
    funcs: list[Func] = field(default_factory=list)
    calls: list[Call] = field(default_factory=list)
    defs: list[Def] = field(default_factory=list)
    imports: set[str] = field(default_factory=set)
    # extra sink hints: (line, func, kind-hint, text) for property assignments
    prop_assigns: list[tuple[int, str, str, set[str]]] = field(default_factory=list)

    def func_at(self, line: int) -> Func | None:
        """Innermost function containing line, preferring one that starts before it
        (so a one-line callback does not shadow its enclosing handler)."""
        cands = [f for f in self.funcs if f.start <= line <= f.end]
        if not cands:
            return None
        outer = [f for f in cands if f.start < line] or cands
        return min(outer, key=lambda f: f.end - f.start)

    def src(self, line: int, width: int = 110) -> str:
        t = self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""
        return t if len(t) <= width else t[: width - 1] + "~"


def _t(n: Node | None) -> str:
    return n.text.decode("utf8", "replace") if n is not None else ""


def names_in(node: Node | None) -> set[str]:
    """Identifiers read or written in a subtree, excluding attribute/property names."""
    out: set[str] = set()
    if node is None:
        return out
    stack = [(node, None)]
    while stack:
        n, parent = stack.pop()
        if n.type == "identifier":
            skip = False
            if parent is not None:
                if parent.type == "attribute" and parent.child_by_field_name("attribute") == n:
                    skip = True
                if parent.type == "keyword_argument" and parent.child_by_field_name("name") == n:
                    skip = True
            if not skip:
                out.add(_t(n))
        for c in n.children:
            stack.append((c, n))
    return out


def root_name(node: Node | None) -> str:
    while node is not None and node.type in ("attribute", "subscript", "member_expression",
                                              "subscript_expression", "call", "call_expression"):
        nxt = (node.child_by_field_name("object") or node.child_by_field_name("value")
               or node.child_by_field_name("function"))
        node = nxt
    return _t(node) if node is not None and node.type == "identifier" else ""


def target_names(node: Node | None) -> set[str]:
    if node is None:
        return set()
    if node.type in ("pattern_list", "tuple_pattern", "list_pattern", "array_pattern",
                     "object_pattern", "expression_list", "tuple", "list", "shorthand_property_identifier_pattern",
                     "pair_pattern", "assignment_pattern", "rest_pattern", "list_splat_pattern"):
        out: set[str] = set()
        for c in node.children:
            out |= target_names(c)
        if node.type == "shorthand_property_identifier_pattern":
            out.add(_t(node))
        return out
    if node.type == "identifier":
        return {_t(node)}
    r = root_name(node)
    return {r} if r else set()


def _params(fn: Node, lang: str) -> list[str]:
    p = fn.child_by_field_name("parameters")
    if p is None:
        a = fn.child_by_field_name("parameter")
        return [_t(a)] if a is not None else []
    out: list[str] = []
    for c in p.named_children:
        if c.type == "comment":
            continue
        inner = c.child_by_field_name("name") or c.child_by_field_name("left")
        if inner is None and c.type in ("typed_parameter", "list_splat_pattern", "dictionary_splat_pattern",
                                        "rest_pattern") and c.named_children:
            inner = c.named_children[0]
        inner = inner or c
        out.extend(sorted(target_names(inner) or names_in(inner)))
    return [x for x in out if x not in ("self", "cls")]


def _func_name(fn: Node, lang: str) -> str:
    nm = fn.child_by_field_name("name")
    if nm is not None:
        return _t(nm)
    par = fn.parent
    if par is not None:
        if par.type == "variable_declarator":
            return _t(par.child_by_field_name("name"))
        if par.type == "assignment_expression":
            return _t(par.child_by_field_name("left")).split(".")[-1]
        if par.type in ("pair", "public_field_definition"):
            return _t(par.child_by_field_name("key"))
    return "<anon>"


def _line(n: Node) -> int:
    return n.start_point[0] + 1


class Index:
    def __init__(self, root: str | Path):
        self.root = Path(root).resolve()
        if not self.root.is_dir():
            raise PathError(f"root not a directory: {root}")
        self._files: dict[str, FileIndex] = {}
        self._parsers = {"py": Parser(PY), "js": Parser(JS)}

    # ---- path confinement
    def confine(self, rel: str) -> Path:
        if "\x00" in rel:
            raise PathError("bad path")
        p = (self.root / rel).resolve()
        try:
            p.relative_to(self.root)
        except ValueError:
            raise PathError("path escapes root; use a path relative to the repo root") from None
        return p

    def rel(self, p: Path) -> str:
        return p.relative_to(self.root).as_posix()

    def iter_paths(self, sub: str = "."):
        base = self.confine(sub)
        if base.is_file():
            if base.suffix in EXT:
                yield base
            return
        for dp, dns, fns in os.walk(base):
            dns[:] = sorted(d for d in dns if d not in SKIP_DIRS)
            for fn in sorted(fns):
                p = Path(dp) / fn
                if p.suffix not in EXT:
                    continue
                try:
                    rp = p.resolve()
                    rp.relative_to(self.root)  # symlink escape check
                    if rp.stat().st_size > MAX_BYTES:
                        continue
                except (ValueError, OSError):
                    continue
                yield rp

    def file(self, path: Path) -> FileIndex | None:
        rel = self.rel(path)
        try:
            mt = path.stat().st_mtime
        except OSError:
            return None
        fi = self._files.get(rel)
        if fi and fi.mtime == mt:
            return fi
        lang, language = EXT[path.suffix]
        data = path.read_bytes()
        tree = self._parsers[lang].parse(data)
        fi = FileIndex(rel=rel, lang=lang, mtime=mt,
                       lines=data.decode("utf8", "replace").splitlines())
        self._build(fi, tree.root_node)
        self._files[rel] = fi
        return fi

    def all_files(self, sub: str = "."):
        for p in self.iter_paths(sub):
            fi = self.file(p)
            if fi:
                yield fi

    # ---- CPG construction
    def _build(self, fi: FileIndex, root: Node) -> None:
        lang = fi.lang
        fn_types = PY_FUNCS if lang == "py" else JS_FUNCS
        stack: list[tuple[Node, str, str]] = [(root, "<module>", "")]
        while stack:
            n, fname, cls = stack.pop()
            t = n.type
            cur, ccls = fname, cls
            if t in ("class_definition", "class_declaration"):
                ccls = _t(n.child_by_field_name("name"))
            if t in fn_types:
                cur = _func_name(n, lang)
                f = Func(cur, fi.rel, _line(n), n.end_point[0] + 1, _params(n, lang), cls)
                fi.funcs.append(f)
                # parameter defs
                if f.params:
                    fi.defs.append(Def(f.start, set(f.params), set(), "PARAM", cur))
            elif t in ("call", "call_expression", "new_expression"):
                fnode = n.child_by_field_name("function") or n.child_by_field_name("constructor")
                callee = _t(fnode)
                args_node = n.child_by_field_name("arguments")
                args = [names_in(a) for a in (args_node.named_children if args_node else [])
                        if a.type != "comment"]
                if lang == "js" and fnode is not None and fnode.type == "member_expression":
                    # include receiver identifiers (e.g. data.pipe(x)) as uses
                    pass
                uses = set().union(*args) if args else set()
                if fnode is not None and fnode.type in ("attribute", "member_expression"):
                    uses |= names_in(fnode.child_by_field_name("object"))
                name = callee.split(".")[-1].strip()
                fi.calls.append(Call(fi.rel, _line(n), callee, name, fname, args, uses, n))
                if callee == "require" and args_node and args_node.named_children:
                    fi.imports.add(_t(args_node.named_children[0]).strip("'\""))
            elif t in ("assignment", "augmented_assignment", "assignment_expression",
                       "augmented_assignment_expression"):
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                if left is not None and right is not None:
                    tg = target_names(left)
                    uses = names_in(right)
                    if t.startswith("augmented"):
                        uses |= tg
                    if left.type in ("attribute", "member_expression", "subscript", "subscript_expression"):
                        uses |= names_in(left) - tg  # index expressions
                    fi.defs.append(Def(_line(n), tg, uses, _t(n), fname))
                    if lang == "js" and left.type == "member_expression":
                        prop = _t(left.child_by_field_name("property"))
                        fi.prop_assigns.append((_line(n), fname, prop, uses))
            elif t == "variable_declarator":
                nm, val = n.child_by_field_name("name"), n.child_by_field_name("value")
                if nm is not None and val is not None:
                    fi.defs.append(Def(_line(n), target_names(nm), names_in(val), _t(n), fname))
            elif t == "for_statement" and lang == "py":
                l, r = n.child_by_field_name("left"), n.child_by_field_name("right")
                fi.defs.append(Def(_line(n), target_names(l), names_in(r), f"for {_t(l)} in {_t(r)}", fname))
            elif t == "for_in_statement":
                l, r = n.child_by_field_name("left"), n.child_by_field_name("right")
                fi.defs.append(Def(_line(n), target_names(l) or names_in(l), names_in(r), _t(n).split("\n")[0], fname))
            elif t == "as_pattern" and lang == "py":
                al = n.child_by_field_name("alias")
                kids = [c for c in n.named_children if c.type != "as_pattern_target"]
                if al is not None and kids:
                    fi.defs.append(Def(_line(n), names_in(al), names_in(kids[0]), _t(n), fname))
            elif t in ("import_statement", "import_from_statement"):
                if lang == "py":
                    fi.imports.add(_t(n).replace("\n", " "))
                else:
                    s = n.child_by_field_name("source")
                    if s is not None:
                        fi.imports.add(_t(s).strip("'\""))
            for c in reversed(n.children):
                stack.append((c, cur, ccls))
        fi.funcs.sort(key=lambda f: f.start)
        fi.calls.sort(key=lambda c: c.line)
        fi.defs.sort(key=lambda d: d.line)
