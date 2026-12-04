"""Dangerous-call detection. Constant-argument calls are skipped to cut false positives."""
from __future__ import annotations

import re

from .index import Index

# kind -> (weight, regex on full callee text)
RULES: dict[str, tuple[int, re.Pattern]] = {
    "exec": (10, re.compile(r"^(eval|exec|compile|execfile|Function|vm\.run\w*|setTimeout|setInterval)$|^(builtins\.)?(eval|exec)$")),
    "shell": (10, re.compile(r"(^|\.)(os\.system|os\.popen|popen|subprocess\.\w+|Popen|check_output|check_call|spawn|spawnSync|exec|execSync|execFile|execFileSync|child_process\.\w+|shell_exec|system)$")),
    "deser": (9, re.compile(r"(^|\.)(pickle\.loads?|cPickle\.loads?|marshal\.loads?|yaml\.load|yaml\.unsafe_load|jsonpickle\.decode|dill\.loads?|shelve\.open|unserialize|deserialize|node-serialize\.\w+)$")),
    "sql": (8, re.compile(r"(^|\.)(execute|executemany|executescript|raw|query|\$queryRawUnsafe|\$executeRawUnsafe|text|RawSQL|extra)$")),
    "path": (6, re.compile(r"(^|\.)(open|send_file|send_from_directory|sendFile|readFile|readFileSync|writeFile|writeFileSync|createReadStream|createWriteStream|unlink|unlinkSync|rmtree|extractall|extract|os\.remove|shutil\.\w+|path\.join|path\.resolve|os\.path\.join|fs\.\w+)$")),
    "ssrf": (6, re.compile(r"(^|\.)(requests\.\w+|urlopen|urllib\.request\.\w+|httpx\.\w+|aiohttp\.\w+|fetch|axios(\.\w+)?|http\.get|https\.get|http\.request|https\.request|got|request)$")),
    "xxe": (7, re.compile(r"(^|\.)(etree\.(parse|fromstring|XML)|ET\.(parse|fromstring)|minidom\.parse\w*|parseString|xml\.sax\.\w+|libxmljs\.parseXml\w*|DOMParser|lxml\.\w+)$")),
    "regex": (3, re.compile(r"(^|\.)(re\.(compile|match|search|sub|fullmatch|findall)|RegExp)$")),
    "redirect": (4, re.compile(r"(^|\.)(redirect|HttpResponseRedirect|res\.redirect)$")),
    "template": (7, re.compile(r"(^|\.)(render_template_string|Template|Markup|mark_safe|SafeString|render_to_string|ejs\.render|pug\.render|handlebars\.compile|Handlebars\.compile|_\.template)$")),
}
PROP_SINKS = {"innerHTML": "xss", "outerHTML": "xss", "dangerouslySetInnerHTML": "xss"}
CALL_XSS = re.compile(r"(^|\.)(document\.write|insertAdjacentHTML|\$\.html|\.html)$")
KINDS = sorted(set(RULES) | {"xss"})


def _is_dynamic(call) -> bool:
    return any(a for a in call.args)


def _sql_dynamic(call) -> bool:
    n = call.node
    args = n.child_by_field_name("arguments")
    if args is None or not args.named_children:
        return False
    a = args.named_children[0]
    # string building: concatenation, f-string interpolation, .format, % formatting, template substitution
    txt = a.text.decode("utf8", "replace")
    if a.type in ("binary_operator", "binary_expression", "template_string", "call", "call_expression"):
        return bool(call.args and call.args[0])
    if a.type == "string" and any(c.type == "interpolation" for c in a.children):
        return True
    return a.type == "identifier" and "%s" not in txt and bool(call.args[0])


def scan(idx: Index, path: str = ".", kinds: list[str] | None = None):
    want = set(kinds) if kinds else None
    out = []
    for fi in idx.all_files(path):
        for c in fi.calls:
            for kind, (w, rx) in RULES.items():
                if want and kind not in want:
                    continue
                if not rx.search(c.callee):
                    continue
                if not _is_dynamic(c):
                    continue
                if kind == "sql" and not _sql_dynamic(c):
                    continue
                if kind == "shell" and c.name in ("exec", "system") and "." in c.callee and not re.search(
                        r"(child_process|cp|shell|os)\.", c.callee) and not c.callee == "exec":
                    continue
                if kind == "regex" and fi.lang == "py" and not c.args[0]:
                    continue
                out.append((w + (2 if len(c.args) and c.args[0] else 0), fi.rel, c.line, c.func, kind, c.callee))
                break
            else:
                if (not want or "xss" in want) and CALL_XSS.search(c.callee) and _is_dynamic(c):
                    out.append((8, fi.rel, c.line, c.func, "xss", c.callee))
        if not want or "xss" in want:
            for line, fn, prop, uses in fi.prop_assigns:
                if prop in PROP_SINKS and uses:
                    out.append((8, fi.rel, line, fn, "xss", "." + prop))
    out.sort(key=lambda r: (-r[0], r[1], r[2]))
    return out


def find_sinks(idx: Index, path: str = ".", kinds: list[str] | None = None, limit: int = 30) -> str:
    bad = [k for k in (kinds or []) if k not in KINDS]
    if bad:
        return f"unknown kinds {bad}; valid: {','.join(KINDS)}"
    limit = max(1, min(int(limit), 100))
    res = scan(idx, path, kinds)
    if not res:
        return "no sinks with non-constant args" + (f" for kinds={kinds}" if kinds else "")
    seen, lines = set(), []
    for _, f, ln, fn, kind, callee in res:
        key = (f, ln, kind)
        if key in seen:
            continue
        seen.add(key)
        lines.append(f"{f}:{ln} {fn} {kind} {callee}")
    shown = lines[:limit]
    if len(lines) > limit:
        shown.append(f"+{len(lines) - limit} more, narrow with kinds= or path=")
    return "\n".join(shown)
