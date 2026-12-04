# cpgmcp

A small MCP server that gives a coding agent three domain-shaped, token-frugal code-analysis tools for Python and JavaScript/TypeScript, plus a benchmark harness that compares it (Tree-sitter and CodeQL backends) with plain file search on 18 recently patched CVEs.

## Install

```sh
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/pytest -q
```

Python 3.11+. The `mcp` SDK is pinned `<2` because 2.x removed `FastMCP`.

## Register in Kiro

`.kiro/settings/mcp.json` (workspace) or `~/.kiro/settings/mcp.json` (user):

```json
{
  "mcpServers": {
    "cpgmcp": {
      "command": "/abs/path/to/.venv/bin/python",
      "args": ["-m", "cpgmcp.server"],
      "env": { "CPGMCP_ROOT": "/abs/path/to/repo/to/analyze", "CPGMCP_LOG": "/tmp/cpgmcp.jsonl" },
      "autoApprove": ["find_sinks", "get_callers", "get_taint_slice"]
    }
  }
}
```

`CPGMCP_LOG` is optional. It appends one JSON line per call with the tool, arguments, output size in cl100k tokens, and latency.

## Tools

| Tool | Returns |
|---|---|
| `find_sinks(path, kinds, limit=30)` | Ranked dangerous calls with non-constant arguments, one line each: `file:line fn kind callee`. Ends with `+N more, narrow with kinds=`. |
| `get_callers(symbol, depth=2, limit=30)` | Indented tree of `file:line caller`. Reports name ambiguity instead of dumping candidates. |
| `get_taint_slice(file, line_or_symbol, direction, max_lines=40)` | Only the def-use slice lines (`line: code`) with `SRC:` and `SANITIZER?:` notes. |

## Design rationale

The design follows the "MCP design is context design" lesson: every tool description and every result is paid for in context tokens on each turn.

- Three tools shaped around the auditor's questions (where are the sinks, who calls this, what reaches it), not graph primitives like `get_node` or `run_query`.
- Total tool description text is under 150 tokens.
- Results are line-numbered one-liners with hard caps, deterministic order, and an explicit truncation note that says how to narrow.
- No raw source dumps. A slice contains only the lines on the data-flow path.
- Errors say what to do next (for example, "path escapes root; use a path relative to the repo root").
- All paths are confined to the root, including symlink escapes.

### Why Tree-sitter and not Joern

Tree-sitter needs no JVM and no multi-hundred-MB install, starts instantly, and parses incrementally, so the server works as a zero-setup stdio process. Joern builds a real code property graph with inter-procedural data flow, type-aware call resolution and a query language, which is more accurate. The cost here is a weaker analysis: cpgmcp resolves calls by name, slices intraprocedurally with a one-level caller extension, and is not flow-sensitive. Expect missed flows and some noise on names shared across modules. TypeScript files are parsed with the JavaScript grammar on a best-effort basis.

## Benchmark

18 CVEs (12 Python, 6 JS/TS) selected from GitHub Security Advisories (reviewed, pip and npm, published 2025-08 or later). Each has one GitHub fix commit that changes one non-test source file by at most 40 lines. `bench/cves.yaml` holds, per CVE: advisory link, repo, fix commit, parent commit, CWE, and ground truth (fixed file plus old-side line ranges of the diff hunks). All 18 fix commits were fetched from GitHub and their parent matched the recorded one (`python -m bench.fetch --verify`).

Note: the CVE ids and dates come directly from the GitHub advisory API as returned in this environment. Re-run `bench.select_cves` to re-derive them.

```sh
.venv/bin/python -m bench.select_cves > results/candidates.json   # optional: re-derive candidate pool
.venv/bin/python -m bench.fetch --verify    # fix commits resolve and parents match
.venv/bin/python -m bench.fetch             # build corpus/<cve>/ (no .git, identifiers scrubbed)
.venv/bin/python -m bench.fetch --check     # assert no .git, no CVE id / GHSA / fix hash in corpus
.venv/bin/python -m bench.run --dry         # wiring check, no model calls
ANTHROPIC_API_KEY=... BENCH_MODEL=... .venv/bin/python -m bench.run   # real runs, all three arms
ANTHROPIC_API_KEY=... BENCH_MODEL=... .venv/bin/python -m bench.run --arm codeql --cve CVE-2025-55156   # one arm / CVE
.venv/bin/python -m bench.sink_coverage     # no model: find_sinks coverage per backend -> results/sink_coverage.json
.venv/bin/python -m bench.score             # print per-arm scores
.venv/bin/python -m bench.report            # writes REPORT.md
```

Scoping rule (same for all arms): the corpus holds source files in the fixed file's directory, its parent directory (non-recursive), and all subdirectories of the fixed file's directory; tests, docs and vendored dirs are excluded; at most 400 files. Commit history is not present at all.

All arms get the same prompt, model, 20-turn limit, 1500 max output tokens per turn and 12,000-character tool-output cap. Arm A (`A_vanilla`) has `grep`, `glob`, `read_file`. Arm B (`B_cpgmcp`) has the three cpgmcp tools on the Tree-sitter backend plus the same `read_file`. Arm C (`C_codeql`) has the same four tool schemas, executed through the CodeQL backend. `--arm vanilla cpgmcp codeql` selects arms (default all); logs go to `results/<arm dir>/<cve>.jsonl`. For arm C the database build and analysis run before the first model turn and are logged as `db_build_s`, separate from `wall_s`. The call-graph query runs on the first `get_callers` call and is inside `wall_s`. `--dry` skips arm C with a message when the CodeQL CLI is absent. In both arms `read_file` takes an optional line range and returns at most 200 lines per call. Temperature is 0. Each run writes `results/run_status.json` after every completed arm run, so a crash leaves a partial, labelled status; runs whose final message has no parsable JSON array print a warning and record `parse_ok: false`.

Scoring (`bench/score.py`): a finding is a hit if its file matches and its function name matches a function enclosing a fix hunk. The prompt asks for no line number, so there is no line-based path. Other findings are false positives. To reclassify an off-target finding as a verified new bug, add it to `results/review.yaml`:

```yaml
- {cve: CVE-2026-54732, arm: A_vanilla, file: index.js, function: someFn, verdict: valid_new_bug}
```

### Supplying Kiro credit data

**The exact Kiro credit requirement is not met by the harness.** It calls the Anthropic API directly, so Kiro credits never appear in its logs. Getting exact credits needs a manual step: register the server in Kiro, replay the 54 runs (18 CVEs x 3 arms) there, and copy each run's credits from Kiro's usage view into `bench/kiro_usage.csv`.

Kiro credits cannot be read programmatically from this environment. The report prints `not measured` unless you provide either:

- `bench/kiro_usage.csv` with header `cve,arm,credits` (arm is `A_vanilla`, `B_cpgmcp` or `C_codeql`), with figures copied from Kiro's usage view. Credits per verified bug are then computed exactly from that data.
- `KIRO_CREDITS_PER_1K_TOKENS=<rate>`, which gives a derived estimate. It is labelled as derived in the report.

## Status and limitations

- The model runs have not been executed: no API key was available when this was built. `REPORT.md` says so and contains no discovery, false-positive or cost figures for the arms. The only measured numbers are the tool-only probes of `find_sinks` (no model): the Tree-sitter probe and the per-backend sink coverage below. Kiro credits are unobservable and report `not measured`.
- Corpora are small and located by directory. Five corpora hold 1-3 files (CVE-2026-27794, -115897, -54732, -82659, -73231), so discovery barely discriminates between arms there and the token cost difference is the more informative signal. Adding decoy repo-scale scope was not done: it needs large re-fetches and changes the benchmark design. Read discovery rates with this in mind, or exclude those five.
- `find_sinks` recall is low (see probe table), so Arm B results partly measure the tool's misses. Rule tuning was not done in this change.
- `scrub` deletes lines mentioning CVE/GHSA/fix-hash identifiers and now prints each file it touches.
- n=18, one run per arm at temperature 0 (no repeats), public CVEs the model may remember, and scope that reveals the bug's neighborhood.
- Ground truth is the patch location. The patch often lands at validation or the source rather than at the dangerous call, so correct findings elsewhere need manual review.
- cpgmcp is name-based and approximate (see above). In the tool-only probe, `find_sinks` top-30 listed a sink within 10 lines of the fix for only a minority of the 18 CVEs; see `REPORT.md`.
- `bench/build_cves.py` and `bench/select_cves.py` document how `cves.yaml` was produced. Candidate selection used the advisory API; final picks were made by reading the fix diffs and excluding entries whose diff did not remove the vulnerability (for example, a warning-only change).

## Backends

`CPGMCP_BACKEND` selects the engine behind the three tools (`get_taint_slice`, `get_callers`, `find_sinks`); output format and caps are identical.

- `treesitter` (default): the fast, name-based index.
- `codeql`: Python and JavaScript/TypeScript via the CodeQL CLI. Set `CPGMCP_CODEQL`, put `codeql` on PATH, or install the bundle to `.tools/codeql` next to the installed package (gitignored). The audited checkout and the current directory are never searched for the CLI. The bundle includes the query packs, so no `codeql pack download` is needed; a bare CLI needs network access on first analyze.
  - Databases (`--build-mode=none`) and results are cached per checkout in `CPGMCP_CACHE` (default `~/.cache/cpgmcp`), keyed by root path, language and a file mtime/size manifest. The first call builds the database (about 10 to 30 s on small repos), later calls reuse it. A database is complete only after a `cpgmcp-meta.json` marker is written, builds on one key are file-locked, and databases for earlier file manifests of the same checkout are pruned. CLI calls time out after 600 s; the first call blocks, so prebuild (`bench.run` does) before using short MCP client timeouts.
  - `find_sinks` reduces the `*-security-extended` suite SARIF to `file:line fn kind callee` records. `get_taint_slice` renders SARIF code flows, and falls back to the Tree-sitter slice marked `(ts-fallback)` when no flow matches. `get_callers` runs one call-graph query per database and walks it in Python.

### Sink coverage by backend (measured, no model)

`python -m bench.sink_coverage` runs `find_sinks` with each backend on all 18 checkouts and checks for a record in the fixed file within 10 lines of a fix hunk. Measured here with CodeQL 2.27.6 (no DB build failures):

| Backend | top-30 near fix | top-500 near fix |
|---|---|---|
| treesitter | 2/18 | 3/18 |
| codeql | 0/18 | 0/18 |

CodeQL returned records for only 3 of 18 checkouts (6 records in total, none in a fixed file near a hunk). The security-extended suites report taint paths from remote-input sources, and these partial checkouts (one directory of a project, no web framework entry points, often no sources at all) rarely contain a complete source-to-sink path, so the backend lists nothing. This is a property of the query suites on truncated trees and was not tuned. It means the CodeQL arm would mostly fall back to `read_file`, so do not expect it to beat Tree-sitter on this corpus without custom sink queries (a sink-only query, independent of sources, is the obvious next step). Per-CVE rows are in `REPORT.md` and `results/sink_coverage.json`. DB build plus analysis took about 10 to 45 s per checkout.
