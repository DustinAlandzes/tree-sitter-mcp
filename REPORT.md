# cpgmcp vs vanilla search: CVE benchmark report

## Execution status

**RUNS NOT EXECUTED.** No `ANTHROPIC_API_KEY` or `BENCH_MODEL` was available in the build environment, so no workflow was run against a model. No discovery, false-positive, token or credit figures exist for the arms. The harness wiring was checked with `python -m bench.run --dry` (tool calls only, no model).

| Metric | A: grep/glob/read_file | B: cpgmcp (Tree-sitter) + ranged read_file | C: cpgmcp (CodeQL backend) + ranged read_file |
|---|---|---|---|
| CVEs run | not run | not run | not run |
| Discovery rate (CVE hits / CVEs) | not run | not run | not run |
| False positives (total, per run) | not run | not run | not run |
| Precision (hits+valid / findings) | not run | not run | not run |
| Reviewed valid new bugs | not run | not run | not run |
| Input tokens | not run | not run | not run |
| Output tokens | not run | not run | not run |
| Tool-output tokens (cl100k) | not run | not run | not run |
| Wall time (s, model turns and tools) | not run | not run | not run |
| CodeQL DB build + analyze (s, not in wall time) | not run | not run | not run |
| Tokens per verified bug | not run | not run | not run |
| Kiro credits | not measured | not measured | not measured |
| Kiro credits per verified bug | not measured | not measured | not measured |

## Kiro credits

Kiro credit usage is not observable from this environment (no Kiro metering API, and the harness calls a model API directly, not Kiro). The report shows `not measured` unless you supply `bench/kiro_usage.csv` (`cve,arm,credits`, exact figures from Kiro's usage view) or set `KIRO_CREDITS_PER_1K_TOKENS`, which yields a derived estimate labelled as such. Per-bug cost in tokens is always computed from logged API usage when runs exist.

## Tool-only probe (measured, no model)

Does `find_sinks` alone surface the vulnerable region? A row counts when a listed sink in the fixed file lies within +-10 lines of a fix hunk. This measures tool recall, not agent discovery. 'in file' means any listed sink in the fixed file.

| CVE | top-30 near fix | top-30 in file | top-30 tokens | top-500 near fix |
|---|---|---|---|---|
| CVE-2025-55156 | yes | yes | 265 | yes |
| CVE-2026-26198 | no | yes | 127 | no |
| CVE-2026-21892 | no | no | 7 | no |
| CVE-2026-25130 | no | no | 407 | no |
| CVE-2026-102991 | no | yes | 399 | no |
| CVE-2026-54591 | no | yes | 437 | no |
| CVE-2026-1839 | no | no | 649 | no |
| CVE-2026-107394 | no | no | 546 | no |
| CVE-2026-59894 | no | no | 60 | no |
| CVE-2026-54386 | no | yes | 164 | no |
| CVE-2025-6985 | yes | yes | 165 | yes |
| CVE-2026-27794 | no | no | 7 | no |
| CVE-2026-50289 | no | yes | 381 | yes |
| CVE-2026-32763 | no | no | 7 | no |
| CVE-2026-54732 | no | yes | 97 | no |
| CVE-2026-115897 | no | yes | 9 | no |
| CVE-2026-82659 | no | no | 7 | no |
| CVE-2026-73231 | no | no | 11 | no |
| **total** | **2/18** | **9/18** | 3745 | **3/18** |

## Sink coverage by backend (measured, no model)

A CVE counts when `find_sinks` lists a record in the fixed file within +-10 lines of a fix hunk. ERROR means the backend failed on that checkout (counted as a miss, error text in `results/sink_coverage.json`).

| CVE | lang | treesitter top-30 | treesitter top-500 | codeql top-30 | codeql top-500 |
|---|---|---|---|---|---|
| CVE-2025-55156 | python | yes | yes | no | no |
| CVE-2026-26198 | python | no | no | no | no |
| CVE-2026-21892 | python | no | no | no | no |
| CVE-2026-25130 | python | no | no | no | no |
| CVE-2026-102991 | python | no | no | no | no |
| CVE-2026-54591 | python | no | no | no | no |
| CVE-2026-1839 | python | no | no | no | no |
| CVE-2026-107394 | python | no | no | no | no |
| CVE-2026-59894 | python | no | no | no | no |
| CVE-2026-54386 | python | no | no | no | no |
| CVE-2025-6985 | python | yes | yes | no | no |
| CVE-2026-27794 | python | no | no | no | no |
| CVE-2026-50289 | javascript | no | yes | no | no |
| CVE-2026-32763 | javascript | no | no | no | no |
| CVE-2026-54732 | javascript | no | no | no | no |
| CVE-2026-115897 | javascript | no | no | no | no |
| CVE-2026-82659 | javascript | no | no | no | no |
| CVE-2026-73231 | javascript | no | no | no | no |
| **total** | | **2/18** | **3/18** | **0/18** | **0/18** |

The fix hunk is where the patch landed, which is often the validation site or the source, not the dangerous call; this under-counts sinks that the patch did not touch.

## Corpus

| CVE | Repo | Lang | CWE | Fix commit | Fixed file |
|---|---|---|---|---|---|
| CVE-2025-55156 | pyload/pyload | python | CWE-89 | 134edcdf6e | src/pyload/core/database/file_database.py |
| CVE-2026-26198 | collerek/ormar | python | CWE-89 | a03bae14fe | ormar/queryset/queryset.py |
| CVE-2026-21892 | Parsl/parsl | python | CWE-89 | 013a928461 | parsl/monitoring/visualization/views.py |
| CVE-2026-25130 | aliasrobotics/cai | python | CWE-78 | e22a1220f7 | src/cai/tools/reconnaissance/filesystem.py |
| CVE-2026-102991 | sqlalchemy/mako | python | CWE-22 | 000ed85e4e | mako/template.py |
| CVE-2026-54591 | ronf/asyncssh | python | CWE-22 | d730803b8e | asyncssh/scp.py |
| CVE-2026-1839 | huggingface/transformers | python | CWE-502 | 03c8082ba4 | src/transformers/trainer.py |
| CVE-2026-107394 | indico/indico | python | CWE-918 | 44540e70ab | indico/util/network.py |
| CVE-2026-59894 | andialbrecht/sqlparse | python | CWE-94 | 53ff44b53e | sqlparse/filters/output.py |
| CVE-2026-54386 | marimo-team/marimo | python | CWE-79 | fdd55c8cf6 | marimo/_server/api/endpoints/assets.py |
| CVE-2025-6985 | langchain-ai/langchain | python | CWE-611 | 43eef43550 | libs/text-splitters/langchain_text_splitters/html.py |
| CVE-2026-27794 | langchain-ai/langgraph | python | CWE-502 | f91d79d0c8 | libs/checkpoint/langgraph/cache/base/__init__.py |
| CVE-2026-50289 | sebhildebrandt/systeminformation | javascript | CWE-78 | bbfddde486 | lib/network.js |
| CVE-2026-32763 | kysely-org/kysely | javascript | CWE-89 | 0a602bff2f | src/query-compiler/default-query-compiler.ts |
| CVE-2026-54732 | elwerene/libreoffice-convert | javascript | CWE-22 | b78f17df9b | index.js |
| CVE-2026-115897 | yahoo/serialize-javascript | javascript | CWE-79 | 2864b3c626 | index.js |
| CVE-2026-82659 | nodemailer/nodemailer | javascript | CWE-73 | a82e060d97 | lib/mail-composer/index.js |
| CVE-2026-73231 | faker-js/faker | javascript | CWE-95 | 54586208f9 | src/modules/helpers/eval.ts |

## Caveats

- n=18, one run per arm per CVE, so a difference of a few CVEs is within noise.
- Ground truth leakage: these CVEs are public, so the model may recall them. Commit messages, history and advisory text are stripped from the corpus, but model memory cannot be.
- Scoping leaks the neighborhood of the bug (the corpus is the fixed file's directory, its parent's files and its subdirectories), identically for both arms.
- Ground truth is the fix diff, so a finding at the true sink but outside +-10 lines of the patch and with a different function name counts as a false positive until manually reviewed in `results/review.yaml`.
- The CWE mix is 78, 89, 22, 79, 502, 918, 94, 95, 611, 73. CWE-1321 was in the candidate pool but no entry was selected.
- The Tree-sitter backend is a name-based, intraprocedural approximation of a CPG, not Joern. The CodeQL backend uses the standard security-extended suites; its callers are still matched by name.
- Arms B and C call cpgmcp in process (same functions as the stdio server), so MCP transport overhead is not in the token counts.
