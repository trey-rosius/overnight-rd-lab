# SPEC: SkillSpector — Agent Skill Security & Break-and-Fix Workbench

## 1. Opportunity & Source
- **Title**: SkillSpector: Pre-Publication Security Control & MCP Least-Privilege Scanner for Agent Skills
- **Source**: [arXiv:2612.38115](https://arxiv.org/html/2612.38115) · [NVIDIA/SkillSpector](https://github.com/NVIDIA/SkillSpector) (published Dec 23–24, 2026)
- **Radar Score**: `9.12 / 10` (Novelty: 9.0 | Buildability: 9.0 | Leverage: 9.5 | Demoability: 9.0)
- **Why Now**: Agent skills (`SKILL.md` + helper scripts + MCP manifests + dependencies) execute inside agent context and host privileges. Traditional SAST misses natural-language prompt injection, hidden HTML comments, Unicode homoglyphs/bidirectional overrides, and manifest-vs-code least-privilege mismatches, while prompt scanners miss Python AST credential-to-network taint flows. SkillSpector unifies instruction, metadata, permission, AST taint, and supply-chain checks into deterministic `0–100` risk scores and SARIF 2.1.0 CI gates while keeping LLM semantic signals strictly advisory.

## 2. Vertical Slice Goal (< 30 Second Demo)
A developer or security reviewer opens the local **SkillSpector Workbench** (`http://127.0.0.1:8765`), selects one of the **6 canonical fixtures** (`safe-greeting`, `metadata-poisoning`, `underdeclared-agent`, `env-exfiltration`, `vulnerable-dependencies`, `wildcard-permissions`) or edits a custom skill bundle, and immediately observes:
1. **Deterministic 5-Stage Pipeline Trace & Verdict**: `SAFE` / `REVIEW` / `DO_NOT_INSTALL`, `0–100` risk score, and explicit separation of **Enforceable (`HARD_FAIL` / `MANUAL_REVIEW`)** vs. **Advisory (`SQP-2` / `TP4`)** findings.
2. **Multi-Signal Risk & Unicode Inspection**: Exact rule IDs (`TP1–TP3`, `P1–P7`, `E1–E3`, `AST4–AST5`, `TT3`, `LP1–LP4`, `SC1–SC6`, `OH1`, `TR2`, `TM1–TM2`), OWASP LLM/Agentic + MITRE ATLAS tags, highlighted zero-width/bidi/Cyrillic homoglyph codepoints, and **Least-Privilege Capability Reconciliation** (`Declared` vs. `Observed`).
3. **One-Click Break-and-Fix Remediation & SARIF 2.1.0 Export**: Applies deterministic sanitization, least-privilege manifest narrowing, AST-sink hardening, and dependency pinning—re-running the scanner live to verify the risk score drops and exporting OASIS SARIF 2.1.0 JSON.

## 3. Architecture
Zero external runtime dependencies (Python 3.12 standard library + vanilla HTML/CSS/JS):
- `src/skillspector_lab/models.py`: Unified `SkillBundle`, `SkillContext`, `Finding`, `CapabilitySet`, `CorrelationAlert`, and `ScanReport` dataclasses.
- `src/skillspector_lab/context.py`: Parses `SKILL.md` YAML-subset frontmatter, markdown body, `mcp.json` manifests, Python/shell helpers, and dependency files without executing untrusted code.
- `src/skillspector_lab/analyzers.py`:
  - `analyze_static_patterns`: `P1–P3`, `P6–P7`, `E1–E3`, `OH1`, `TR2`.
  - `analyze_tool_poisoning`: `TP1` (hidden metadata/base64), `TP2` (zero-width, bidi overrides, Cyrillic/Greek homoglyph detection via `unicodedata`), `TP3` (parameter-description injection).
  - `analyze_python_ast_taint`: `ast.parse()` inspection for `AST4` (`eval`/`exec`/`subprocess(..., shell=True)`/`os.system`), `AST5` (`chmod`/`rmtree`/`unlink`), and intraprocedural `TT3` taint flows from `os.environ` / sensitive files to network/exec sinks (`E1`/`E2`/`OH1`).
  - `analyze_least_privilege`: Cross-references declared permissions (`SKILL.md` + `mcp.json`) against code-observed capabilities (`LP1` underdeclared, `LP2` wildcard, `LP3` missing, `LP4` overdeclared).
  - `analyze_supply_chain`: `SC1` unpinned, `SC2` remote curl/wget pipe-to-shell, `SC4` offline CVE table, `SC5` abandoned packages, `SC6` Levenshtein typosquatting, `TM1`/`TM2` tool misuse.
- `src/skillspector_lab/pipeline.py`: 5-phase orchestrator (`resolve_input` -> `build_context` -> `run_analyzers` -> `consolidate_and_correlate` -> `report`), Table 5 multi-signal correlations, `0–100` scoring with executable-script multiplier, and non-blocking advisory `SQP-2` heuristic.
- `src/skillspector_lab/sarif.py`: OASIS SARIF 2.1.0 generator (`runs[0].tool.driver.rules` + `results`).
- `src/skillspector_lab/remediator.py`: Deterministic break-and-fix patcher + unified diff generator.
- `src/skillspector_lab/fixtures.py`: The 6 canonical validation bundles matching Paper Table 3.
- `src/skillspector_lab/server.py` & `static/index.html`: Local `ThreadingHTTPServer` + XSS-safe interactive workbench UI.

## 4. Local & Mockable Fallback
- Runs 100% locally in `MOCK_MODE=1` (default) with zero paid cloud infrastructure, zero live OSV.dev network calls, and zero LLM API keys.
- `SC4` CVE lookups use a deterministic embedded offline OSV vulnerability/typosquat fixture catalog.
- Advisory semantic checks (`SQP-2`) run deterministically offline in `MOCK_MODE=1` and never affect the deterministic enforcement verdict.

## 5. Acceptance Criteria (`verify.sh`)
- **Lint**: `ruff check src tests` and `bash -n verify.sh` pass with zero errors.
- **Build**: `python3 -m compileall -q src tests` and `import skillspector_lab` succeed.
- **Smoke**:
  - `pytest -q` passes unit tests for all 6 canonical fixtures, Unicode homoglyph/bidi detection, AST taint tracking, least-privilege reconciliation (`LP1–LP4`), SARIF 2.1.0 schema output, break-and-fix remediation, and HTTP E2E tests.
  - Live `MOCK_MODE=1` HTTP server starts, passes `/health`, `/`, `/api/fixtures`, `/api/scan`, `/api/remediate`, and `/api/sarif` assertions, and cleans up via `trap`.

## 6. Out of Scope
- Live LangGraph/LangSmith cloud tracing or OAuth/LLM provider integrations.
- Dynamic container detonation or runtime eBPF tracing of arbitrary skills.
- Cross-module / interprocedural whole-program Python pointer analysis (bounded to intraprocedural taint per SkillSpector paper Section 2).
