# SPEC: CertMem Conflict & Certain-Answer Inspector

## 1. Opportunity & Source
- **Title**: CertMem: Certain-Answer Long-Term Memory Engine for LLM Agents
- **Source**: [arXiv:2612.24625](https://arxiv.org/html/2612.24625) (published Dec 15–16, 2026)
- **Radar Score**: `8.88 / 10` (Novelty: 9.0 | Buildability: 9.0 | Leverage: 8.5 | Demoability: 9.0)
- **Why Now**: Standard agent memory layers (write-time consolidation, newest-by-arrival, or valid-time overwrite) assume every conflict has a single winner under a total order. When evidence is only partially ordered (undated notes, lower-trust reports, out-of-order emails), or when a dependent fact loses its supporting condition, single-winner memory returns confident hallucinations. CertMem models agent memory as **consistent query answering over prioritized repairs** with keys, acyclic dependency rules, and tombstones—returning a value only when **every** preferred repair agrees.

## 2. Vertical Slice Goal (< 30 Second Demo)
A developer opens the local **CertMem Conflict & Certain-Answer Inspector** web UI (`http://127.0.0.1:8765`), picks a multi-session scenario (e.g., *Partially Ordered Cities*, *Medication Dependency Cascade/Absence*, *Late-Arriving Email + 10x Shuffle*, *Deletion Tombstone*, or *2-Hop Rooted Path*), or authors custom session turns, and immediately sees:
1. **Side-by-Side Verdict Comparison**: *Newest-by-Arrival* vs. *Valid-Time Overwrite* vs. *CertMem* (`determined`, `undetermined`, `not_stored`, `not_found`).
2. **Stage-3 Agent Tool Output (`memory_query`)**: Exact payload exposed to an agent—exposing why an answer is `undetermined` without leaking candidate values that tempt guessing.
3. **Interactive Conflict DAG & Preferred Repairs**: Visual dominance graph showing partial order $\succ$, dominated vs. surviving maximal versions, rule-derived updates/retractions ($\bot_v$), tombstones ($\dagger$), and a live **10x Write-Order Shuffle Invariance Check** proving Proposition 4.3.

## 3. Architecture
Zero external runtime dependencies (100% Python 3.12 standard library + static HTML/CSS/SVG/JS):
- `src/certmem_inspector/engine.py`: Formal CertMem core:
  - `FactVersion`, `DependencyRule`, `MemoryStore`
  - Strict partial priority $\succ$: higher channel trust $\rho$ wins; at equal trust, later non-null valid time $\tau$ wins; undated or tied versions stay incomparable; arrival order $\pi$ is ignored.
  - Acyclic rule-graph topological evaluation with branch-consistent evaluation, replacement values ($w$), unknown-change markers ($\bot_v$), and tombstones ($\dagger$).
  - Rooted path query evaluator (`query_path`) + brute-force `enumerate_preferred_repairs()` reference oracle for soundness/maximality verification.
- `src/certmem_inspector/baselines.py`: `NewestByArrivalBaseline` and `ValidTimeOverwriteBaseline` single-winner evaluators for direct comparison.
- `src/certmem_inspector/extractor.py`: Deterministic `MOCK_MODE=1` session transcript parser and natural-language rooted-path query translator (plus optional `MOCK_MODE=0` OpenAI-compatible HTTP hook).
- `src/certmem_inspector/scenarios.py`: 5 pre-built multi-session scenarios plus `run_order_independence_check()`.
- `src/certmem_inspector/server.py` & `static/index.html`: Local `ThreadingHTTPServer` + interactive inspector dashboard.

## 4. Local & Mockable Fallback
- Runs 100% locally in `MOCK_MODE=1` (default) with zero paid cloud infrastructure, zero external databases, and zero API keys.
- All session fact extraction and NL-to-path query translation in default mode use deterministic local parsers (`MockSessionExtractor`, `MockQueryTranslator`).
- Switching `MOCK_MODE=0` optionally enables an OpenAI-compatible chat-completions endpoint via `CERTMEM_LLM_BASE_URL` and `CERTMEM_LLM_API_KEY` (never required or invoked during verification).

## 5. Acceptance Criteria (`verify.sh`)
- **Lint**: `ruff check src tests` passes cleanly with zero errors; `bash -n verify.sh` passes.
- **Build**: `python3 -m compileall -q src tests` succeeds and package imports cleanly.
- **Smoke**:
  - `pytest -q` passes unit, property-based (comparing `query_path` against brute-force `enumerate_preferred_repairs`), order-independence, and HTTP E2E tests.
  - Live `MOCK_MODE=1` HTTP server starts cleanly, answers `/health`, `/api/scenarios`, `/api/inspect`, `/api/parse-session`, and serves `/` HTML, then terminates cleanly via `trap` cleanup.

## 6. Out of Scope
- Live LLM benchmark runs across 262K-token FC-PO / MEME datasets.
- Persistent SQL/vector storage backends or multi-node clustering.
- Full MCP server stdio wrapper (focus is on the `memory_query` tool contract + visual conflict/repair inspector).
