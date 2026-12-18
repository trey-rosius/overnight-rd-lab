# CertMem Conflict & Certain-Answer Inspector

A self-contained vertical-slice prototype implementing **CertMem** ([arXiv:2612.24625](https://arxiv.org/html/2612.24625)): long-term LLM agent memory powered by **consistent query answering over prioritized repairs**, partial priority ($\succ$) over source trust and valid time, acyclic dependency rules, deletion tombstones ($\dagger$), and rooted path queries.

Runs **100% locally** on Python 3.12 with **zero external dependencies**, **zero paid infrastructure**, and **zero API keys** (`MOCK_MODE=1` default).

---

## Quick Start (One Command)

```bash
cd prototypes/2026-12-18-certmem-certain-answer-memory
PYTHONPATH=src MOCK_MODE=1 python3 -m certmem_inspector
```

Then open `http://127.0.0.1:8765` in your browser.

---

## Verification

Run the automated lint, build, and smoke suite:

```bash
./verify.sh
```

What `./verify.sh` verifies:
1. **Lint**: `ruff check src tests` and `bash -n verify.sh`
2. **Build**: `python3 -m compileall -q src tests` and package import check
3. **Smoke (`MOCK_MODE=1`)**: `pytest -q` (unit tests, Proposition 4.3 write-order invariance, randomized property check vs. brute-force preferred repairs, and HTTP E2E tests) + live HTTP server startup, `/health`, `/api/scenarios`, `/api/inspect`, `/` HTML checks, and clean `trap` teardown.

---

## Features Demonstrated
- **Side-by-Side Comparison**: `Newest-by-Arrival` vs. `Valid-Time Overwrite` vs. `CertMem`.
- **Stage-3 Agent Tool Contract (`memory_query`)**: Returns `determined`, `undetermined` (with reason, without leaking candidates), `not_stored`, or `not_found`.
- **Visual Conflict DAG & Preferred Repairs**: Inspect dominated vs. maximal surviving versions $\mathsf{poss}(\mathcal{B})$, rule-derived updates/retractions ($\bot_v$), and tombstones ($\dagger$).
- **Live 10x Write-Order Shuffle Check**: Proves CertMem answers are invariant to fact arrival order $\pi$.
