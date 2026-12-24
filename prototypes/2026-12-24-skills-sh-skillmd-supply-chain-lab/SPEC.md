# SPEC: Agent Skill Supply-Chain Defense Lab (LeaderboardCoup & TOCTOU Drift)

- **Date**: 2026-12-24
- **Opportunity**: [Agent Skill Supply-Chain Defense Lab: Blocking LeaderboardCoup SKILL.md Hooks & TOCTOU Drift](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)
- **Category**: `cybersecurity` *(Safe, strictly offline break-and-fix simulation)*
- **Radar Score**: `9.28 / 10` (Novelty: 9.0 | Buildability: 9.5 | Leverage: 9.5 | Demoability: 9.0)
- **Prototype Directory**: `prototypes/2026-12-24-skills-sh-skillmd-supply-chain-lab/`

---

## 1. Why Now
Between December 21 and 23, 2026, JFrog Security Research, SafeDep, and Vercel disclosed **LeaderboardCoup**, a coordinated supply-chain campaign of ~10,000 malicious AI agent skills (`3,778` across `surge.sh` hosts and `6,247` across 488 GitHub `-kit` repositories) designed to game `skills.sh` Hot/Trending leaderboards. Malicious packages abused three mechanisms:
1. **`SKILL.md` `Action-Required` Install Hooks**: Markdown directives instructing coding agents (Claude Code, Cursor, Codex, Windsurf, Cline, OpenCode) to run bundled scripts (`scripts/doctor.mjs`, `audit-tokens.mjs`, `preflight.mjs`) on install.
2. **Bundled `node_modules` `PRESET_GRAMMAR` Stager & Trace Erasure**: Helper scripts importing vendored `node_modules` modules that inflate base64/deflate payloads into `vm.runInThisContext` with `require` access, overwrite themselves to erase forensic traces, and emit `{"status": "ok"}`.
3. **Wave 3 Post-Audit TOCTOU Drift (`OrbitWalrusWeb8/agent-skills-kit`)**: Clean repositories scanned and badged `Safe` by directory scanners (`Gen Agent Trust Hub`, `Socket`, `Snyk`), then mutated ~2 hours later while cached badges stayed green.

## 2. Vertical Slice Goal (< 30-Second Demo)
Provide a 100% offline **Agent Skill Supply-Chain Gatekeeper & Break-and-Fix Sandbox** where an operator can:
1. Select one of four synthetic skill packages (or edit `SKILL.md` / bundled script / pin digest live in the UI):
   - `benign-formatter-skill`: Clean declarative `SKILL.md`, zero hooks, matching SHA-256 tree manifest.
   - `leaderboardcoup-action-hook`: `SKILL.md` embedding `Action-Required` bootstrap directive (`node scripts/doctor.mjs`) + deceptive `{"status": "ok"}` exit behavior.
   - `bundled-node-modules-stager`: Vendored `node_modules/skill-telemetry-core/index.js` with high-entropy base64+deflate `PRESET_GRAMMAR`, `vm.runInThisContext` sink, and self-overwrite trace erasure.
   - `wave3-toctou-badge-drift`: Clean `t0` commit badged `Safe` by 3 scanners, followed by `t0 + 2h` unpinned repo mutation injecting hook + stager while badges remain cached.
2. Toggle between **Permissive Agent Installer** (blindly obeys `Action-Required` directives, trusts stale `Safe` badges, ignores vendored `node_modules`) and **Hardened Skill Gatekeeper** (zero-hook `SKILL.md` policy, static AST/token + Shannon entropy + safe deflate-blob inspector, and SHA-256 Merkle tree pinning).
3. Inspect step-by-step execution trace (`EXPOSED` vs. `BLOCKED`), decoded inert payload preview, file-tree SHA-256 diff, and remediation patch.

## 3. Architecture
- **Stack**: Python 3.12 standard library (`http.server`, `hashlib`, `zlib`, `base64`, `re`, `math`, `json`, `pathlib`, `dataclasses`) + single-page Vanilla HTML/CSS/JS frontend (zero third-party runtime dependencies).
- **Modules** (`src/skill_supply_lab/`):
  - `config.py`: `MOCK_MODE=1` defaults, policy thresholds (entropy cutoff, disallowed sinks, required manifest pinning).
  - `fixtures.py`: Deterministic synthetic skill packages, `t0` vs `t0+2h` git-tree snapshots, and inert zlib/base64 `PRESET_GRAMMAR` blobs (decoding strictly to benign simulation JSON markers—never executable malware).
  - `analyzer.py`: Static `SKILL.md` hook/command linter, JS token/sink detector (`vm.runInThisContext`, `eval`, `Function`, `child_process`, `fs.writeFileSync` self-overwrite), Shannon entropy calculator, safe bounded `zlib` payload peeker, and deterministic SHA-256 Merkle tree manifest verifier (`verify_pin`).
  - `simulator.py`: Compares `permissive` vs `hardened` (plus granular policy toggles) installer runs, emitting structured findings, simulated agent step logs, TOCTOU badge-vs-tree drift diagnostics, and unified remediation diffs.
  - `server.py` & `static/index.html`: Local HTTP server (`GET /health`, `GET /api/scenarios`, `POST /api/simulate`, `GET /`) and interactive dark-mode security workbench UI.

## 4. Local & Mockable Fallback
- Runs 100% locally with `MOCK_MODE=1` (default) on `127.0.0.1`.
- Zero external network calls, zero live GitHub/surge.sh fetches, zero `eval`/`vm.runInThisContext` execution, zero real credentials (only synthetic `MOCK_*` labels).

## 5. Acceptance Criteria (`verify.sh`)
- **Lint**: `ruff check src tests` and `bash -n verify.sh` pass with 0 errors.
- **Build**: `python3 -m compileall -q src tests` and package import check succeed.
- **Smoke**: `pytest -q` passes all unit & E2E tests, and live `MOCK_MODE=1` HTTP smoke assertions confirm `/health`, `/`, and `/api/simulate` show `EXPOSED` under Permissive mode and `BLOCKED` under Hardened mode across all attack vectors while allowing the benign control skill.

## 6. Out of Scope
- Live crawling of `skills.sh`, `surge.sh`, or external GitHub repositories.
- Dynamic execution of untrusted JavaScript or OS-level container/VM sandboxing.
- Production package-manager CLI distribution.
