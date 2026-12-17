# AGENTS.md — Overnight Autonomous R&D Lab Guardrails

This repository is an **Overnight Autonomous R&D Lab** designed for unattended execution by Antigravity Remote Agents, `/automation` schedules, and `/swarm` multi-agent runs.

Every agent operating in this repository MUST obey these guardrails without exception.

---

## 1. Git & Pull Request Safety

- **Never push directly to `main`** and **never merge Pull Requests** (no `gh pr merge`, no force pushes to protected branches).
- **Allowed branch naming conventions only:**
  - Radar scouting runs: `radar/YYYY-MM-DD`
  - Prototype build runs: `lab/YYYY-MM-DD-<slug>`
- Always branch from an up-to-date `main`.
- Always publish work exclusively via **Draft Pull Requests** targeting `main`:
  ```bash
  gh pr create --draft --base main --head <branch> --title "<title>" --body "<morning-briefing>"
  ```
- Keep commits atomic, scoped to the active date/slug, and free of untracked scratch files.

---

## 2. Hard Score Gate (`>= 8.0 / 10`)

- Never start designing or coding a prototype unless the top-ranked, non-disqualified item in `radar/YYYY-MM-DD.json` scores **`>= 8.0 / 10`** against `config/rubric.yaml`.
- If the top score is **`< 8.0`**, or if all candidates trigger a disqualifier in `config/rubric.yaml`:
  1. Do **not** create a `lab/*` branch or prototype directory.
  2. Write a concise 3-bullet skip note to `radar/YYYY-MM-DD-briefing.md`.
  3. Exit cleanly with status `0`.

---

## 3. Bounded Self-Healing Loop (Max 3 Retries)

- All prototypes must include an executable `verify.sh` (derived from `scripts/verify_template.sh`) covering lint, build, and smoke tests.
- **Cap test/fix retry loops at 3 attempts.**
  - Run `verify.sh`. If it fails, diagnose and fix, then re-run — up to **3 retry attempts maximum**.
  - Never loop indefinitely or disable tests/linters to manufacture a green run.
- If checks still fail after 3 attempts:
  1. Stop modifying code.
  2. Document the **exact blocker**, failing command, truncated error log, and suspected root cause in the Draft PR body under **Test Results** (with Verdict `BLOCKED`).
  3. Exit cleanly without leaving orphan background processes running.

---

## 4. Zero Paid Infrastructure & Zero Secrets

- **Never provision paid cloud infrastructure** (no `terraform apply`, `cdk deploy`, `sam deploy`, `gcloud run deploy`, paid GPU rentals, or live cloud database creation).
- Every prototype must run locally in the sandbox with deterministic **mockable fallbacks** when external AI/cloud APIs are unavailable.
- **Never commit secrets**, API keys, OAuth tokens, private keys, or `.env` files containing credentials.
  - Use `.env.example` with placeholder values only.
  - Never print, echo, or log credential environment variables or token files.

---

## 5. Repository Layout & Workflow

```text
overnight-rd-lab/
├── AGENTS.md                           # Global guardrails (always enforced)
├── config/
│   ├── sources.yaml                    # High-signal R&D radar sources
│   └── rubric.yaml                     # Weighted 10-point rubric & disqualifiers
├── .agents/skills/
│   ├── signal-scout/SKILL.md           # Daily radar scan, scoring & Drive sync
│   └── prototype-builder/SKILL.md      # Gate check, vertical-slice build & Draft PR
├── scripts/
│   └── verify_template.sh              # Reusable lint/build/smoke verification script
├── radar/                              # Daily YYYY-MM-DD.{json,md} & skip briefings
└── prototypes/                         # Self-contained YYYY-MM-DD-<slug>/ slices
```

### Standard Overnight Pipeline
1. **Scout (`signal-scout`)**: Scans `config/sources.yaml`, applies `config/rubric.yaml`, writes `radar/YYYY-MM-DD.json` and `radar/YYYY-MM-DD.md`, and uploads a copy of `radar/YYYY-MM-DD.md` to the attached Google Drive folder `Overnight-RD-Lab` (`1VZDFGqaemgAzfJY0g09b9CCjQLtplGgd`).
2. **Gate & Build (`prototype-builder`)**: Reads `radar/YYYY-MM-DD.json`. If top score `>= 8.0`, builds a minimal interactive vertical slice on `lab/YYYY-MM-DD-<slug>`, verifies via `verify.sh` (max 3 retries), and opens a Draft PR with a Morning Briefing.
3. **Human Review**: A human reviews the Draft PR in the morning and decides whether to iterate, merge, or close.

---

## 6. `/automation` & `/swarm` Hygiene

- **Idempotency**: Re-running a skill for the same `YYYY-MM-DD` date should update existing artifacts cleanly rather than duplicating files or failing on existing branches.
- **Swarm coordination**: When using `/swarm` to parallelize a vertical slice (e.g., core logic, interactive UI, verification), assign disjoint file ownership inside `prototypes/YYYY-MM-DD-<slug>/`, merge worker outputs into `lab/YYYY-MM-DD-<slug>`, and run a single authoritative `./verify.sh` before opening the Draft PR.
- **Clean shutdown**: Always terminate any temporary local server started during smoke tests (use `trap` cleanup in `verify.sh`).
