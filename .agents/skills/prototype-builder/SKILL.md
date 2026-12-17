---
name: prototype-builder
description: Enforce the 8.0/10 score gate on today's radar/YYYY-MM-DD.json, build a minimal verified vertical slice on lab/YYYY-MM-DD-<slug> with at most 3 self-healing verify.sh retries, and open a Draft PR with a Morning Briefing.
---

# Prototype Builder Skill

Transform today's top-scoring radar opportunity into a self-contained, runnable, verified vertical-slice prototype and deliver a concise Morning Briefing via a **Draft PR** targeting `main`.

Always obey all rules in `AGENTS.md` (never push to `main`, never merge PRs, hard `>= 8.0` gate, max 3 retry attempts, zero paid cloud infra, zero committed secrets).

---

## Procedure

### Step 1: Load & Validate Today's Radar
- Set `TODAY=$(date -u +%Y-%m-%d)`.
- Read `radar/${TODAY}.json` (or an explicitly requested radar date if specified by the user/automation).
- Verify that `opportunities` exists and extract the highest-scoring item: `top = opportunities[0]` (`title`, `url`, `score`, `breakdown`, `slug`, `why_now`, `vertical_slice_idea`).

### Step 2: Enforce the Hard Score Gate (`>= 8.0 / 10`)
- Check whether `top.score >= 8.0` (and confirm no disqualifier from `config/rubric.yaml` was missed).
- **If `radar/${TODAY}.json` has no qualifying item or `top.score < 8.0`:**
  1. Do **not** create a `lab/*` branch or any directory under `prototypes/`.
  2. Write a crisp **3-bullet skip note** to `radar/${TODAY}-briefing.md`:
     ```markdown
     # Overnight R&D Briefing — YYYY-MM-DD (SKIPPED)

     - **Gate Decision**: Skipped prototype build because top radar score was `<score>/10` (threshold: `8.0/10`).
     - **Top Candidate Reviewed**: `<title>` (`<url>`) — `<concise gap from rubric breakdown>`.
     - **Next Action**: Waiting for the next `signal-scout` sweep; no `lab/*` branch or Draft PR created.
     ```
  3. Exit cleanly (`0`).

### Step 3: Create Feature Branch & 1-Page Spec
When `top.score >= 8.0`:
1. Ensure working tree is clean on `main` (or carries today's radar files if chained), then create branch:
   ```bash
   git checkout -b "lab/${TODAY}-${SLUG}"
   ```
2. Create directory `prototypes/${TODAY}-${SLUG}/`.
3. Write a crisp, 1-page **`prototypes/${TODAY}-${SLUG}/SPEC.md`** covering:
   - **Opportunity & Source**: Title, URL, radar score, and why now.
   - **Vertical Slice Goal**: Exact end-to-end user flow demonstrable in `< 30 seconds`.
   - **Architecture**: Minimal components, data flow, and chosen stack (prefer lightweight Python 3.12, Node.js 22 / TypeScript, or static HTML/JS).
   - **Local & Mockable Fallback**: How the prototype runs 100% locally with zero paid cloud infrastructure and zero live API keys (e.g., deterministic mock provider toggled via env var).
   - **Acceptance Criteria**: Concrete lint, build, and smoke-test assertions verified by `verify.sh`.
   - **Out of Scope**: Deliberate non-goals to stay within `< 3 hours`.

### Step 4: Build the Minimal Working Vertical Slice
- Implement the vertical slice strictly inside `prototypes/${TODAY}-${SLUG}/`.
- Include a concise `README.md` with one-command local run instructions and `.env.example` (placeholders only, never real secrets).
- Prioritize interactive visual demoability (e.g., local web UI, trace viewer, or interactive CLI/TUI) backed by clean, testable core logic.
- Optional `/swarm` acceleration: if the slice splits cleanly into independent modules (e.g., core engine vs. interactive UI vs. tests), assign disjoint file paths inside `prototypes/${TODAY}-${SLUG}/` and consolidate before verification.
- Never provision paid cloud resources or commit secrets.

### Step 5: Create `verify.sh` & Run Bounded Self-Healing Loop (Max 3 Retries)
1. Copy `scripts/verify_template.sh` to `prototypes/${TODAY}-${SLUG}/verify.sh`, customize the `lint`, `build`, and `smoke` phases for the prototype's stack, and ensure `chmod +x prototypes/${TODAY}-${SLUG}/verify.sh`.
2. Execute:
   ```bash
   (cd "prototypes/${TODAY}-${SLUG}" && ./verify.sh)
   ```
3. **Self-healing retry cap (strict maximum of 3 attempts):**
   - If `verify.sh` fails, inspect the exact error, apply a targeted fix, and re-run.
   - Track retry count (`1/3`, `2/3`, `3/3`). Never weaken assertions or skip failing checks to fake a pass.
   - If `verify.sh` passes within the cap, record verdict `PASSED` and exact command summaries.
   - If `verify.sh` still fails after **3 retry attempts**, stop editing immediately, record verdict `BLOCKED` along with the exact failing phase, command, error output, and root-cause hypothesis, and proceed to Step 6 so the blocker is surfaced transparently in the Draft PR.

### Step 6: Commit, Push & Open Draft PR with Morning Briefing
1. Verify `git status` contains only intended files under `prototypes/${TODAY}-${SLUG}/` (and `radar/${TODAY}.*` if not yet on `main`) and confirm zero secrets are staged.
2. Commit and push to `origin`:
   ```bash
   git add "prototypes/${TODAY}-${SLUG}"
   git commit -m "lab(${TODAY}): ${SLUG} vertical-slice prototype"
   git push -u origin "lab/${TODAY}-${SLUG}"
   ```
3. Open a **Draft PR** against `main` (never merge):
   ```bash
   gh pr create --draft \
     --base main \
     --head "lab/${TODAY}-${SLUG}" \
     --title "lab(${TODAY}): ${TITLE} [${VERDICT}]" \
     --body "<morning-briefing-markdown>"
   ```

The PR body **must** follow this Morning Briefing structure:

```markdown
## Morning Briefing — YYYY-MM-DD

### Verdict
- **Status**: `PASSED` | `BLOCKED (after 3/3 retries)`
- **Opportunity**: [<title>](<url>)
- **Radar Score**: `<score>/10` (Novelty: X | Buildability: X | Leverage: X | Demoability: X)
- **Prototype Path**: `prototypes/YYYY-MM-DD-<slug>/`

### Architecture TL;DR
- Bullet 1: Core problem and vertical-slice entry point.
- Bullet 2: Key module or protocol implementation.
- Bullet 3: Local/mockable fallback design (zero paid infra).
- Bullet 4: Interactive UI / visual demo surface.
- Bullet 5: Verification harness and key trade-offs.

### Test Results
- **Command**: `(cd prototypes/YYYY-MM-DD-<slug> && ./verify.sh)`
- **Retries Used**: `0/3` (or `N/3`)
- **Lint**: PASS / FAIL — brief detail
- **Build**: PASS / FAIL — brief detail
- **Smoke**: PASS / FAIL — brief detail
- **Blocker (if BLOCKED)**: Exact failing command, error snippet, and suggested next fix.

### Draft Technical Post
> Short, punchy technical post (3–5 sentences) highlighting the newly released capability/paper, what the overnight vertical slice proved, and an invitation to inspect the demo.
```

Exit cleanly once the Draft PR URL is created and reported.
