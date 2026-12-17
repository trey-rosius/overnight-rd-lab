---
name: signal-scout
description: Scan config/sources.yaml for recent high-signal AI, cloud, agent-protocol, arXiv, and hackathon opportunities, score them against config/rubric.yaml, write radar/YYYY-MM-DD.{json,md}, and sync the markdown summary to the Overnight-RD-Lab Google Drive folder.
---

# Signal Scout Skill

Run an unattended or on-demand R&D radar sweep to identify the **top 3 buildable opportunities** for today (`YYYY-MM-DD`, UTC) and publish structured artifacts for `prototype-builder` and human review.

Always obey all rules in `AGENTS.md` (no direct pushes to `main`, no PR merges, no secrets).

---

## Inputs & Configuration

1. Read `AGENTS.md` to confirm global guardrails.
2. Read `config/sources.yaml` for source categories, feeds/URLs, keywords, and `lookback_days`.
3. Read `config/rubric.yaml` for weights, scoring anchors, build gate (`>= 8.0`), and disqualifiers.

---

## Procedure

### Step 1: Prepare Date & Branch
- Set `TODAY=$(date -u +%Y-%m-%d)`.
- If publishing radar artifacts via GitHub, branch from `main` onto `radar/${TODAY}` (create or switch cleanly if it already exists). Never commit or push directly to `main`.

### Step 2: Gather Candidates Across All Categories
Collect fresh candidates (default lookback: `lookback_days` from `config/sources.yaml`) from every category:
1. **Cloud platform releases**: AWS Serverless, Bedrock/AgentCore, Google Cloud, and Gemini API changelogs/blogs.
2. **Agent ecosystems & protocols**: MCP, A2A, Google ADK, AWS Strands, LangGraph, PydanticAI, and durable execution engines (Temporal, Restate, Inngest, DBOS).
3. **arXiv `cs.AI` & `cs.SE`**: Only keep papers with a **verified public code link** (`github.com`, `gitlab.com`, or `huggingface.co`).
4. **Hackathons & startup grants**: Only keep active opportunities open for submission with at least `min_days_remaining`.

Prefer primary sources (official changelogs, GitHub release notes, arXiv API/abstracts, official challenge pages). Deduplicate overlapping announcements pointing to the same release or paper.

### Step 3: Filter Disqualifiers & Score Candidates
For each candidate, check every disqualifier in `config/rubric.yaml` first:
- **Generic PDF/RAG wrapper**: Reject thin chat-over-docs clones.
- **Paid-API-only lock-in without mockable fallback**: Reject if it cannot run and verify deterministically offline/locally.
- **Pure news announcement with no buildable angle**: Reject press releases, funding-only posts, or closed waitlists without an SDK, spec, or repo.

Score every surviving candidate on a `0.0–10.0` scale across the 4 weighted dimensions:
- `novelty` (`0.25`)
- `buildability` — vertical slice in `< 3 hours` (`0.30`)
- `leverage` — commercial, startup, or dev-community pull (`0.25`)
- `demoability` — visual/interactive demoability (`0.20`)

Compute the final weighted score rounded to 2 decimal places:
```text
score = round(novelty * 0.25 + buildability * 0.30 + leverage * 0.25 + demoability * 0.20, 2)
```
Sort descending by `score` and select the **top 3** opportunities.

### Step 4: Write `radar/YYYY-MM-DD.json`
Write valid, pretty-printed JSON to `radar/${TODAY}.json` matching this exact schema:

```json
{
  "date": "YYYY-MM-DD",
  "generated_at": "YYYY-MM-DDTHH:MM:SSZ",
  "rubric_version": "1.0",
  "build_gate": 8.0,
  "top_score": 8.65,
  "qualifies_for_build": true,
  "opportunities": [
    {
      "title": "Concise opportunity title",
      "url": "https://primary-source-url",
      "score": 8.65,
      "breakdown": {
        "novelty": 8.5,
        "buildability": 9.0,
        "leverage": 8.5,
        "demoability": 8.5
      },
      "slug": "lowercase-kebab-case-slug",
      "why_now": "1-2 sentences explaining the fresh catalyst and timing.",
      "vertical_slice_idea": "Concrete <3h local vertical slice with mockable fallback and interactive demo."
    }
  ]
}
```

Validation rules for `radar/${TODAY}.json`:
- `opportunities` must contain at most 3 items sorted by descending `score`.
- Every item must include all 7 required keys: `title`, `url`, `score`, `breakdown`, `slug`, `why_now`, `vertical_slice_idea`.
- `slug` must match `^[a-z0-9]+(-[a-z0-9]+)*$` (max 40 characters).
- `top_score` equals `opportunities[0].score` (or `0.0` if empty), and `qualifies_for_build` is `top_score >= 8.0`.

### Step 5: Write `radar/YYYY-MM-DD.md`
Create a concise, human-readable radar report at `radar/${TODAY}.md` containing:
- Date, build-gate verdict (`GO >= 8.0` or `NO-GO < 8.0`), and top score.
- Summary comparison table of the top 3 opportunities (Rank, Title, Slug, Score, Breakdown, Link).
- One short subsection per opportunity detailing **Why Now**, **Vertical Slice Idea**, and **Mockable Local Strategy**.
- A brief **Filtered / Disqualified Notes** list (1 line each) so reviewers see what noise was rejected.

### Step 6: Sync `radar/YYYY-MM-DD.md` to Google Drive
Upload a copy of `radar/${TODAY}.md` to the attached Google Drive folder **`Overnight-RD-Lab`** (Folder ID: `1VZDFGqaemgAzfJY0g09b9CCjQLtplGgd`) using the `gdrive` CLI:

```bash
FOLDER_ID="1VZDFGqaemgAzfJY0g09b9CCjQLtplGgd"
FILE_NAME="${TODAY}.md"

# Verify Drive login
gdrive auth status

# Check if today's radar file already exists in Overnight-RD-Lab
EXISTING_ID=$(gdrive readonly ls "$FOLDER_ID" --json \
  | jq -r --arg name "$FILE_NAME" '.[] | select(.name == $name) | .id' \
  | head -n 1)

if [ -n "$EXISTING_ID" ]; then
  gdrive mutate update "$EXISTING_ID" "radar/${TODAY}.md"
else
  gdrive mutate upload "radar/${TODAY}.md" --parent "$FOLDER_ID"
fi
```

Record the resulting Drive file ID or link in your final run summary (or note the exact error if `gdrive` is unavailable without failing the local radar JSON/MD output).

### Step 7: Commit & Draft PR (When Running Standalone)
If `signal-scout` is running as a standalone `/automation` job (not immediately chained into `prototype-builder`):
1. Stage `radar/${TODAY}.json` and `radar/${TODAY}.md`.
2. Commit on `radar/${TODAY}` and push to `origin radar/${TODAY}`.
3. Open (or update) a **Draft PR** targeting `main` via `gh pr create --draft --base main --head radar/${TODAY} --title "radar(${TODAY}): daily R&D signal report" --body "..."`.
