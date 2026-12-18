---
name: signal-scout
description: Scan config/sources.yaml for recent high-signal AI, cloud, agent-protocol, cybersecurity, post-quantum cryptography (PQC), security tutorial, arXiv, and hackathon opportunities, score them against config/rubric.yaml with topic diversity, write radar/YYYY-MM-DD.{json,md}, and sync the markdown summary to the Overnight-RD-Lab Google Drive folder.
---

# Signal Scout Skill

Run an unattended or on-demand R&D radar sweep to identify the **top 3 buildable opportunities** for today (`YYYY-MM-DD`, UTC) and publish structured artifacts for `prototype-builder`, `video-producer`, and human review.

Always obey all rules in `AGENTS.md` (no direct pushes to `main`, no PR merges, no secrets).

---

## Inputs & Configuration

1. Read `AGENTS.md` to confirm global guardrails.
2. Read `config/sources.yaml` for source categories, feeds/URLs, keywords, filtering rules, and `lookback_days`.
3. Read `config/rubric.yaml` for weights, scoring anchors, `allowed_categories`, `topic_diversity`, `security_vertical_slice_policy`, build gate (`>= 8.0`), and disqualifiers.

---

## Procedure

### Step 1: Prepare Date & Branch
- Set `TODAY=$(date -u +%Y-%m-%d)`.
- If publishing radar artifacts via GitHub, branch from `main` onto `radar/${TODAY}` (create or switch cleanly if it already exists). Never commit or push directly to `main`.

### Step 2: Gather Candidates Across All Categories
Collect fresh candidates (default lookback: `lookback_days` from `config/sources.yaml`) from every category:
1. **Cloud platform releases (`cloud_serverless`)**: AWS Serverless, Bedrock/AgentCore, Google Cloud, and Gemini API changelogs/blogs.
2. **Agent ecosystems & protocols (`ai_agents`)**: MCP, A2A, Google ADK, AWS Strands, LangGraph, PydanticAI, and durable execution engines (Temporal, Restate, Inngest, DBOS).
3. **arXiv `cs.AI` & `cs.SE` (`ai_agents`)**: Only keep papers with a **verified public code link** (`github.com`, `gitlab.com`, or `huggingface.co`).
4. **Hackathons & startup grants (`ai_agents` / `cloud_serverless`)**: Only keep active opportunities open for submission with at least `min_days_remaining`.
5. **Cybersecurity exploits & cloud/AI breaches (`cybersecurity`)**: CISA KEV Catalog & Alerts (`cisa.gov`), Google Threat Intelligence / Project Zero, AWS Security Blog, and BleepingComputer / The Hacker News — **filtered strictly for concrete CVEs, cloud/IAM/AI breaches, and actionable architectural lessons** (reject generic fearmongering).
6. **Post-Quantum Cryptography (`pqc`)**: NIST CSRC PQC updates & IR 8547 / FIPS 203–205 transition guidance, AWS Cryptography / KMS ML-KEM & Cloudflare PQC engineering blogs, and arXiv `cs.CR` papers with **verified public code** (`github.com`, `gitlab.com`, or `huggingface.co`).
7. **Security tutorials & AI security (`security_tutorial`)**: OWASP GenAI / Agentic Security Top 10 & MITRE ATLAS updates, open-source purple-team / adversary emulation tools (Stratus Red Team, Atomic Red Team, cloud misconfiguration labs), and hands-on cloud/AI security tutorials (IAM privilege escalation, RAG/MCP prompt-injection defenses, CBOM cryptographic inventory, hybrid TLS 1.3 + ML-KEM).

Prefer primary sources (official changelogs, CISA/NIST advisories, GitHub release notes, arXiv API/abstracts, official challenge pages). Deduplicate overlapping announcements pointing to the same release, CVE, or paper.

### Step 3: Filter Disqualifiers, Score Candidates & Apply Topic Diversity
For each candidate, check every disqualifier in `config/rubric.yaml` first:
- **Generic PDF/RAG wrapper**: Reject thin chat-over-docs clones.
- **Paid-API-only lock-in without mockable fallback**: Reject if it cannot run and verify deterministically offline/locally.
- **Pure news announcement or fearmongering with no buildable angle**: Reject press releases, funding-only posts, generic security fearmongering without concrete CVE/architectural mechanics, or closed waitlists without an SDK, spec, repo, or safe break-and-fix lab angle.
- **Weaponized live exploit targeting external systems**: Reject anything requiring live exploit payloads or scanning against external targets.

Assign each surviving candidate one `category` from the 5 allowed values:
- `ai_agents`
- `cybersecurity`
- `pqc`
- `security_tutorial`
- `cloud_serverless`

For **`cybersecurity`**, **`pqc`**, and **`security_tutorial`** items, `vertical_slice_idea` may be a **safe, local, offline break-and-fix simulation** (for example, demonstrating a vulnerable vs. patched IAM/middleware/cloud config, a CBOM cryptographic inventory scanner, a local RAG/MCP prompt-injection defense harness, or an offline hybrid TLS 1.3 + ML-KEM key-exchange demo — **never** live exploit payloads against external targets).

Score every surviving candidate on a `0.0–10.0` scale across the 4 weighted dimensions:
- `novelty` (`0.25`)
- `buildability` — vertical slice in `< 3 hours` (`0.30`)
- `leverage` — commercial, startup, security, or dev-community pull (`0.25`)
- `demoability` — visual/interactive demoability (`0.20`)

Compute the final weighted score rounded to 2 decimal places:
```text
score = round(novelty * 0.25 + buildability * 0.30 + leverage * 0.25 + demoability * 0.20, 2)
```

Sort descending by `score` and select the **top 3** opportunities subject to the **Topic Diversity Rule** (`config/rubric.yaml`):
1. **No single-category sweep**: Do not return 3 items from the same `category` (at most 2 items may share a `category` in the Top 3; if the top 3 by raw score share one `category`, replace slot #3 with the highest-scoring non-disqualified candidate from a different `category`).
2. **Guaranteed Security / PQC representation when qualifying**: Whenever at least one non-disqualified candidate in `cybersecurity`, `pqc`, or `security_tutorial` scores **`>= 8.0 / 10`**, ensure **at least 1 of the Top 3** opportunities comes from those categories (promoting the highest-scoring qualifying security/PQC candidate into slot #3 if none already placed in slots #1–#3, then keeping the final Top 3 ordered by descending `score`).

### Step 4: Write `radar/YYYY-MM-DD.json`
Write valid, pretty-printed JSON to `radar/${TODAY}.json` matching this exact schema:

```json
{
  "date": "YYYY-MM-DD",
  "generated_at": "YYYY-MM-DDTHH:MM:SSZ",
  "rubric_version": "1.1",
  "build_gate": 8.0,
  "top_score": 8.65,
  "qualifies_for_build": true,
  "opportunities": [
    {
      "title": "Concise opportunity title",
      "url": "https://primary-source-url",
      "category": "ai_agents",
      "score": 8.65,
      "breakdown": {
        "novelty": 8.5,
        "buildability": 9.0,
        "leverage": 8.5,
        "demoability": 8.5
      },
      "slug": "lowercase-kebab-case-slug",
      "why_now": "1-2 sentences explaining the fresh catalyst and timing.",
      "vertical_slice_idea": "Concrete <3h local vertical slice (or safe offline break-and-fix security/PQC simulation) with mockable fallback and interactive demo."
    }
  ]
}
```

Validation rules for `radar/${TODAY}.json`:
- `opportunities` must contain at most 3 items sorted by descending `score`.
- Every item must include all 8 required keys: `title`, `url`, `category`, `score`, `breakdown`, `slug`, `why_now`, `vertical_slice_idea`.
- `category` must be one of: `ai_agents`, `cybersecurity`, `pqc`, `security_tutorial`, `cloud_serverless`.
- Topic Diversity Rule must hold: when 3 opportunities are returned, not all 3 may share the same `category`, and at least 1 must be in `cybersecurity`, `pqc`, or `security_tutorial` whenever a qualifying (`>= 8.0`) security/PQC candidate exists.
- `slug` must match `^[a-z0-9]+(-[a-z0-9]+)*$` (max 40 characters).
- `top_score` equals `opportunities[0].score` (or `0.0` if empty), and `qualifies_for_build` is `top_score >= 8.0`.

### Step 5: Write `radar/YYYY-MM-DD.md`
Create a concise, human-readable radar report at `radar/${TODAY}.md` containing:
- Date, build-gate verdict (`GO >= 8.0` or `NO-GO < 8.0`), and top score.
- Summary comparison table of the top 3 opportunities (Rank, Title, Category, Slug, Score, Breakdown, Link).
- One short subsection per opportunity detailing **Category**, **Why Now**, **Vertical Slice Idea** (explicitly noting safe local offline simulation for security/PQC items), and **Mockable Local Strategy**.
- A brief **Filtered / Disqualified Notes** list (1 line each) so reviewers see what noise or fearmongering was rejected.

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
