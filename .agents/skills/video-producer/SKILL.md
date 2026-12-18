---
name: video-producer
description: Read today's radar/YYYY-MM-DD.json (up to top 3 opportunities), filter by the 8.0/10 gate, craft a distinct 90-second (9:16) ElevenLabs-ready spoken script for each qualifying item (using the dedicated Security & PQC Script Format for cybersecurity, pqc, and security_tutorial items), queue explainer jobs via JSON-RPC 2.0 on studio.educloud.academy, commit the videos receipt array in radar/YYYY-MM-DD-video.json on radar/YYYY-MM-DD, and sync to Google Drive.
---

# Video Producer Skill

Turn all qualifying top-3 overnight R&D signals (scoring `>= 8.0 / 10`) into distinct 90-second (`1.5`-minute) `9:16` vertical short-form explainer video jobs queued on `studio.educloud.academy`—where narration audio is rendered automatically via **ElevenLabs** (no manual voice recording required)—record the full `videos` receipt array in `radar/YYYY-MM-DD-video.json`, and sync a copy to Google Drive.

Always obey every guardrail in `AGENTS.md` (hard `>= 8.0/10` score gate, never push directly to `main`, never merge PRs, never commit or echo secrets/tokens).

---

## Procedure

### Step 1: Load Today's Radar (Top 3) & Prototype Context
1. Set `TODAY=$(date -u +%Y-%m-%d)` (or use an explicitly requested `YYYY-MM-DD` date).
2. Refresh remote refs (`git fetch origin`).
3. Load `radar/${TODAY}.json` (and optionally `radar/${TODAY}.md` for extra deep-dive quotes/context) from the first available source:
   - `origin/radar/${TODAY}:radar/${TODAY}.json` (`git show "origin/radar/${TODAY}:radar/${TODAY}.json"`)
   - `origin/main:radar/${TODAY}.json` (`git show "origin/main:radar/${TODAY}.json"`)
   - Local `radar/${TODAY}.json` if present on the active branch.
4. Read up to the **top 3** opportunities (`opportunities[0..2]`), recording each item's 1-based `rank` (`1`, `2`, `3`), `title`, `url`, `category` (`ai_agents`, `cybersecurity`, `pqc`, `security_tutorial`, `cloud_serverless`; default to standard R&D format if omitted on legacy radar files), `score`, `breakdown`, `slug`, `why_now`, and `vertical_slice_idea`.
5. Gather item-specific context:
   - **Rank #1**: Check whether the overnight prototype was built for its `slug` (checking `origin/lab/${TODAY}-${SLUG}`, `origin/main`, or local working tree) and, if present, read `prototypes/${TODAY}-${SLUG}/SPEC.md` and `prototypes/${TODAY}-${SLUG}/README.md` to ground the script in concrete architecture and verification results.
   - **Ranks #2 and #3**: Ground each script directly in its radar deep dive (`why_now`, `vertical_slice_idea`, `radar/${TODAY}.md` details, and source quotes).

### Step 2: Filter Qualifying Opportunities (`>= 8.0 / 10`)
- Keep every opportunity in the top 3 that scores **`>= 8.0 / 10`** (with zero disqualifiers).
- **If no opportunity in the top 3 scores `>= 8.0`:**
  1. Do **not** call `studio.educloud.academy`, create `radar/${TODAY}-video.json`, or push any branch.
  2. Print a concise note explaining that no video jobs were queued because no radar opportunity met the `>= 8.0/10` gate.
  3. Exit cleanly (`0`).

### Step 3: Draft Distinct 90-Second Vertical Spoken Scripts & Grounded Sources
For **each qualifying opportunity** (up to 3), compose a distinct, tight **90-second (`minutes: 1.5`, `9:16` vertical short-form) spoken-word narration script** of **200–240 words** paced for punchy vertical delivery and clean automated **ElevenLabs** voice rendering (`studio.educloud.academy` generates the voiceover automatically—do not add teleprompter cues or assume manual voice recording).

Choose the script structure based on the opportunity's `category`:

#### A. Standard R&D Script Format (`ai_agents`, `cloud_serverless`, or uncategorized)
- **0–5s Hook (~15–20 words)**: Open immediately with a punchy, scroll-stopping statement of why this specific release, protocol update, or paper matters *today* and what friction it removes for builders.
- **Architectural walkthrough (~125–155 words)**: Explain how the core mechanism works using tight, short, conversational spoken sentences tuned for vertical captions and smooth ElevenLabs cadence.
- **Concrete takeaway (~55–70 words)**:
  - For **Rank #1** (when built): highlight what the overnight vertical slice proved in practice (offline mockable execution, live mode swap, verification results, or builder payoff).
  - For **Ranks #2 and #3** (or Rank #1 if unbuilt): highlight the `vertical_slice_idea`, practical local/mockable build angle, and builder payoff.

#### B. Security & PQC Script Format (`cybersecurity`, `pqc`, or `security_tutorial`)
Whenever `category` is **`cybersecurity`**, **`pqc`**, or **`security_tutorial`**, use this dedicated three-beat structure:
- **0–5s Hook (~15–20 words)**: Lead immediately with the real-world stakes — the exact CVE, breach mechanism, or quantum deadline (e.g., `"Harvest Now, Decrypt Later"` or the NIST IR 8547 / FIPS 203–205 transition timeline).
- **Core Breakdown (~125–155 words)**: Explain *how* the attack or cryptographic shift works in plain, visual spoken language (no jargon walls) so Remotion's boards can animate the attack path or key exchange cleanly. Never include live exploit payloads or offensive instructions targeting external systems.
- **Actionable Fix / Tutorial Takeaway (~55–70 words)**: End with the exact 1–2 concrete engineering fixes builders can apply today (e.g., enabling hybrid ML-KEM, patching a specific header/middleware or IAM policy, or running a CBOM scan), tying in the safe local break-and-fix simulation when built (Rank #1) or proposed (`vertical_slice_idea`).

#### Shared Narration, Brief & Source Rules (All Categories)
- **Strict ElevenLabs narration rules**:
  - Zero raw URLs (never write `https://...` or `github.com/...`).
  - Zero Markdown syntax (no `#`, `**`, backticks, bullet prefixes, or code fences) so ElevenLabs reads every word cleanly without stray punctuation or formatting artifacts.
  - Spell out or expand tricky acronyms, version numbers, and CVE/FIPS identifiers naturally for speech (e.g., `"Agent Development Kit"`, `"Model Context Protocol"`, `"JSON R-P-C"`, `"C-V-E twenty twenty-six..."`, `"M-L-KEM"`, `"T-L-S one point three"`, `"C-BOM"`, `"FIPS two oh three"`).
- **Word-count check**: Verify **each** `script` is between **200 and 240 words** before calling the API.
- **Editorial brief (`brief`)**: Write 2–3 sentences per item describing the editorial angle and vertical `9:16` visual focus for Remotion scene generation:
  - For standard R&D items: stacked architecture flow diagrams, before/after comparison cards, bold metric callouts.
  - For `cybersecurity` / `pqc` / `security_tutorial` items: step-by-step attack-path flow boards, vulnerable vs. patched config diff cards, hybrid TLS 1.3 + ML-KEM key-exchange diagrams, or CBOM risk inventory callouts.
- **Sources (`sources`)**: Extract **1 to 3** grounded source objects from that specific radar item (plus prototype `SPEC.md`/`README.md` for Rank #1 when applicable):
  ```json
  [
    {
      "url": "https://primary-source-url",
      "label": "Concise human-readable source label",
      "quotes": [
        "Short factual quote or verified highlight grounded directly in the source."
      ]
    }
  ]
  ```

### Step 4: Queue Each Video Job via JSON-RPC 2.0
1. Verify `${VIDEO_EXPLAINER_SERVICE_TOKEN}` is set in the environment **without ever printing, logging, or echoing its value** (never enable `set -x` or `curl -v`):
   ```bash
   test -n "${VIDEO_EXPLAINER_SERVICE_TOKEN:-}" || {
     echo "ERROR: VIDEO_EXPLAINER_SERVICE_TOKEN is not set." >&2
     exit 1
   }
   ```
2. Loop over each qualifying opportunity in rank order and invoke `explainer.ingestOvernightLab` **once per video**. Build each JSON-RPC 2.0 request payload cleanly (using `jq` or `python3` to escape strings properly into `/tmp/video-producer-payload-${RANK}.json`, never raw shell interpolation). Always send `"format": "9:16"`, `"theme": "random"`, `"captions": "random"`, and `"minutes": 1.5` so `studio.educloud.academy` selects a fresh random background theme and caption style for every video while automatically rendering voiceover audio via ElevenLabs:
   ```json
   {
     "jsonrpc": "2.0",
     "id": 1,
     "method": "explainer.ingestOvernightLab",
     "params": [
       {
         "idempotencyKey": "overnight-YYYY-MM-DD-<slug>",
         "topic": "<concise video title>",
         "brief": "<2-3 sentence editorial angle and visual focus>",
         "script": "<full verbatim spoken narration>",
         "minutes": 1.5,
         "format": "9:16",
         "theme": "random",
         "captions": "random",
         "sources": [
           {
             "url": "https://...",
             "label": "<source label>",
             "quotes": ["<verified quote>"]
           }
         ]
       }
     ]
   }
   ```
3. Send each request via `curl`:
   ```bash
   curl -fsS -X POST "https://studio.educloud.academy/aws-blocks/api" \
     -H "Content-Type: application/json" \
     -H "x-service-token: ${VIDEO_EXPLAINER_SERVICE_TOKEN}" \
     --data-binary "@/tmp/video-producer-payload-${RANK}.json" \
     -o "/tmp/video-producer-response-${RANK}.json"
   ```
4. Remove `/tmp/video-producer-payload-${RANK}.json` immediately after each call.

### Step 5: Verify Every JSON-RPC Response
Validate each `/tmp/video-producer-response-${RANK}.json` strictly:
- Confirm no top-level `error` object is present (if present, report the rank/slug plus JSON-RPC `error.code` and `error.message` without leaking any token and exit non-zero).
- Confirm `result.jobId` is a non-empty string.
- Confirm `result.status` is either `"queued"` or `"existing"`.
- Read `result.studioUrl` (preserve string or `null` if omitted by the endpoint).
- Read the returned `result.format`, `result.theme`, and `result.captions` fields (preserving the resolved values returned by `studio.educloud.academy`, or `null` if omitted by the endpoint).
- Clean up `/tmp/video-producer-response-${RANK}.json` after extracting the validated receipt object.

### Step 6: Record Receipts on `radar/YYYY-MM-DD`, Push & Sync to Google Drive
1. Never push directly to `main`. Switch to (or create from `origin/radar/${TODAY}` if it exists, else `origin/main`) branch `radar/${TODAY}`:
   ```bash
   if git show-ref --verify --quiet "refs/remotes/origin/radar/${TODAY}"; then
     git checkout -B "radar/${TODAY}" "origin/radar/${TODAY}"
   else
     git checkout -B "radar/${TODAY}" origin/main
   fi
   ```
2. Write `radar/${TODAY}-video.json` with valid, pretty-printed JSON containing the `videos` array of all queued results in rank order:
   ```json
   {
     "date": "YYYY-MM-DD",
     "videos": [
       {
         "rank": 1,
         "slug": "<slug>",
         "category": "<ai_agents|cybersecurity|pqc|security_tutorial|cloud_serverless>",
         "topic": "<concise video title>",
         "jobId": "<result.jobId>",
         "status": "<queued|existing>",
         "format": "<result.format>",
         "theme": "<result.theme>",
         "captions": "<result.captions>",
         "studioUrl": "<result.studioUrl>",
         "script": "<full verbatim spoken narration>",
         "idempotencyKey": "overnight-YYYY-MM-DD-<slug>"
       }
     ]
   }
   ```
3. Commit and push `radar/${TODAY}-video.json` on `radar/${TODAY}`:
   ```bash
   git add "radar/${TODAY}-video.json"
   git commit -m "radar(${TODAY}): queue overnight explainer videos (${VIDEO_COUNT} items)"
   git push -u origin "radar/${TODAY}"
   ```
   If no open Draft PR exists yet for `radar/${TODAY}` → `main`, open one via `gh pr create --draft --base main --head "radar/${TODAY}" --title "radar(${TODAY}): daily R&D signal report & video receipts" --body "..."`.
4. Sync a copy of `radar/${TODAY}-video.json` to the attached Google Drive folder **`Overnight-RD-Lab`** (ID: `1VZDFGqaemgAzfJY0g09b9CCjQLtplGgd`) idempotently:
   ```bash
   FOLDER_ID="1VZDFGqaemgAzfJY0g09b9CCjQLtplGgd"
   FILE_NAME="${TODAY}-video.json"

   gdrive auth status

   EXISTING_ID=$(gdrive readonly ls "$FOLDER_ID" --json \
     | jq -r --arg name "$FILE_NAME" '(if type=="array" then . else (.files // []) end)[] | select(.name == $name) | .id' \
     | head -n 1)

   if [ -n "$EXISTING_ID" ]; then
     gdrive mutate update "$EXISTING_ID" "radar/${TODAY}-video.json"
   else
     gdrive mutate upload "radar/${TODAY}-video.json" --parent "$FOLDER_ID"
   fi
   ```
5. Report a per-video summary (`rank`, `slug`, `category`, `topic`, `jobId`, `status`, `format`, `theme`, `captions`, `studioUrl`, `idempotencyKey`), the branch/Draft PR URL, and the Google Drive file ID in the final run summary (noting that ElevenLabs voiceover audio is rendered automatically by `studio.educloud.academy`).
