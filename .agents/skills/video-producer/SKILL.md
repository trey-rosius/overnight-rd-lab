---
name: video-producer
description: Read today's radar/YYYY-MM-DD.json and prototype SPEC/README, enforce the 8.0/10 gate, craft a 90-second (9:16) ElevenLabs-ready spoken narration script, queue an explainer job via JSON-RPC 2.0 on studio.educloud.academy, commit radar/YYYY-MM-DD-video.json on radar/YYYY-MM-DD, and sync to Google Drive.
---

# Video Producer Skill

Turn today's top-scoring overnight R&D signal (and, when built, its verified vertical-slice prototype) into a 90-second (`1.5`-minute) `9:16` vertical short-form explainer video job queued on `studio.educloud.academy`—where narration audio is rendered automatically via **ElevenLabs** (no manual voice recording required)—record the job receipt (including resolved `format`, `theme`, and `captions`) in `radar/YYYY-MM-DD-video.json`, and sync a copy to Google Drive.

Always obey every guardrail in `AGENTS.md` (hard `>= 8.0/10` score gate, never push directly to `main`, never merge PRs, never commit or echo secrets/tokens).

---

## Procedure

### Step 1: Load Today's Radar & Prototype Context
1. Set `TODAY=$(date -u +%Y-%m-%d)` (or use an explicitly requested `YYYY-MM-DD` date).
2. Refresh remote refs (`git fetch origin`).
3. Load `radar/${TODAY}.json` from the first available source:
   - `origin/radar/${TODAY}:radar/${TODAY}.json` (`git show "origin/radar/${TODAY}:radar/${TODAY}.json"`)
   - `origin/main:radar/${TODAY}.json` (`git show "origin/main:radar/${TODAY}.json"`)
   - Local `radar/${TODAY}.json` if present on the active branch.
4. Extract the top opportunity (`top = opportunities[0]`): `title`, `url`, `score`, `breakdown`, `slug`, `why_now`, and `vertical_slice_idea`.
5. Check whether the overnight prototype was built for `slug` (checking `origin/lab/${TODAY}-${SLUG}`, `origin/main`, or local working tree) and, if present, read:
   - `prototypes/${TODAY}-${SLUG}/SPEC.md`
   - `prototypes/${TODAY}-${SLUG}/README.md`

### Step 2: Enforce the Hard Score Gate (`>= 8.0 / 10`)
- Verify that `opportunities` is non-empty and `top.score >= 8.0` (with `qualifies_for_build == true` and zero disqualifiers).
- **If `top.score < 8.0` (or no qualifying candidate exists):**
  1. Do **not** call `studio.educloud.academy`, create `radar/${TODAY}-video.json`, or push any branch.
  2. Print a concise note explaining that no video job was queued because the top radar score was below `8.0/10`.
  3. Exit cleanly (`0`).

### Step 3: Draft the 90-Second Vertical Spoken Script & Grounded Sources
Compose a tight **90-second (`minutes: 1.5`, `9:16` vertical short-form) spoken-word narration script** of **200–240 words** paced for punchy vertical delivery and clean automated **ElevenLabs** voice rendering (`studio.educloud.academy` generates the voiceover automatically—do not add teleprompter cues or assume manual voice recording):

- **5-second hook (~15–20 words)**: Open immediately with a punchy, scroll-stopping statement of why this release, protocol update, or paper matters *today* and what friction it removes for builders.
- **Architectural walkthrough (~125–155 words)**: Explain how the core mechanism works using tight, conversational spoken sentences tuned for vertical captions and smooth ElevenLabs cadence.
  - **Strict ElevenLabs narration rules**:
    - Zero raw URLs (never write `https://...` or `github.com/...`).
    - Zero Markdown syntax (no `#`, `**`, backticks, bullet prefixes, or code fences) so ElevenLabs reads every word cleanly without stray punctuation or formatting artifacts.
    - Spell out or expand tricky acronyms/identifiers naturally for speech (e.g., "Agent Development Kit", "Model Context Protocol", "JSON R-P-C", "Classifier Node", "version two point seventeen").
- **Concrete overnight takeaway (~55–70 words)**: Highlight what the overnight vertical slice proved in practice (offline mockable execution, live mode swap, verification results, or builder payoff) and close with a sharp final takeaway.
- **Word-count check**: Verify `script` is between **200 and 240 words** before calling the API.
- **Editorial brief (`brief`)**: Write 2–3 sentences describing the editorial angle and vertical `9:16` visual focus for scene generation (e.g., stacked architecture flow diagrams, before/after comparison cards, bold metric callouts).
- **Sources (`sources`)**: Extract **1 to 3** grounded source objects from the radar item (and prototype `SPEC.md`/`README.md` when applicable):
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

### Step 4: Queue the Video Job via JSON-RPC 2.0
1. Verify `${VIDEO_EXPLAINER_SERVICE_TOKEN}` is set in the environment **without ever printing, logging, or echoing its value** (never enable `set -x` or `curl -v`):
   ```bash
   test -n "${VIDEO_EXPLAINER_SERVICE_TOKEN:-}" || {
     echo "ERROR: VIDEO_EXPLAINER_SERVICE_TOKEN is not set." >&2
     exit 1
   }
   ```
2. Build the JSON-RPC 2.0 request payload cleanly (using `jq` or `python3` to escape strings properly into a temporary file, never raw shell interpolation). Always send `"format": "9:16"`, `"theme": "random"`, and `"captions": "random"` so `studio.educloud.academy` selects a fresh random background theme and caption style on every run while automatically rendering voiceover audio via ElevenLabs:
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
3. Send the request via `curl`:
   ```bash
   curl -fsS -X POST "https://studio.educloud.academy/aws-blocks/api" \
     -H "Content-Type: application/json" \
     -H "x-service-token: ${VIDEO_EXPLAINER_SERVICE_TOKEN}" \
     --data-binary "@/tmp/video-producer-payload.json" \
     -o "/tmp/video-producer-response.json"
   ```
4. Remove `/tmp/video-producer-payload.json` after the call.

### Step 5: Verify the JSON-RPC Response
Validate `/tmp/video-producer-response.json` strictly:
- Confirm no top-level `error` object is present (if present, report the JSON-RPC `error.code` and `error.message` without leaking any token and exit non-zero).
- Confirm `result.jobId` is a non-empty string.
- Confirm `result.status` is either `"queued"` or `"existing"`.
- Read `result.studioUrl` (preserve string or `null` if omitted by the endpoint).
- Read the returned `result.format`, `result.theme`, and `result.captions` fields (preserving the resolved values returned by `studio.educloud.academy`, or `null` if omitted by the endpoint).

### Step 6: Record Receipt on `radar/YYYY-MM-DD`, Push & Sync to Google Drive
1. Never push directly to `main`. Switch to (or create from `origin/radar/${TODAY}` if it exists, else `origin/main`) branch `radar/${TODAY}`:
   ```bash
   if git show-ref --verify --quiet "refs/remotes/origin/radar/${TODAY}"; then
     git checkout -B "radar/${TODAY}" "origin/radar/${TODAY}"
   else
     git checkout -B "radar/${TODAY}" origin/main
   fi
   ```
2. Write `radar/${TODAY}-video.json` with valid, pretty-printed JSON containing all required keys (including the returned `format`, `theme`, and `captions` fields):
   ```json
   {
     "jobId": "<result.jobId>",
     "status": "<queued|existing>",
     "studioUrl": "<result.studioUrl>",
     "format": "<result.format>",
     "theme": "<result.theme>",
     "captions": "<result.captions>",
     "topic": "<concise video title>",
     "script": "<full verbatim spoken narration>",
     "idempotencyKey": "overnight-YYYY-MM-DD-<slug>"
   }
   ```
3. Commit and push `radar/${TODAY}-video.json` on `radar/${TODAY}`:
   ```bash
   git add "radar/${TODAY}-video.json"
   git commit -m "radar(${TODAY}): queue overnight explainer video (${SLUG})"
   git push -u origin "radar/${TODAY}"
   ```
   If no open Draft PR exists yet for `radar/${TODAY}` → `main`, open one via `gh pr create --draft --base main --head "radar/${TODAY}" --title "radar(${TODAY}): daily R&D signal report & video receipt" --body "..."`.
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
5. Report `jobId`, `status`, `studioUrl`, `format`, `theme`, `captions`, `idempotencyKey`, branch/Draft PR URL, and Google Drive file ID in the final run summary (noting that ElevenLabs voiceover audio is rendered automatically by `studio.educloud.academy`).
