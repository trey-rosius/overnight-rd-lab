# SkillSpector Workbench

Local, zero-dependency **Agent Skill Security & Break-and-Fix Workbench** modeled after [NVIDIA SkillSpector (`arXiv:2612.38115`)](https://arxiv.org/html/2612.38115).

Inspects `SKILL.md` instructions & YAML frontmatter, MCP manifests (`mcp.json`), Python helper scripts (AST + intraprocedural taint), and dependency manifests (`requirements.txt`) through a unified 5-stage pipeline—producing deterministic `0–100` risk scores, OWASP/ATLAS tags, multi-signal correlation alerts, OASIS SARIF 2.1.0 output, and one-click least-privilege remediations.

## One-Command Local Run

```bash
cd prototypes/2026-12-25-skillspector-agent-skill-scanner
PYTHONPATH=src MOCK_MODE=1 python3 -m skillspector_lab
```

Then open `http://127.0.0.1:8765` in your browser.

## Verification

```bash
cd prototypes/2026-12-25-skillspector-agent-skill-scanner
./verify.sh
```

## API Endpoints

- `GET /health` — Server status and offline mode check
- `GET /api/fixtures` — List the 6 canonical SkillSpector validation fixtures
- `POST /api/scan` — Run deterministic analyzers on a fixture ID or custom bundle (`{"fixture_id": "..."}` or `{"files": {...}}`)
- `POST /api/remediate` — Apply deterministic break-and-fix least-privilege & sanitization patches, return unified diff + post-fix scan report
- `POST /api/sarif` — Export OASIS SARIF 2.1.0 JSON report
