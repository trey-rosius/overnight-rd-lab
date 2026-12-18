# `adk-app-to-mcp-router`

Minimal verified vertical slice demonstrating **Google ADK Python v2.17.0**:
- Single-call multi-question classification with `ClassifierNode` (`domain` Choice + `is_urgent` Binary) inside an ADK `Workflow` graph.
- Direct ADK `App` export to an MCP server via `google.adk.tools.mcp_tool.to_mcp_server`.
- 100% offline deterministic mock mode (`CLASSIFIER_MODE=mock`, default) with a drop-in swap to live `GeminiDecisionsClassifier` (`gemini-decision-2`) via API key or Vertex AI ADC.

## Architecture

```text
MCP Client (demo_client.py / IDE / Agent)
  └─ MCP stdio / streamable-http tool: `adk_triage_router({"request": "..."})`
       └─ to_mcp_server(App(name="adk_triage_router", root_agent=Workflow))
            └─ START -> ClassifierNode("triage_classifier")
                 ├─ Single classify() call answering:
                 │    • "domain"    (Choice: billing_triage | security_incident | general_support)
                 │    • "is_urgent" (Binary: probability of urgent/outage/P0 impact)
                 └─ pick_route(response, ctx):
                      ├─ RefusalAnswer / missing answer -> DEFAULT_ROUTE -> human_escalation_node
                      ├─ domain prob or confidence < 0.65 -> human_escalation_node (low_confidence)
                      ├─ domain == "security_incident"    -> security_incident_node
                      ├─ domain == "billing_triage" & is_urgent >= 0.70 -> human_escalation_node (urgent_billing_escalation)
                      └─ otherwise -> billing_triage_node | general_support_node
```

Every terminal specialist node emits both `Event(message=json.dumps(payload))` (so `to_mcp_server` returns JSON `TextContent`) and `Event(output=payload)` (for typed workflow consumers).

## Quickstart (Offline Mock Mode)

```bash
cd prototypes/2026-12-17-adk-app-to-mcp-router
uv venv .venv
uv pip install --python .venv/bin/python -e ".[dev]"

# Run the end-to-end MCP stdio demo (5 routing scenarios, zero network calls)
CLASSIFIER_MODE=mock .venv/bin/python -m adk_mcp_router.demo_client

# Or run the full verification suite (lint + build + pytest + demo smoke)
./verify.sh
```

## Live Mode (`gemini-decision-2`)

Copy `.env.example` to `.env` (never commit `.env`) or export environment variables in your shell.

### Option A — Gemini Developer API Key

```bash
export CLASSIFIER_MODE=live
export CLASSIFIER_MODEL=gemini-decision-2
export GOOGLE_API_KEY="your-api-key" # or GEMINI_API_KEY

.venv/bin/python -m adk_mcp_router.demo_client
```

### Option B — Vertex AI ADC

```bash
export CLASSIFIER_MODE=live
export CLASSIFIER_MODEL=gemini-decision-2
export USE_VERTEXAI=1 # or GOOGLE_GENAI_USE_VERTEXAI=true
export GOOGLE_CLOUD_PROJECT="your-gcp-project-id"
export VERTEX_LOCATION=global

.venv/bin/python -m adk_mcp_router.demo_client
```

## Running the MCP Server Directly

```bash
# Default stdio transport
CLASSIFIER_MODE=mock .venv/bin/adk-mcp-router-server

# Optional Streamable HTTP transport
CLASSIFIER_MODE=mock MCP_TRANSPORT=streamable-http .venv/bin/adk-mcp-router-server
```

## MCP Client Configuration Snippet

```json
{
  "mcpServers": {
    "adk-triage-router": {
      "command": "/path/to/prototypes/2026-12-17-adk-app-to-mcp-router/.venv/bin/python",
      "args": ["-m", "adk_mcp_router.server"],
      "env": {
        "CLASSIFIER_MODE": "mock"
      }
    }
  }
}
```
