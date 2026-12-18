# SPEC — `adk-app-to-mcp-router` (2026-12-17)

## 1. Score Gate & Scope
- **Radar source**: `origin/radar/2026-12-17:radar/2026-12-17.json` -> `adk-app-to-mcp-router` ("Google ADK Python v2.17.0: Full App-to-MCP Server Export & Multi-Question ClassifierNode Routing").
- **Score**: **8.77 / 10** (`novelty: 8.5`, `buildability: 9.0`, `leverage: 9.0`, `demoability: 8.5`; `qualifies_for_build: true`; 0 disqualifiers; passes `>= 8.0` gate in `AGENTS.md` / `config/rubric.yaml`).
- **Goal**: Minimal, verified vertical slice using real **`google-adk[mcp]>=2.17.0`** APIs: a multi-question `ClassifierNode` graph `Workflow` wrapped in an ADK `App`, exported directly via `to_mcp_server`, runnable 100% offline in mock mode (`CLASSIFIER_MODE=mock`) and swappable to live `GeminiDecisionsClassifier` (`gemini-decision-2`) via env vars, plus an end-to-end stdio MCP demo client.

## 2. Verified `google-adk==2.17.0` APIs & Constraints
- **Install extra**: `google-adk[mcp]>=2.17.0` (`mcp>=1.24,<3` is an optional extra in ADK 2.17.0).
- **Verified imports**:
  - `from google.adk import Context, Event, Runner, Workflow`
  - `from google.adk.workflow import DEFAULT_ROUTE, START`
  - `from google.adk.apps import App` (`App(name: str, root_agent: BaseNode, plugins: list[BasePlugin] = [])`)
  - `from google.adk.tools.mcp_tool import to_mcp_server` (`to_mcp_server(agent: BaseAgent | App, *, name: str | None = None, instructions: str | None = None, runner: Runner | None = None) -> FastMCP`)
  - `from google.adk.labs.classifiers import BaseClassifier, Binary, BinaryAnswer, Choice, ChoiceAnswer, ClassifierInput, ClassifierNode, ClassifierResponse, GeminiDecisionsClassifier, Question, RefusalAnswer`
- **Critical runtime behaviors verified from `v2.17.0` source**:
  1. `BaseClassifier` is a `pydantic.BaseModel` + `ABC` with field `model: str | BaseLlm`; override `async def classify(self, *, input: ClassifierInput, questions: Mapping[str, Question]) -> ClassifierResponse`.
  2. `ClassifierNode` raises `ValidationError` if `threshold` is set alongside `route_fn` or `Choice`. Enforce probability/confidence thresholds inside `route_fn(response: ClassifierResponse, ctx: ReadonlyContext) -> str | None`. Returning `None` follows `DEFAULT_ROUTE`.
  3. `to_mcp_server(app)` exposes **one** MCP tool named `name or app.name` accepting `{"request": "<str>"}` and collects `mcp.types.ContentBlock` from events where `event.content and event.content.parts and event.is_final_response()`. Every terminal specialist node **must** `yield Event(message=json.dumps(payload))` **and** `yield Event(output=payload)`.
  4. `Runner.run_async` passes `types.Content` as `new_message`; `LocalMockDecisionsClassifier` and specialist nodes must normalize `ClassifierInput` (`str`, `types.Content`, or JSON `Mapping`/`Sequence`) to plain text.

## 3. Exact File Layout & Disjoint Swarm Ownership
Root directory: `prototypes/2026-12-17-adk-app-to-mcp-router/`
- **`@architect`** (complete): `SPEC.md`
- **`@builder`** (owns all package/source/docs files):
  - `pyproject.toml` (Python `>=3.12`, hatchling/setuptools src-layout, `dependencies = ["google-adk[mcp]>=2.17.0"]`, `[project.optional-dependencies] dev = ["pytest>=8.0", "pytest-asyncio>=0.24", "ruff>=0.6"]`, console scripts `adk-mcp-router-server` and `adk-mcp-router-demo`)
  - `.env.example` (placeholder env vars only — zero real secrets)
  - `README.md` (architecture, offline mock quickstart, live `gemini-decision-2` usage, MCP client config snippet)
  - `src/adk_mcp_router/__init__.py`
  - `src/adk_mcp_router/classifier.py`
  - `src/adk_mcp_router/workflow.py`
  - `src/adk_mcp_router/server.py`
  - `src/adk_mcp_router/demo_client.py`
- **`@verifier`** (owns all tests & verification script):
  - `tests/__init__.py`
  - `tests/test_classifier.py`
  - `tests/test_workflow.py`
  - `tests/test_mcp_e2e.py`
  - `verify.sh` (executable, derived from `scripts/verify_template.sh`, installs editable pkg in local `.venv`, runs `ruff check .`, `compileall`, `pytest -q`, and live stdio `demo_client` smoke check under `CLASSIFIER_MODE=mock`)

## 4. Exact Environment Variables
| Variable | Default | Purpose |
| --- | --- | --- |
| `CLASSIFIER_MODE` | `mock` | `mock` -> `LocalMockDecisionsClassifier`; `live` -> `GeminiDecisionsClassifier` |
| `CLASSIFIER_MODEL` | `gemini-decision-2` | Model ID passed to `GeminiDecisionsClassifier` in `live` mode |
| `GOOGLE_API_KEY` | *(unset)* | Gemini Developer API key for `live` mode (also honors `GEMINI_API_KEY`) |
| `USE_VERTEXAI` | `0` | Set `1`/`true` (or `GOOGLE_GENAI_USE_VERTEXAI=true`) to route `GeminiDecisionsClassifier` via Vertex AI ADC |
| `GOOGLE_CLOUD_PROJECT` | *(unset)* | Required when `CLASSIFIER_MODE=live` and `USE_VERTEXAI=1` |
| `VERTEX_LOCATION` | `global` | Optional Vertex Decisions API location (`global`, `us`, `eu`) |
| `MCP_TRANSPORT` | `stdio` | Transport for `server.py`: `stdio` or `streamable-http` |

## 5. Exact Public Module & Function Contract

### `adk_mcp_router.classifier`
- `extract_input_text(value: ClassifierInput) -> str`: extracts non-thought text from `types.Content`, returns `str` as-is, or `json.dumps` for mappings/sequences.
- `class LocalMockDecisionsClassifier(BaseClassifier)`:
  - Fields: `model: str = "local-mock-decisions-v1"`, `call_count: int = 0` (incremented once per `classify()` call to prove single-call batching).
  - `async def classify(self, *, input: ClassifierInput, questions: Mapping[str, Question]) -> ClassifierResponse`:
    - If `"[SIMULATE_REFUSAL]"` is in input text (case-insensitive), returns `RefusalAnswer()` for all requested questions.
    - Deterministic keyword scoring for `"domain"` (`Choice` over `billing_triage`, `security_incident`, `general_support`):
      - Billing keywords (`invoice`, `refund`, `charged`, `charge`, `billing`, `payment`, `subscription`, `credit card`) -> `choice="billing_triage"`, `probabilities={"billing_triage": 0.90, "security_incident": 0.04, "general_support": 0.06}`, `confidence=0.90`.
      - Security keywords (`breach`, `leaked`, `unauthorized`, `phishing`, `compromised`, `api key`, `vulnerability`, `cve`, `hacked`, `malware`) -> `choice="security_incident"`, `probabilities={"security_incident": 0.93, "billing_triage": 0.02, "general_support": 0.05}`, `confidence=0.93`.
      - Support keywords (`how do i`, `export`, `dashboard`, `onboarding`, `feature`, `docs`, `documentation`, `report`, `tutorial`, `help me configure`) -> `choice="general_support"`, `probabilities={"general_support": 0.88, "billing_triage": 0.06, "security_incident": 0.06}`, `confidence=0.88`.
      - Fallback/ambiguous (no clear keyword match) -> `choice="general_support"`, `probabilities={"general_support": 0.48, "billing_triage": 0.28, "security_incident": 0.24}`, `confidence=0.45` (triggers low-confidence escalation `< 0.65`).
    - Deterministic scoring for `"is_urgent"` (`Binary`):
      - High-urgency keywords (`urgent`, `outage`, `production`, `compromised`, `leaked`, `breach`, `blocked`, `p0`, `immediately`, `down`) -> `BinaryAnswer(probability=0.92, confidence=0.94)`.
      - Otherwise -> `BinaryAnswer(probability=0.18, confidence=0.88)`.
    - Returns `ClassifierResponse(answers=..., model_version=self.model)` answering every key in `questions` in one call.
- `def build_classifier(mode: str | None = None) -> BaseClassifier`:
  - Resolves `mode = (mode or os.getenv("CLASSIFIER_MODE", "mock")).strip().lower()`.
  - `"mock"` -> `LocalMockDecisionsClassifier()`.
  - `"live"` -> if `USE_VERTEXAI` in `{"1", "true", "yes"}` or `GOOGLE_GENAI_USE_VERTEXAI` in `{"1", "true", "yes"}`: requires `GOOGLE_CLOUD_PROJECT` (else raises `ValueError`), returns `GeminiDecisionsClassifier(model=..., vertexai=True, project=..., location=os.getenv("VERTEX_LOCATION", "global"))`; else requires `GOOGLE_API_KEY` or `GEMINI_API_KEY` (else raises `ValueError`), returns `GeminiDecisionsClassifier(model=..., api_key=...)`.
  - Any other mode raises `ValueError`.

### `adk_mcp_router.workflow`
- Constants:
  - `APP_NAME = "adk_triage_router"`
  - `ANSWER_KEY = "triage_answers"`
  - `CONFIDENCE_THRESHOLD = 0.65`
  - `URGENCY_THRESHOLD = 0.70`
  - `ROUTES: frozenset[str] = frozenset({"billing_triage", "security_incident", "general_support", "human_escalation"})`
  - `TRIAGE_QUESTIONS: dict[str, Question]` containing `"domain"` (`Choice` with criteria for `billing_triage`, `security_incident`, `general_support`) and `"is_urgent"` (`Binary`).
- `def pick_route(response: ClassifierResponse, ctx: ReadonlyContext) -> str | None`:
  1. Missing or `RefusalAnswer` on `"domain"` or `"is_urgent"` -> `return None` (`DEFAULT_ROUTE` -> `human_escalation`).
  2. `domain_prob = domain_ans.probabilities.get(domain_ans.choice, 0.0)` and `domain_conf = domain_ans.confidence if domain_ans.confidence is not None else domain_prob`. If `domain_prob < CONFIDENCE_THRESHOLD` or `domain_conf < CONFIDENCE_THRESHOLD` -> `return "human_escalation"`.
  3. If `domain_ans.choice == "security_incident"` -> `return "security_incident"`.
  4. If `domain_ans.choice == "billing_triage"` and `urgent_ans.probability >= URGENCY_THRESHOLD` -> `return "human_escalation"` (cross-question compound escalation).
  5. Otherwise `return domain_ans.choice`.
- Deterministic specialist nodes (4 terminal functions reading `ctx.state.get(ANSWER_KEY, {})` and yielding `Event(message=json.dumps(payload))` + `Event(output=payload)`):
  - `billing_triage_node`, `security_incident_node`, `general_support_node`, `human_escalation_node`.
  - Standardized JSON payload keys: `route` (`str`), `specialist` (`str`), `priority` (`"P0" | "P1" | "P2"`), `escalation_reason` (`str | None`: `"classifier_refusal"`, `"low_confidence"`, `"urgent_billing_escalation"`, or `None`), `triage_answers` (`dict`), `request_preview` (`str`, max 160 chars), `recommended_action` (`str`).
- `def build_workflow(classifier: BaseClassifier | None = None) -> Workflow`:
  - `ClassifierNode(name="triage_classifier", classifier=classifier or build_classifier(), questions=TRIAGE_QUESTIONS, route_fn=pick_route, routes=set(ROUTES), answer_key=ANSWER_KEY)`
  - `edges=[(START, triage_classifier), (triage_classifier, {"billing_triage": billing_triage_node, "security_incident": security_incident_node, "general_support": general_support_node, "human_escalation": human_escalation_node, DEFAULT_ROUTE: human_escalation_node})]`
- `def build_app(classifier: BaseClassifier | None = None) -> App`: returns `App(name=APP_NAME, root_agent=build_workflow(classifier=classifier))`.

### `adk_mcp_router.server` & `adk_mcp_router.demo_client`
- `server.py`:
  - `TOOL_NAME = APP_NAME`
  - `def build_mcp_server(classifier: BaseClassifier | None = None, *, name: str = TOOL_NAME) -> Any` (calls `to_mcp_server(build_app(classifier=classifier), name=name, instructions=...)`).
  - `def main() -> None`: reads `MCP_TRANSPORT` (`stdio` default, or `streamable-http`) and calls `build_mcp_server().run(transport=transport)`. Executable via `python -m adk_mcp_router.server`.
- `demo_client.py`:
  - `DEMO_SCENARIOS: list[tuple[str, str]]` covering at least 5 cases: (1) standard billing, (2) urgent security incident, (3) general support, (4) ambiguous low-confidence escalation, (5) urgent billing compound escalation.
  - `async def run_demo(scenarios: Sequence[tuple[str, str]] | None = None) -> list[dict[str, Any]]`: spawns `sys.executable -m adk_mcp_router.server` over `mcp.client.stdio.stdio_client` + `mcp.ClientSession`, calls `list_tools()` (asserting `adk_triage_router` exists), calls `call_tool("adk_triage_router", {"request": prompt})` for each scenario, parses JSON `TextContent`, prints a concise structured summary table, and returns parsed results.
  - `def main() -> None`: `asyncio.run(run_demo())`. Executable via `python -m adk_mcp_router.demo_client`.

## 6. Acceptance Criteria
1. **Offline-first**: Zero network calls and zero API keys required when `CLASSIFIER_MODE=mock` (default); live mode validates env vars cleanly and constructs `GeminiDecisionsClassifier(model="gemini-decision-2", ...)`.
2. **Single-call multi-question batching**: Running the workflow increments `LocalMockDecisionsClassifier.call_count` by exactly `1` per request while populating both `domain` and `is_urgent` in `ctx.state["triage_answers"]`.
3. **Complete routing coverage**: Unit & workflow tests verify all 4 routes (`billing_triage`, `security_incident`, `general_support`, `human_escalation`), including low-confidence (`< 0.65`), urgent-billing (`>= 0.70`), and `RefusalAnswer` -> `DEFAULT_ROUTE`.
4. **Real MCP stdio E2E**: `tests/test_mcp_e2e.py` and `python -m adk_mcp_router.demo_client` connect over stdio to the `to_mcp_server(App)` process, verify `list_tools()` includes `adk_triage_router`, invoke all scenarios, and assert valid JSON routing payloads with expected routes & priorities.
5. **Verification**: `./verify.sh` exits `0` cleanly (lint + build + pytest + demo client smoke test) with zero orphan processes and zero secrets committed.
