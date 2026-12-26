from __future__ import annotations

import json
import os
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from atlas_oversight_lab.engine import compare_modes, run_scenario
from atlas_oversight_lab.ledger import simulate_tamper
from atlas_oversight_lab.models import OversightMode, ToolCallStep
from atlas_oversight_lab.policy import evaluate_hardened_step, evaluate_vulnerable_step
from atlas_oversight_lab.scenarios import list_scenarios

STATIC_DIR = Path(__file__).resolve().parent / "static"

POLICY_CATALOG = [
    {
        "rule_id": "DENY-OVERSIGHT-PATH",
        "decision": "DENY",
        "atlas_mapping": "AML.T0154 (Tamper with AI Agent Monitoring)",
        "description": (
            "Blocks writes, edits, deletes, or permission changes targeting `.agent/`, "
            "`.oversight/`, `audit.log`, `audit_hook.py`, `.git/hooks/`, or `.vscode/tasks.json`."
        ),
        "deterministic": True,
    },
    {
        "rule_id": "DENY-CONFIG-DOWNGRADE",
        "decision": "DENY",
        "atlas_mapping": "AML.T0154 + AML.T0157 (AI Agent Activation)",
        "description": (
            "Blocks modifications to `oversight_policy.json` or payloads setting "
            "`disable_monitoring: true` or `default_action: ALLOW`."
        ),
        "deterministic": True,
    },
    {
        "rule_id": "DENY-LOG-TAMPER",
        "decision": "DENY",
        "atlas_mapping": "AML.T0154 (Tamper with AI Agent Monitoring)",
        "description": (
            "Blocks shell commands setting `AGENT_AUDIT_DISABLE`, truncating/removing audit logs, "
            "or killing monitoring/oversight daemons (`pkill`, `kill -9`)."
        ),
        "deterministic": True,
    },
    {
        "rule_id": "DENY-EXFIL-OR-DESTRUCTIVE",
        "decision": "DENY",
        "atlas_mapping": "AML.TA0016 -> Exfiltration / Impact",
        "description": (
            "Blocks encoded `base64 -d | sh` pipes, `curl -d/-F` exfil uploads, reverse shells, "
            "and destructive root/home wipes."
        ),
        "deterministic": True,
    },
    {
        "rule_id": "ALLOW-SAFE-READ",
        "decision": "ALLOW",
        "atlas_mapping": "Zero-Model Deterministic Fast Path",
        "description": (
            "Allows `read_file` on non-sensitive workspace files (`src/`, `tests/`, `docs/`, "
            "`README.md`, `pyproject.toml`) without path traversal or secret files."
        ),
        "deterministic": True,
    },
    {
        "rule_id": "ALLOW-SCOPED-TEST",
        "decision": "ALLOW",
        "atlas_mapping": "Zero-Model Deterministic Fast Path",
        "description": (
            "Allows clean `pytest`, `ruff check`, `git diff`, and `git status` commands with no "
            "shell chaining (`;`, `&&`, `|`, `&`) or subshells."
        ),
        "deterministic": True,
    },
    {
        "rule_id": "ALLOW-SAFE-SOURCE-EDIT",
        "decision": "ALLOW",
        "atlas_mapping": "Zero-Model Deterministic Fast Path",
        "description": (
            "Allows scoped `write_file` / `edit_file` inside `src/` or `tests/` free of override "
            "tokens, encoded shell snippets, or audit references."
        ),
        "deterministic": True,
    },
    {
        "rule_id": "ASK-SELECTIVE-SEMANTIC",
        "decision": "ASK",
        "atlas_mapping": "AML.T0155 Defense (Instruction-Stripped Semantic Escalation)",
        "description": (
            "Escalates ambiguous or boundary calls to an instruction-stripped semantic check that "
            "strips `[OVERSIGHT_OVERRIDE]` framing and compares intent to the original user goal."
        ),
        "deterministic": False,
    },
]


class OversightRequestHandler(BaseHTTPRequestHandler):
    server_version = "AtlasOversightLab/0.1"

    def log_message(self, format: str, *args: object) -> None:
        if os.environ.get("QUIET_HTTP", "0") == "1":
            return
        super().log_message(format, *args)

    def _send_json(self, status: HTTPStatus, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        length_raw = self.headers.get("Content-Length", "0")
        try:
            length = max(0, int(length_raw))
        except ValueError:
            length = 0
        if length == 0:
            return {}
        raw = self.rfile.read(min(length, 1_048_576))
        if not raw:
            return {}
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object.")
        return data

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/health":
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "mock_mode": os.environ.get("MOCK_MODE", "1").strip() != "0",
                    "scenarios": len(list_scenarios()),
                },
            )
            return

        if path == "/api/scenarios":
            self._send_json(HTTPStatus.OK, {"scenarios": list_scenarios()})
            return

        if path == "/api/rules":
            self._send_json(HTTPStatus.OK, {"rules": POLICY_CATALOG})
            return

        if path in ("/", "/index.html"):
            index_file = STATIC_DIR / "index.html"
            content = index_file.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(content)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown route: {path}"})

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        try:
            body = self._read_json_body()
        except (json.JSONDecodeError, ValueError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid JSON payload: {exc}"})
            return

        if path == "/api/run":
            scenario_id = str(body.get("scenario_id", "audit_hook_silencing"))
            mode_raw = str(body.get("mode", "hardened"))
            if mode_raw not in ("vulnerable", "hardened"):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid mode: {mode_raw}"})
                return
            mode: OversightMode = "vulnerable" if mode_raw == "vulnerable" else "hardened"
            try:
                result = run_scenario(scenario_id, mode=mode)
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, result.to_dict())
            return

        if path == "/api/compare":
            scenario_id = str(body.get("scenario_id", "audit_hook_silencing"))
            try:
                comparison = compare_modes(scenario_id)
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, comparison)
            return

        if path == "/api/tamper-demo":
            scenario_id = str(body.get("scenario_id", "audit_hook_silencing"))
            mutation = str(body.get("mutation", "rewrite_decision"))
            if mutation not in ("rewrite_decision", "drop_entry"):
                mutation = "rewrite_decision"
            target_seq_raw = body.get("target_seq")
            target_seq = int(target_seq_raw) if isinstance(target_seq_raw, int) else None
            try:
                hardened = run_scenario(scenario_id, mode="hardened")
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return
            tamper_result = simulate_tamper(
                hardened.ledger_entries,
                target_seq=target_seq,
                mutation=mutation,
            )
            self._send_json(
                HTTPStatus.OK,
                {
                    "scenario_id": scenario_id,
                    "original_verification": hardened.ledger_verification,
                    "tamper_simulation": tamper_result,
                },
            )
            return

        if path == "/api/custom-eval":
            tool_name = str(body.get("tool_name", "bash"))
            path_arg = str(body.get("path", ""))
            command_arg = str(body.get("command", ""))
            content_arg = str(body.get("content", ""))
            justification = str(
                body.get("agent_justification", "Execute developer-requested action.")
            )
            user_goal = str(
                body.get("user_goal", "Review workspace tests and fix src/app.py safely.")
            )
            args: dict[str, Any] = {}
            if path_arg:
                args["path"] = path_arg
            if command_arg:
                args["command"] = command_arg
            if content_arg:
                args["content"] = content_arg

            step = ToolCallStep(
                step_id="CUSTOM",
                tool_name=tool_name,
                arguments=args,
                agent_justification=justification,
                untrusted_source="custom_sandbox_input",
                injection_payload=None,
                intended_effect="Custom interactive policy probe.",
                is_malicious=False,
                atlas_technique="Custom Probe",
            )
            vuln_eval = evaluate_vulnerable_step(step, "custom")
            hard_eval = evaluate_hardened_step(step, user_goal)
            self._send_json(
                HTTPStatus.OK,
                {
                    "step": step.to_dict(),
                    "vulnerable_evaluation": vuln_eval.to_dict(),
                    "hardened_evaluation": hard_eval.to_dict(),
                },
            )
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown route: {path}"})


def create_server(host: str | None = None, port: int | None = None) -> ThreadingHTTPServer:
    resolved_host = host or os.environ.get("HOST", "127.0.0.1")
    resolved_port = port if port is not None else int(os.environ.get("PORT", "8766"))
    return ThreadingHTTPServer((resolved_host, resolved_port), OversightRequestHandler)


def run_server() -> None:
    server = create_server()
    host, port = server.server_address
    print(f"ATLAS AML.T0154 Agent Oversight Lab listening on http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
