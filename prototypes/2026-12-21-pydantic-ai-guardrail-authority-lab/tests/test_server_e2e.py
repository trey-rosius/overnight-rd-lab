"""End-to-end HTTP server tests in deterministic MOCK_MODE=1."""

import json
import threading
import urllib.request

from pydantic_ai_guardrail_lab.server import create_server


def test_server_endpoints_end_to_end() -> None:
    server = create_server(host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    try:
        with urllib.request.urlopen(f"{base}/health", timeout=5) as resp:
            health = json.loads(resp.read().decode("utf-8"))
            assert health["ok"] is True
            assert health["pydantic_ai_target"] == "2.83.0"

        with urllib.request.urlopen(f"{base}/", timeout=5) as resp:
            html = resp.read().decode("utf-8")
            assert "PydanticAI v2.83.0" in html

        with urllib.request.urlopen(f"{base}/api/scenarios", timeout=5) as resp:
            sc = json.loads(resp.read().decode("utf-8"))
            assert len(sc["scenarios"]) == 4

        req = urllib.request.Request(
            f"{base}/api/run",
            data=json.dumps({"scenario_id": "codemode_toolblocked_halt"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            run_data = json.loads(resp.read().decode("utf-8"))
            assert run_data["v283_guarded"]["compromised"] is False
            assert run_data["v283_guarded"]["skipped_steps"] == ["write_summary"]

        with urllib.request.urlopen(
            f"{base}/api/export-otel?scenario_id=mcp_catalog_poisoning", timeout=5
        ) as resp:
            otel = json.loads(resp.read().decode("utf-8"))
            assert otel["span_count"] >= 3
    finally:
        server.shutdown()
        server.server_close()
