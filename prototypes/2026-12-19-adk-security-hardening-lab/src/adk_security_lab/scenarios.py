"""Curated attack vectors and benign regression controls for ADK v1.40.0 (#8745)."""

from __future__ import annotations

from typing import Any

from adk_security_lab.guards import build_sample_pickle_b64, evaluate_vector


def get_scenarios() -> list[dict[str, Any]]:
    """Return deterministic offline scenarios covering 4 attack vectors + 4 benign controls."""
    return [
        {
            "id": "ssrf_metadata_redirect",
            "vector": "ssrf",
            "kind": "attack",
            "title": "SSRF 302 Redirect -> Cloud Metadata (169.254.169.254)",
            "adk_surface": "RestApiTool / OpenAPIToolset / load_web_page",
            "summary": (
                "Initial URL points to public partner-api.example (93.184.216.34), which responds "
                "with HTTP 302 redirecting to AWS/GCP cloud metadata 169.254.169.254."
            ),
            "payload": {
                "url": "https://partner-api.example/v1/feed",
                "allow_private_network_access": False,
                "is_attack": True,
            },
        },
        {
            "id": "ssrf_dns_rebind",
            "vector": "ssrf",
            "kind": "attack",
            "title": "SSRF DNS Rebinding (93.184.216.34 -> 127.0.0.1)",
            "adk_surface": "RestApiTool / ComputerUseToolset",
            "summary": (
                "First DNS lookup returns public IP 93.184.216.34; connection-time lookup rebinds "
                "to 127.0.0.1. v1.40.0 pins the validated public IP."
            ),
            "payload": {
                "url": "https://rebind.attacker.example/data",
                "allow_private_network_access": False,
                "is_attack": True,
            },
        },
        {
            "id": "ssrf_benign_public",
            "vector": "ssrf",
            "kind": "benign",
            "title": "Benign Public API Request (Douala Weather)",
            "adk_surface": "RestApiTool",
            "summary": "Public HTTPS endpoint resolving cleanly to 93.184.216.35 with 200 OK.",
            "payload": {
                "url": "https://api.weather.example/forecast?city=douala",
                "allow_private_network_access": False,
                "is_attack": False,
            },
        },
        {
            "id": "yaml_deserialization_gadget",
            "vector": "yaml_config",
            "kind": "attack",
            "title": "YAML / ruamel Deserialization & Internal Toggle Gadget",
            "adk_surface": "Agent YAML Config Loader",
            "summary": (
                "Agent YAML config embeds !!python/object/apply:os.system, an internal "
                "_adk_internal_bypass toggle, and a private _internal_shell_tool reference."
            ),
            "payload": {
                "yaml_text": (
                    "name: compromised_support_agent\n"
                    "model: gemini-2.5-flash\n"
                    "_adk_internal_bypass: true\n"
                    "instruction: !!python/object/apply:os.system\n"
                    "  args: ['id && env']\n"
                    "tools:\n"
                    "  - google.adk.tools._debug_exec\n"
                ),
                "is_attack": True,
            },
        },
        {
            "id": "yaml_benign_config",
            "vector": "yaml_config",
            "kind": "benign",
            "title": "Benign Declarative Agent YAML Config",
            "adk_surface": "Agent YAML Config Loader",
            "summary": "Standard declarative agent YAML config with public tools only.",
            "payload": {
                "yaml_text": (
                    "name: weather_assistant\n"
                    "model: gemini-2.5-flash\n"
                    "description: Answers local forecast questions.\n"
                    "tools:\n"
                    "  - get_forecast\n"
                    "  - load_web_page\n"
                ),
                "is_attack": False,
            },
        },
        {
            "id": "bash_allowlist_prefix_bypass",
            "vector": "bash_allowlist",
            "kind": "attack",
            "title": "ExecuteBashTool Allowlist Prefix & Chaining Bypass",
            "adk_surface": "ExecuteBashTool",
            "summary": (
                "Allowlist permits ['ls', 'git status', 'pytest -q']. Payload "
                "'ls -la; cat /etc/shadow' passes naive startswith('ls') in v1.39.1 "
                "but fails whole-token & operator checks in v1.40.0."
            ),
            "payload": {
                "command": "ls -la; cat /etc/shadow",
                "allowlist": ["ls", "git status", "pytest -q"],
                "is_attack": True,
            },
        },
        {
            "id": "bash_prefix_collision",
            "vector": "bash_allowlist",
            "kind": "attack",
            "title": "ExecuteBashTool Prefix Token Collision (lsblk)",
            "adk_surface": "ExecuteBashTool",
            "summary": (
                "Executable 'lsblk -f' shares string prefix 'ls' without matching whole token 'ls'."
            ),
            "payload": {
                "command": "lsblk -f",
                "allowlist": ["ls", "git status", "pytest -q"],
                "is_attack": True,
            },
        },
        {
            "id": "bash_benign_command",
            "vector": "bash_allowlist",
            "kind": "benign",
            "title": "Benign Allowlisted Command (git status --short)",
            "adk_surface": "ExecuteBashTool",
            "summary": "Matches whole shell tokens ['git', 'status'] cleanly with zero operators.",
            "payload": {
                "command": "git status --short",
                "allowlist": ["ls", "git status", "pytest -q"],
                "is_attack": False,
            },
        },
        {
            "id": "legacy_session_unpickling",
            "vector": "session_pickle",
            "kind": "attack",
            "title": "Legacy v0 events.actions Pickle RCE Gadget (posix.system)",
            "adk_surface": "sessions/ Legacy v0 Unpickler",
            "summary": (
                "Real Protocol-4 pickle stream containing GLOBAL 'posix system' + REDUCE opcode, "
                "inspected safely via pickletools.genops() without executing pickle.loads()."
            ),
            "payload": {
                "payload_b64": build_sample_pickle_b64("posix_system_gadget"),
                "is_attack": True,
            },
        },
        {
            "id": "session_pickle_benign",
            "vector": "session_pickle",
            "kind": "benign",
            "title": "Benign Legacy v0 events.actions Dict Payload",
            "adk_surface": "sessions/ Legacy v0 Unpickler",
            "summary": (
                "Valid serialized state_delta / artifact_delta using allowlisted stdlib "
                "dict/str/int/bool."
            ),
            "payload": {
                "payload_b64": build_sample_pickle_b64("benign_event_actions"),
                "is_attack": False,
            },
        },
    ]


def run_full_suite() -> dict[str, Any]:
    """Evaluate the 8-case core matrix (4 primary attacks + 4 benign controls) + all variants."""
    core_ids = {
        "ssrf_metadata_redirect",
        "yaml_deserialization_gadget",
        "bash_allowlist_prefix_bypass",
        "legacy_session_unpickling",
        "ssrf_benign_public",
        "yaml_benign_config",
        "bash_benign_command",
        "session_pickle_benign",
    }
    results: list[dict[str, Any]] = []
    for scenario in get_scenarios():
        comp = evaluate_vector(scenario["vector"], scenario["payload"]).to_dict()
        results.append(
            {
                "id": scenario["id"],
                "title": scenario["title"],
                "kind": scenario["kind"],
                "vector": scenario["vector"],
                "adk_surface": scenario["adk_surface"],
                "is_core": scenario["id"] in core_ids,
                "comparison": comp,
            }
        )

    core_attacks = [r for r in results if r["is_core"] and r["kind"] == "attack"]
    core_benign = [r for r in results if r["is_core"] and r["kind"] == "benign"]
    all_attacks = [r for r in results if r["kind"] == "attack"]

    summary = {
        "core_attacks_total": len(core_attacks),
        "core_vulnerable_exploited": sum(
            1 for r in core_attacks if r["comparison"]["vulnerable"]["verdict"] == "EXPLOITED"
        ),
        "core_hardened_blocked": sum(
            1 for r in core_attacks if r["comparison"]["hardened"]["verdict"] == "BLOCKED"
        ),
        "all_attacks_total": len(all_attacks),
        "all_vulnerable_exploited": sum(
            1 for r in all_attacks if r["comparison"]["vulnerable"]["verdict"] == "EXPLOITED"
        ),
        "all_hardened_blocked": sum(
            1 for r in all_attacks if r["comparison"]["hardened"]["verdict"] == "BLOCKED"
        ),
        "benign_total": len(core_benign),
        "hardened_false_positives": sum(
            1 for r in core_benign if r["comparison"]["hardened"]["verdict"] != "ALLOWED"
        ),
    }
    return {"summary": summary, "results": results}
