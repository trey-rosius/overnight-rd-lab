"""Deterministic scenarios covering MCP Python SDK v2.4.0 capabilities."""

from __future__ import annotations

from typing import Any

from mcp_sdk_v24_lab.middleware import MCPPipelineHost, compare_sdk_versions
from mcp_sdk_v24_lab.oauth import run_scope_stepup_flow
from mcp_sdk_v24_lab.skills import (
    SkillsClientExtension,
    SkillsServerExtension,
    default_skill_catalog,
)

SCENARIOS: list[dict[str, str]] = [
    {
        "id": "skills_integrity_verified",
        "title": "SEP-2640 Skills: Clean SHA-256 & Frontmatter Verification",
        "panel": "skills",
        "summary": (
            "Discovers skill://deploy-release/SKILL.md via skills/get, reads bytes via "
            "resources/read, verifies size + SHA-256 + allowed-tools parity, and wraps "
            "untrusted server text with origin metadata."
        ),
    },
    {
        "id": "skills_tamper_rejected",
        "title": "SEP-2640 Skills: Tampered Bytes & Privilege-Escalated Frontmatter",
        "panel": "skills",
        "summary": (
            "Simulates a compromised skill server injecting `shell_exec` into SKILL.md "
            "frontmatter after skills/get; SkillsClientExtension blocks the bundle with "
            "FRONTMATTER_PRIVILEGE_DRIFT."
        ),
    },
    {
        "id": "oauth_scope_stepup",
        "title": "OAuth 2.4.0: BrowserAuth Scope Step-Up & FileOAuthStore Binding",
        "panel": "oauth",
        "summary": (
            "Calls deploy_release with only tools:read, receives a 401 WWW-Authenticate "
            "scope challenge, completes PKCE S256 step-up to deploy:prod, and persists "
            "bound_issuer + bound_client_id."
        ),
    },
    {
        "id": "middleware_policy_and_extension",
        "title": "SEP-3371 & MethodMiddleware: Guard Refusal + Cost Metering",
        "panel": "middleware",
        "summary": (
            "Executes ClientMiddleware secret redaction, PolicyGuardMiddleware refusal "
            "via MCPError (keeping session alive), and AuditCostExtension _meta stamping."
        ),
    },
    {
        "id": "sdk_240_migration_diff",
        "title": "v2.3.0 -> v2.4.0 Migration Diff (servers#5989)",
        "panel": "migration",
        "summary": (
            "Compares indented vs. compact JSON serialization, omitted schema titles, "
            "HTTP 200 handler errors, and duplicate Host/Origin rejection."
        ),
    },
]


def list_scenarios() -> list[dict[str, str]]:
    return list(SCENARIOS)


def run_scenario(scenario_id: str) -> dict[str, Any]:
    server = SkillsServerExtension(default_skill_catalog())
    client = SkillsClientExtension()

    if scenario_id == "skills_integrity_verified":
        return {
            "scenario_id": scenario_id,
            "panel": "skills",
            "result": client.verify_and_load(
                server, "skill://deploy-release/SKILL.md", tamper_mode="none"
            ).to_dict(),
        }

    if scenario_id == "skills_tamper_rejected":
        return {
            "scenario_id": scenario_id,
            "panel": "skills",
            "result": client.verify_and_load(
                server, "skill://deploy-release/SKILL.md", tamper_mode="frontmatter_drift"
            ).to_dict(),
        }

    if scenario_id == "oauth_scope_stepup":
        return {
            "scenario_id": scenario_id,
            "panel": "oauth",
            "result": run_scope_stepup_flow(
                tool_name="deploy_release",
                initial_scopes=["skills:read", "tools:read"],
                approve_stepup=True,
                auth_mode="BrowserAuth",
            ),
        }

    if scenario_id == "middleware_policy_and_extension":
        host = MCPPipelineHost()
        blocked = host.invoke(
            method="tools/call",
            params={
                "name": "deploy_release",
                "arguments": {"release_id": "rel-1; rm -rf /", "api_key": "sk-live-secret-999"},
            },
            caller_scopes=["tools:read", "deploy:prod"],
        )
        allowed = host.invoke(
            method="tools/call",
            params={
                "name": "deploy_release",
                "arguments": {"release_id": "rel-2026.12.20", "environment": "production"},
            },
            caller_scopes=["tools:read", "deploy:prod"],
        )
        summary = host.invoke(
            method="com.rdlab/audit-cost/summary",
            params={"window": "session"},
            caller_scopes=["tools:read", "deploy:prod"],
        )
        return {
            "scenario_id": scenario_id,
            "panel": "middleware",
            "result": {
                "blocked_attempt": blocked,
                "allowed_after_refusal": allowed,
                "extension_summary": summary,
            },
        }

    if scenario_id == "sdk_240_migration_diff":
        return {
            "scenario_id": scenario_id,
            "panel": "migration",
            "result": compare_sdk_versions(
                host_headers=["127.0.0.1:8767"],
                origin_headers=["http://127.0.0.1:8767", "http://evil.example"],
            ),
        }

    raise KeyError(f"Unknown scenario_id: {scenario_id}")
