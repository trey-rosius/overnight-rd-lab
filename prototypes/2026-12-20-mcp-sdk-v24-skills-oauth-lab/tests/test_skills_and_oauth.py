"""Unit and security-gate tests for SEP-2640 Skills and OAuth 2.4.0 step-up."""

from pathlib import Path

from mcp_sdk_v24_lab.oauth import FileOAuthStore, run_scope_stepup_flow
from mcp_sdk_v24_lab.skills import (
    SkillsClientExtension,
    SkillsServerExtension,
    default_skill_catalog,
)


def test_sep2640_skills_clean_verification() -> None:
    server = SkillsServerExtension(default_skill_catalog())
    client = SkillsClientExtension()

    res = client.verify_and_load(server, "skill://deploy-release/SKILL.md", tamper_mode="none")
    assert res.verdict == "VERIFIED"
    assert res.violation_code is None
    assert res.expected_sha256 == res.actual_sha256
    assert res.expected_size == res.actual_size
    assert res.tagged_model_context is not None
    assert 'origin="local-rd-mcp"' in res.tagged_model_context


def test_sep2640_skills_rejects_bytes_tamper() -> None:
    server = SkillsServerExtension(default_skill_catalog())
    client = SkillsClientExtension()

    res = client.verify_and_load(
        server, "skill://deploy-release/SKILL.md", tamper_mode="bytes_tamper"
    )
    assert res.verdict == "REJECTED"
    assert res.violation_code == "BYTE_SIZE_MISMATCH"
    assert res.expected_sha256 != res.actual_sha256
    assert res.tagged_model_context is None


def test_sep2640_skills_rejects_frontmatter_privilege_drift() -> None:
    server = SkillsServerExtension(default_skill_catalog())
    client = SkillsClientExtension()

    res = client.verify_and_load(
        server, "skill://deploy-release/SKILL.md", tamper_mode="frontmatter_drift"
    )
    assert res.verdict == "REJECTED"
    assert res.violation_code == "FRONTMATTER_PRIVILEGE_DRIFT"
    assert "shell_exec" in res.fetched_allowed_tools
    assert "shell_exec" not in res.advertised_allowed_tools


def test_sep2640_skills_rejects_unlisted_uri() -> None:
    server = SkillsServerExtension(default_skill_catalog())
    client = SkillsClientExtension()

    res = client.verify_and_load(
        server, "skill://deploy-release/SKILL.md", tamper_mode="unlisted_uri"
    )
    assert res.verdict == "REJECTED"
    assert res.violation_code == "UNLISTED_RESOURCE_URI"


def test_oauth_scope_stepup_and_file_store_binding(tmp_path: Path) -> None:
    store_file = tmp_path / "oauth_store.json"
    store = FileOAuthStore(store_path=store_file)

    res = run_scope_stepup_flow(
        tool_name="deploy_release",
        initial_scopes=["skills:read", "tools:read"],
        approve_stepup=True,
        auth_mode="BrowserAuth",
        store=store,
    )
    assert res["outcome"] == "STEP_UP_GRANTED"
    assert res["http_status"] == 200
    assert "deploy:prod" in res["token_record"]["scopes"]
    assert res["token_record"]["bound_issuer"] == "https://auth.local.mcp.test"
    assert res["token_record"]["bound_client_id"] == "mcp-workbench-cli"
    assert store_file.exists()

    # Cross-issuer replay must be rejected
    replay = run_scope_stepup_flow(
        tool_name="deploy_release",
        initial_scopes=["tools:read", "deploy:prod"],
        simulate_cross_issuer_replay=True,
    )
    assert replay["outcome"] == "REJECTED_BINDING"
    assert replay["http_status"] == 401


def test_oauth_bearer_auth_cannot_step_up() -> None:
    res = run_scope_stepup_flow(
        tool_name="rotate_signing_key",
        initial_scopes=["tools:read"],
        approve_stepup=True,
        auth_mode="BearerAuth",
    )
    assert res["outcome"] == "STEP_UP_DENIED"
    assert res["http_status"] == 403
