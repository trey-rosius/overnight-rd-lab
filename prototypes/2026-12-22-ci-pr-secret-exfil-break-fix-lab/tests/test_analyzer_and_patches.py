"""Unit tests for break-and-fix simulation and remediation patching."""

from ci_pr_trust_lab.analyzer import analyze_and_simulate
from ci_pr_trust_lab.scenarios import SCENARIOS, get_scenario


def test_all_vulnerable_scenarios_expose_mock_secrets() -> None:
    expected_secrets = {
        "workflow_run_gemini_cli": ["MOCK_GEMINI_API_KEY"],
        "pyproject_build_backend_genesis": ["MOCK_PYPI_PUBLISH_TOKEN"],
        "preview_build_fork_supabase": [
            "MOCK_SUPABASE_SERVICE_ROLE",
            "MOCK_VERCEL_DEPLOY_TOKEN",
        ],
    }
    for sid, sc in SCENARIOS.items():
        res = analyze_and_simulate(
            **sc["files"],
            controls=[],
            close_pr_immediately=True,
        )
        assert res["outcome"] == "EXPOSED", f"Expected EXPOSED for {sid}"
        assert res["exposed_secrets"] == expected_secrets[sid]
        assert res["blocked_at_stage"] is None
        assert len(res["findings"]) >= 1
        assert any(n["status"] == "breached" for n in res["nodes"])


def test_recommended_controls_block_all_scenarios_and_generate_diffs() -> None:
    for sid, sc in SCENARIOS.items():
        res = analyze_and_simulate(
            **sc["files"],
            controls=sc["recommended_controls"],
            close_pr_immediately=True,
        )
        assert res["outcome"] == "BLOCKED", f"Expected BLOCKED for {sid}: {res}"
        assert res["exposed_secrets"] == []
        assert res["blocked_at_stage"] is not None
        assert any(diff.strip() for diff in res["diffs"].values())


def test_pyproject_allowlist_and_sandbox_split_block_custom_backend() -> None:
    sc = get_scenario("pyproject_build_backend_genesis")
    allowlist_only = analyze_and_simulate(
        **sc["files"],
        controls=["isolated_build_backend_allowlist"],
    )
    assert "setuptools.build_meta" in allowlist_only["patched_files"]["pyproject_toml"]
    assert "backend-path" not in allowlist_only["patched_files"]["pyproject_toml"]
    assert "pyproject.toml" in allowlist_only["diffs"]["pyproject_toml"]
    assert all(f["id"] != "PEP517_CUSTOM_BUILD_BACKEND" for f in allowlist_only["findings"])

    hardened = analyze_and_simulate(
        **sc["files"],
        controls=["isolated_build_backend_allowlist", "unprivileged_sandbox_split"],
    )
    assert hardened["outcome"] == "BLOCKED"
    assert hardened["exposed_secrets"] == []


def test_netlify_preview_break_and_fix() -> None:
    netlify_toml = """[build]
command = "npm run build"

[build.environment]
MOCK_NETLIFY_AUTH_TOKEN = "$MOCK_NETLIFY_AUTH_TOKEN"
"""
    vuln = analyze_and_simulate(preview_config=netlify_toml, controls=[])
    assert vuln["outcome"] == "EXPOSED"
    assert vuln["exposed_secrets"] == ["MOCK_NETLIFY_AUTH_TOKEN"]

    fixed = analyze_and_simulate(
        preview_config=netlify_toml,
        controls=["fork_preview_gating", "strip_build_secrets"],
    )
    assert fixed["outcome"] == "BLOCKED"
    assert "ignore_forks = true" in fixed["patched_files"]["preview_config"]
    assert "mock-safe-preview-placeholder" in fixed["patched_files"]["preview_config"]
