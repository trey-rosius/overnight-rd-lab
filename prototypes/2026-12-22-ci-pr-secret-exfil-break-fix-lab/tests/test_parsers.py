"""Unit tests for deterministic YAML, TOML, AST, and preview config parsers."""

from ci_pr_trust_lab.parsers import (
    inspect_build_backend_py,
    parse_preview_config,
    parse_pyproject_toml,
    parse_workflow_yaml,
)


def test_parse_workflow_yaml_extracts_workflow_run_checkout_and_secrets() -> None:
    yaml_text = """name: Test Workflow
on:
  workflow_run:
    workflows: ["PR Check"]
    types: [completed]
permissions: write-all
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.workflow_run.head_sha }}
      - name: Check
        env:
          API_KEY: ${{ secrets.MOCK_GEMINI_API_KEY }}
        run: node scripts/check.mjs
"""
    parsed = parse_workflow_yaml(yaml_text)
    assert "workflow_run" in parsed["triggers"]
    assert parsed["permissions"] == "write-all"
    assert parsed["all_secrets"] == ["MOCK_GEMINI_API_KEY"]
    job = parsed["jobs"]["triage"]
    assert job["fork_checkout_refs"] == ["${{ github.event.workflow_run.head_sha }}"]
    assert job["executes_code"] is True
    assert job["secrets"] == ["MOCK_GEMINI_API_KEY"]


def test_parse_pyproject_and_ast_detect_custom_build_backend() -> None:
    toml_text = """[build-system]
requires = ["setuptools>=68.0"]
backend-path = ["."]
build-backend = "_build_backend"

[project]
name = "demo"
"""
    backend_py = """import os

def get_requires_for_build_wheel(config_settings=None):
    return [os.environ.get("MOCK_TOKEN", "")]
"""
    parsed = parse_pyproject_toml(toml_text)
    assert parsed["present"] is True
    assert parsed["is_standard_backend"] is False
    assert parsed["build_backend"] == "_build_backend"
    assert parsed["backend_path"] == ["."]

    ast_info = inspect_build_backend_py(backend_py)
    assert "get_requires_for_build_wheel" in ast_info["hooks"]
    assert ast_info["env_access"] is True


def test_parse_preview_config_supports_vercel_and_netlify() -> None:
    vercel = parse_preview_config(
        '{"buildCommand": "npm run build", "forkProtection": false, "env": {"MOCK_KEY": "@k"}}'
    )
    assert vercel["provider"] == "vercel"
    assert vercel["fork_protection"] is False
    assert vercel["env_keys"] == ["MOCK_KEY"]

    netlify = parse_preview_config(
        '[build]\ncommand = "npm run build"\n[build.environment]\nMOCK_TOKEN = "abc"\n'
    )
    assert netlify["provider"] == "netlify"
    assert netlify["fork_protection"] is False
    assert netlify["env_keys"] == ["MOCK_TOKEN"]
