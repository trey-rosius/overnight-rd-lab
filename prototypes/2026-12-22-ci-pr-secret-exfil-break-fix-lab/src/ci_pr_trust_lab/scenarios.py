"""Synthetic offline break-and-fix scenarios modeled on December 2026 CI/CD disclosures."""

from __future__ import annotations

from typing import Any

SCENARIOS: dict[str, dict[str, Any]] = {
    "workflow_run_gemini_cli": {
        "id": "workflow_run_gemini_cli",
        "title": "workflow_run Chained Fork Checkout (Gemini CLI Pattern)",
        "category": "GitHub Actions Trust Boundary",
        "disclosure": "SafeDep / StepSecurity (Dec 21, 2026)",
        "summary": (
            "Attacker opens a fork PR and immediately closes it. The upstream PR workflow "
            "finishes and fires a privileged `workflow_run` job that checks out `head_sha` "
            "with `MOCK_GEMINI_API_KEY` exposed in env."
        ),
        "recommended_controls": [
            "artifact_only_split",
            "env_approval_gate",
            "token_least_privilege",
        ],
        "available_controls": [
            "artifact_only_split",
            "env_approval_gate",
            "token_least_privilege",
        ],
        "files": {
            "workflow_yaml": """name: Gemini PR Triage Followup
on:
  workflow_run:
    workflows: ["PR Triage"]
    types: [completed]

permissions: write-all

jobs:
  label-and-review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.workflow_run.head_sha }}
      - name: Run triage script
        env:
          GEMINI_API_KEY: ${{ secrets.MOCK_GEMINI_API_KEY }}
        run: node scripts/check.mjs
""",
            "pyproject_toml": "",
            "build_backend_py": "",
            "preview_config": "",
        },
    },
    "pyproject_build_backend_genesis": {
        "id": "pyproject_build_backend_genesis",
        "title": "PEP 517 _build_backend.py Install Hook (Genesis Pattern)",
        "category": "Python Build-Backend Supply Chain",
        "disclosure": "OX Security / SafeDep (Dec 20, 2026)",
        "summary": (
            "Fork PR modifies `pyproject.toml` to point `build-backend` at local "
            "`_build_backend.py`. Running `pip install -e .` inside a "
            "`pull_request_target` job with `MOCK_PYPI_PUBLISH_TOKEN` "
            "executes untrusted Python at package build time."
        ),
        "recommended_controls": [
            "isolated_build_backend_allowlist",
            "unprivileged_sandbox_split",
            "env_approval_gate",
        ],
        "available_controls": [
            "isolated_build_backend_allowlist",
            "unprivileged_sandbox_split",
            "env_approval_gate",
            "token_least_privilege",
        ],
        "files": {
            "workflow_yaml": """name: Package Metadata Check
on:
  pull_request_target:
    types: [opened, synchronize]

jobs:
  verify-package:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - name: Install editable package
        env:
          PYPI_PUBLISH_TOKEN: ${{ secrets.MOCK_PYPI_PUBLISH_TOKEN }}
        run: pip install -e . --no-build-isolation
""",
            "pyproject_toml": """[build-system]
requires = ["setuptools>=68.0"]
backend-path = ["."]
build-backend = "_build_backend"

[project]
name = "synthetic-genesis-pkg"
version = "0.1.0"
""",
            "build_backend_py": """# Static offline fixture only — never executed by the workbench
import os


def get_requires_for_build_wheel(config_settings=None):
    # Synthetic simulation: reads mock env var during PEP 517 metadata resolution
    _ = os.environ.get("PYPI_PUBLISH_TOKEN", "none")
    return []


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    return "synthetic-0.1.0-py3-none-any.whl"
""",
            "preview_config": "",
        },
    },
    "preview_build_fork_supabase": {
        "id": "preview_build_fork_supabase",
        "title": "Unprotected Fork Preview Deploy (Supabase / tRPC / Excalidraw Pattern)",
        "category": "Preview Deployment Trust Boundary",
        "disclosure": "StepSecurity / OX Security (Dec 19-21, 2026)",
        "summary": (
            "Unmerged fork PRs trigger automatic preview builds (`vercel.json` + PR workflow) "
            "without fork gating, exposing `MOCK_VERCEL_DEPLOY_TOKEN` and "
            "`MOCK_SUPABASE_SERVICE_ROLE` to attacker-edited build scripts."
        ),
        "recommended_controls": [
            "fork_preview_gating",
            "strip_build_secrets",
            "env_approval_gate",
        ],
        "available_controls": [
            "fork_preview_gating",
            "strip_build_secrets",
            "env_approval_gate",
            "token_least_privilege",
        ],
        "files": {
            "workflow_yaml": """name: Preview Deployment
on:
  pull_request:
    types: [opened, synchronize]

jobs:
  preview:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Build preview bundle
        env:
          VERCEL_DEPLOY_TOKEN: ${{ secrets.MOCK_VERCEL_DEPLOY_TOKEN }}
          SUPABASE_SERVICE_ROLE: ${{ secrets.MOCK_SUPABASE_SERVICE_ROLE }}
        run: npm run build
""",
            "pyproject_toml": "",
            "build_backend_py": "",
            "preview_config": """{
  "buildCommand": "npm run build",
  "installCommand": "npm ci",
  "forkProtection": false,
  "github": {
    "enabled": true,
    "autoJobCancelation": false
  },
  "build": {
    "env": {
      "MOCK_VERCEL_DEPLOY_TOKEN": "@mock-vercel-deploy-token",
      "MOCK_SUPABASE_SERVICE_ROLE": "@mock-supabase-service-role"
    }
  }
}
""",
        },
    },
}


def get_scenario(scenario_id: str) -> dict[str, Any]:
    if scenario_id not in SCENARIOS:
        raise KeyError(f"Unknown scenario: {scenario_id}")
    return SCENARIOS[scenario_id]
