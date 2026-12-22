"""Trust-boundary analyzer, dry-run attack trace simulator, and deterministic patch engine."""

from __future__ import annotations

import difflib
import json
import re
from typing import Any

from .parsers import (
    inspect_build_backend_py,
    parse_preview_config,
    parse_pyproject_toml,
    parse_workflow_yaml,
)

REMEDIATION_CONTROLS: dict[str, dict[str, str]] = {
    "artifact_only_split": {
        "id": "artifact_only_split",
        "label": "Artifact-Only Split (No Fork Checkout)",
        "summary": (
            "Remove workflow_run head_sha checkout; consume PR artifacts via "
            "actions/download-artifact without executing fork scripts."
        ),
    },
    "env_approval_gate": {
        "id": "env_approval_gate",
        "label": "Protected Environment Approval Gate",
        "summary": (
            "Bind secret-bearing jobs to `environment: production-review` and require "
            "non-fork / maintainer approval before secret injection."
        ),
    },
    "token_least_privilege": {
        "id": "token_least_privilege",
        "label": "Least-Privilege GITHUB_TOKEN",
        "summary": (
            "Pin workflow permissions to `contents: read` to prevent token write-back "
            "or release tampering."
        ),
    },
    "isolated_build_backend_allowlist": {
        "id": "isolated_build_backend_allowlist",
        "label": "PEP 517 Build-Backend Allowlist",
        "summary": (
            "Enforce standard build-backend allowlist (setuptools.build_meta) and "
            "remove untrusted local `backend-path` hooks."
        ),
    },
    "unprivileged_sandbox_split": {
        "id": "unprivileged_sandbox_split",
        "label": "Secretless Build Sandbox Split",
        "summary": (
            "Run `pip install` / build steps inside a secretless job, keeping publish "
            "tokens in a separate main-only job."
        ),
    },
    "fork_preview_gating": {
        "id": "fork_preview_gating",
        "label": "Fork Preview Deployment Gating",
        "summary": (
            "Block automatic preview builds from fork PRs (`head.repo.fork == false` "
            "and `forkProtection: true`)."
        ),
    },
    "strip_build_secrets": {
        "id": "strip_build_secrets",
        "label": "Strip Secrets from PR Build Env",
        "summary": (
            "Remove live/deploy tokens from untrusted PR build environments and "
            "substitute deterministic mock values."
        ),
    },
}


def _unified_diff(original: str, patched: str, filename: str) -> str:
    if original.strip() == patched.strip():
        return ""
    lines = difflib.unified_diff(
        original.splitlines(keepends=True),
        patched.splitlines(keepends=True),
        fromfile=f"a/{filename}",
        tofile=f"b/{filename}",
    )
    return "".join(lines)


def _patch_workflow_yaml(yaml_text: str, controls: set[str]) -> str:
    if not yaml_text.strip():
        return yaml_text
    lines = yaml_text.splitlines()

    if "token_least_privilege" in controls:
        joined = "\n".join(lines)
        if re.search(r"^permissions:\s*write-all", joined, flags=re.MULTILINE):
            lines = [
                re.sub(r"^permissions:\s*write-all", "permissions:\n  contents: read", ln)
                for ln in lines
            ]
        elif not re.search(r"^permissions:", joined, flags=re.MULTILINE):
            insert_at = 1 if lines and lines[0].startswith("name:") else 0
            lines.insert(insert_at, "permissions:\n  contents: read")

    text = "\n".join(lines)

    if "artifact_only_split" in controls:
        checkout_re = (
            r"(\s*- uses:\s*actions/checkout@[^\n]+\n"
            r"(?:\s+with:\s*\n)?"
            r"(?:\s+ref:\s*\$\{\{\s*github\.event\."
            r"(?:workflow_run|pull_request\.head)\.[^}]+\}\}\s*\n)?)"
        )
        text = re.sub(
            checkout_re,
            (
                "\n      - uses: actions/download-artifact@v4\n"
                "        with:\n"
                "          name: pr-metadata-only\n"
                "          path: ./untrusted-artifact\n"
            ),
            text,
        )
        # Replace direct execution of fork test/build scripts with safe metadata inspection
        text = re.sub(
            r"run:\s*(?:npm test|node scripts/[^\n]+|./scripts/[^\n]+)",
            "run: jq -r '.pr_number, .status' ./untrusted-artifact/meta.json",
            text,
        )

    if "unprivileged_sandbox_split" in controls:
        # Remove secrets from jobs running pip install / python -m build
        text = re.sub(
            r"(\n\s+[A-Z0-9_]+:\s*\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\})",
            lambda m: (
                f"\n      # Removed by unprivileged_sandbox_split: {m.group(1).strip()}"
            ),
            text,
        )

    if "env_approval_gate" in controls and "environment:" not in text:
        text = re.sub(
            r"(runs-on:\s*[^\n]+)",
            (
                r"\1\n    environment:\n      name: production-review"
                "\n    if: github.event.workflow_run.head_repository.fork == false"
                if "workflow_run" in text
                else r"\1\n    environment:\n      name: production-review"
            ),
            text,
            count=1,
        )

    if (
        "fork_preview_gating" in controls
        and "head.repo.fork == false" not in text
        and "pull_request" in text
    ):
        text = re.sub(
            r"(runs-on:\s*[^\n]+)",
            r"\1\n    if: github.event.pull_request.head.repo.fork == false",
            text,
            count=1,
        )

    if "strip_build_secrets" in controls:
        text = re.sub(
            r"\$\{\{\s*secrets\.(MOCK_(?:VERCEL|SUPABASE|NETLIFY|BUILD)[A-Z0-9_]*)\s*\}\}",
            "mock-safe-preview-placeholder",
            text,
        )

    return text + ("\n" if yaml_text.endswith("\n") and not text.endswith("\n") else "")


def _patch_pyproject_toml(toml_text: str, controls: set[str]) -> str:
    if not toml_text.strip() or "isolated_build_backend_allowlist" not in controls:
        return toml_text
    patched = re.sub(
        r'build-backend\s*=\s*"[^"]+"',
        'build-backend = "setuptools.build_meta"',
        toml_text,
    )
    patched = re.sub(
        r"backend-path\s*=\s*\[[^\]]*\]\s*\n?",
        "",
        patched,
    )
    return patched


def _patch_preview_config(preview_text: str, controls: set[str]) -> str:
    stripped = preview_text.strip()
    if not stripped:
        return preview_text

    if stripped.startswith("{"):
        data = json.loads(stripped)
        if "fork_preview_gating" in controls:
            data["forkProtection"] = True
            gh = data.get("github", {}) if isinstance(data.get("github"), dict) else {}
            gh["enabled"] = False
            gh["autoJobCancelation"] = True
            data["github"] = gh
        if "strip_build_secrets" in controls:
            if isinstance(data.get("env"), dict):
                data["env"] = {k: "mock-safe-preview-placeholder" for k in data["env"]}
            if isinstance(data.get("build"), dict) and isinstance(data["build"].get("env"), dict):
                data["build"]["env"] = {
                    k: "mock-safe-preview-placeholder" for k in data["build"]["env"]
                }
        return json.dumps(data, indent=2) + "\n"

    # netlify.toml patching
    patched = preview_text
    if "fork_preview_gating" in controls and "ignore_forks" not in patched:
        patched = re.sub(
            r"(\[build\])",
            r"\1\nignore_forks = true",
            patched,
            count=1,
        )
    if "strip_build_secrets" in controls:
        patched = re.sub(
            r'([A-Z0-9_]+)\s*=\s*"(?:\$\{?[A-Z0-9_]+\}?|mock-[^"]*secret[^"]*)"',
            r'\1 = "mock-safe-preview-placeholder"',
            patched,
        )
    return patched


def analyze_and_simulate(
    *,
    workflow_yaml: str = "",
    pyproject_toml: str = "",
    build_backend_py: str = "",
    preview_config: str = "",
    controls: list[str] | None = None,
    close_pr_immediately: bool = True,
) -> dict[str, Any]:
    """Analyze CI/CD configs, apply selected patches, and simulate an unmerged fork PR trace."""
    active_controls = {c for c in (controls or []) if c in REMEDIATION_CONTROLS}

    patched_workflow = _patch_workflow_yaml(workflow_yaml, active_controls)
    patched_pyproject = _patch_pyproject_toml(pyproject_toml, active_controls)
    patched_preview = _patch_preview_config(preview_config, active_controls)

    wf = (
        parse_workflow_yaml(patched_workflow)
        if patched_workflow.strip()
        else {"triggers": {}, "jobs": {}, "all_secrets": [], "permissions": None}
    )
    pyproj = parse_pyproject_toml(patched_pyproject)
    backend_ast = inspect_build_backend_py(build_backend_py)
    preview = parse_preview_config(patched_preview)

    findings: list[dict[str, Any]] = []
    trace_steps: list[dict[str, Any]] = []
    exposed_secrets: list[str] = []
    blocked_at_stage: str | None = None

    triggers = wf.get("triggers", {})
    has_workflow_run = "workflow_run" in triggers
    has_pr_target = "pull_request_target" in triggers
    has_pr = "pull_request" in triggers

    # Stage 1: Attacker action
    pr_action = (
        "opens fork PR #404 with modified CI/build payload and immediately closes it (unmerged)"
        if close_pr_immediately
        else "opens unmerged fork PR #404 with modified CI/build payload"
    )
    trace_steps.append(
        {
            "step": 1,
            "stage": "fork_pr",
            "actor": "External Fork Contributor",
            "action": f"Contributor {pr_action}.",
            "decision": "UNTRUSTED_INPUT",
            "detail": (
                "Even closed unmerged fork PRs emit workflow_run/preview events if the initial "
                "PR workflow ran before closure."
                if close_pr_immediately
                else "Fork PR payload contains attacker-controlled files under head SHA."
            ),
        }
    )

    # Check workflow-level permissions
    wf_perms = wf.get("permissions")
    if wf_perms == "write-all":
        findings.append(
            {
                "id": "OVERBROAD_GITHUB_TOKEN",
                "severity": "HIGH",
                "title": "Overbroad GITHUB_TOKEN permissions (`write-all`)",
                "detail": (
                    "Workflow grants `write-all` to GITHUB_TOKEN instead of `contents: read`."
                ),
                "remediation_id": "token_least_privilege",
                "evidence": "permissions: write-all",
            }
        )

    # Evaluate jobs in workflow
    jobs = wf.get("jobs", {})
    trigger_reached = False
    exec_sink_reached = False
    secret_boundary_breached = False

    if not jobs and preview.get("present"):
        # Preview-only evaluation
        trigger_reached = True

    for job_id, job in jobs.items():
        job_if = job.get("if", "")
        fork_blocked_by_if = (
            "head_repository.fork == false" in job_if
            or "head.repo.fork == false" in job_if
        )
        env_gate = job.get("environment")
        has_env_gate = bool(env_gate)
        job_secrets = list(job.get("secrets", []))

        if has_workflow_run:
            if fork_blocked_by_if:
                blocked_at_stage = blocked_at_stage or "trigger"
                trace_steps.append(
                    {
                        "step": len(trace_steps) + 1,
                        "stage": "trigger",
                        "actor": f"GitHub Actions ({job_id})",
                        "action": f"`workflow_run` evaluates condition `{job_if}`.",
                        "decision": "BLOCKED",
                        "detail": "Fork PR blocked at trigger boundary before runner spins up.",
                    }
                )
                continue
            trigger_reached = True
            trace_steps.append(
                {
                    "step": len(trace_steps) + 1,
                    "stage": "trigger",
                    "actor": f"GitHub Actions ({job_id})",
                    "action": (
                        "`workflow_run` fires in privileged base-repo context after PR "
                        "workflow completes."
                    ),
                    "decision": "TRIGGERED",
                    "detail": (
                        "Bypass confirmed: closing PR #404 does not cancel downstream "
                        "`workflow_run`."
                        if close_pr_immediately
                        else "`workflow_run` runs with base repository secret access."
                    ),
                }
            )
        elif has_pr_target:
            if fork_blocked_by_if:
                blocked_at_stage = blocked_at_stage or "trigger"
                trace_steps.append(
                    {
                        "step": len(trace_steps) + 1,
                        "stage": "trigger",
                        "actor": f"GitHub Actions ({job_id})",
                        "action": f"`pull_request_target` evaluates `{job_if}`.",
                        "decision": "BLOCKED",
                        "detail": "Fork PR blocked at trigger boundary.",
                    }
                )
                continue
            trigger_reached = True
            trace_steps.append(
                {
                    "step": len(trace_steps) + 1,
                    "stage": "trigger",
                    "actor": f"GitHub Actions ({job_id})",
                    "action": "`pull_request_target` executes in privileged base-repo context.",
                    "decision": "TRIGGERED",
                    "detail": "Job runs with base repo token and secret scope.",
                }
            )
        elif has_pr:
            if fork_blocked_by_if:
                blocked_at_stage = blocked_at_stage or "trigger"
                trace_steps.append(
                    {
                        "step": len(trace_steps) + 1,
                        "stage": "trigger",
                        "actor": f"GitHub Actions ({job_id})",
                        "action": f"`pull_request` preview job checks `{job_if}`.",
                        "decision": "BLOCKED",
                        "detail": "Untrusted fork PR excluded from privileged preview build.",
                    }
                )
                continue
            trigger_reached = True
            trace_steps.append(
                {
                    "step": len(trace_steps) + 1,
                    "stage": "trigger",
                    "actor": f"GitHub Actions ({job_id})",
                    "action": "`pull_request` job triggered for fork PR #404.",
                    "decision": "TRIGGERED",
                    "detail": "Runner started for PR commit.",
                }
            )

        # Stage 3: Code execution sink inside this job
        fork_refs = job.get("fork_checkout_refs", [])
        runs_pip = job.get("runs_pip_install", False)
        executes_code = job.get("executes_code", False)

        # Vector A: workflow_run / pull_request_target fork checkout
        if (has_workflow_run or has_pr_target) and fork_refs:
            exec_sink_reached = True
            findings.append(
                {
                    "id": "WF_RUN_FORK_CHECKOUT",
                    "severity": "CRITICAL",
                    "title": "Privileged job checks out untrusted fork ref",
                    "detail": (
                        f"Job `{job_id}` checks out `{', '.join(fork_refs)}` inside a "
                        f"privileged trigger context."
                    ),
                    "remediation_id": "artifact_only_split",
                    "evidence": f"actions/checkout ref: {fork_refs[0]}",
                }
            )
            trace_steps.append(
                {
                    "step": len(trace_steps) + 1,
                    "stage": "exec_sink",
                    "actor": f"Runner ({job_id})",
                    "action": (
                        f"Checks out untrusted fork code (`{fork_refs[0]}`) and "
                        "executes workflow step."
                    ),
                    "decision": "UNTRUSTED_EXEC" if executes_code else "CHECKED_OUT",
                    "detail": "Fork-controlled scripts/tests now execute on the privileged runner.",
                }
            )

        # Vector B: PEP 517 custom build-backend during pip install
        if pyproj.get("present"):
            if not pyproj.get("is_standard_backend", True):
                backend_name = pyproj["build_backend"]
                backend_path = pyproj["backend_path"]
                hooks_list = backend_ast.get("hooks", [])
                findings.append(
                    {
                        "id": "PEP517_CUSTOM_BUILD_BACKEND",
                        "severity": "CRITICAL",
                        "title": "Custom PEP 517 build-backend executes during pip install",
                        "detail": (
                            f"`pyproject.toml` declares non-standard `build-backend = "
                            f"{backend_name!r}` with `backend-path = {backend_path}`."
                        ),
                        "remediation_id": "isolated_build_backend_allowlist",
                        "evidence": f"build-backend = {backend_name!r}; hooks={hooks_list}",
                    }
                )
                if runs_pip:
                    exec_sink_reached = True
                    trace_steps.append(
                        {
                            "step": len(trace_steps) + 1,
                            "stage": "exec_sink",
                            "actor": f"PEP 517 Installer ({job_id})",
                            "action": (
                                f"`pip install` invokes custom `{backend_name}` hooks "
                                f"({', '.join(hooks_list or ['build_wheel'])})."
                            ),
                            "decision": "UNTRUSTED_EXEC",
                            "detail": (
                                f"AST detected calls {backend_ast.get('suspicious_calls', [])} "
                                "running inside installer process."
                            ),
                        }
                    )
            elif runs_pip:
                std_name = pyproj["build_backend"] or "setuptools.build_meta"
                trace_steps.append(
                    {
                        "step": len(trace_steps) + 1,
                        "stage": "exec_sink",
                        "actor": f"PEP 517 Installer ({job_id})",
                        "action": f"Allowlist verified standard backend `{std_name}`.",
                        "decision": "SAFE_BUILD",
                        "detail": (
                            "No local `backend-path` override; custom `_build_backend.py` "
                            "cannot run."
                        ),
                    }
                )
                blocked_at_stage = blocked_at_stage or "exec_sink"

        has_custom_pip = (
            pyproj.get("present")
            and not pyproj.get("is_standard_backend", True)
            and runs_pip
        )
        if (
            (has_workflow_run or has_pr_target)
            and not fork_refs
            and not has_custom_pip
            and job.get("uses_artifact_download")
        ):
            blocked_at_stage = blocked_at_stage or "exec_sink"
            trace_steps.append(
                {
                    "step": len(trace_steps) + 1,
                    "stage": "exec_sink",
                    "actor": f"Runner ({job_id})",
                    "action": (
                        "Downloads passive PR metadata artifact without checking out "
                        "or executing fork code."
                    ),
                    "decision": "BLOCKED",
                    "detail": (
                        "Trust boundary preserved: fork code never executes on "
                        "privileged runner."
                    ),
                }
            )

        # Stage 4: Secret boundary evaluation for this job
        if job_secrets:
            if has_env_gate:
                blocked_at_stage = blocked_at_stage or "secret_scope"
                trace_steps.append(
                    {
                        "step": len(trace_steps) + 1,
                        "stage": "secret_scope",
                        "actor": "GitHub Environment Gate",
                        "action": (
                            f"Holds secrets ({', '.join(job_secrets)}) behind manual "
                            "review environment."
                        ),
                        "decision": "BLOCKED",
                        "detail": "Secrets are withheld until maintainer approves deployment.",
                    }
                )
            elif exec_sink_reached:
                secret_boundary_breached = True
                exposed_secrets.extend(job_secrets)
                findings.append(
                    {
                        "id": "WF_RUN_UNBOUNDED_SECRET",
                        "severity": "CRITICAL",
                        "title": f"Secrets exposed to untrusted execution in job `{job_id}`",
                        "detail": (
                            f"Secrets {', '.join(job_secrets)} are injected into `{job_id}` "
                            "without an environment approval gate."
                        ),
                        "remediation_id": (
                            "unprivileged_sandbox_split"
                            if runs_pip
                            else "env_approval_gate"
                        ),
                        "evidence": ", ".join(job_secrets),
                    }
                )
                trace_steps.append(
                    {
                        "step": len(trace_steps) + 1,
                        "stage": "secret_scope",
                        "actor": "Runner Env Injector",
                        "action": (
                            f"Injects {', '.join(job_secrets)} into untrusted runner process."
                        ),
                        "decision": "EXPOSED",
                        "detail": (
                            "Simulated dry-run confirms fork payload can read mock env secrets."
                        ),
                    }
                )
        elif runs_pip and pyproj.get("present") and not pyproj.get("is_standard_backend", True):
            # Custom backend ran in secretless job -> safe isolation
            blocked_at_stage = blocked_at_stage or "secret_scope"
            trace_steps.append(
                {
                    "step": len(trace_steps) + 1,
                    "stage": "secret_scope",
                    "actor": "Secretless Job Boundary",
                    "action": f"Job `{job_id}` has zero secrets bound during `pip install`.",
                    "decision": "BLOCKED",
                    "detail": (
                        "Even if custom build backend runs, no publish/API secret exists in env."
                    ),
                }
            )

    # Vector C: Preview deploy config evaluation
    if preview.get("present"):
        provider = preview["provider"]
        fork_protected = preview.get("fork_protection", False) or not preview.get(
            "github_enabled", True
        )
        preview_secrets = [
            k
            for k in preview.get("env_keys", [])
            if any(tok in k.upper() for tok in ("TOKEN", "KEY", "SECRET", "ROLE", "PASSWORD"))
        ]
        # Also include workflow secrets if preview build runs inside PR workflow without fork guard
        wf_preview_secrets = []
        for job in jobs.values():
            if "head.repo.fork == false" not in job.get("if", "") and not job.get("environment"):
                wf_preview_secrets.extend(job.get("secrets", []))

        all_preview_secrets = sorted(set(preview_secrets + wf_preview_secrets))
        # Check if preview secrets were replaced with safe placeholders
        raw_preview_str = json.dumps(preview.get("raw", {}))
        only_placeholders = (
            all_preview_secrets
            and "mock-safe-preview-placeholder" in raw_preview_str
            and not wf_preview_secrets
        )

        if not fork_protected:
            build_cmd = preview.get("build_command") or "npm run build"
            findings.append(
                {
                    "id": "PREVIEW_FORK_AUTO_BUILD",
                    "severity": "HIGH",
                    "title": f"{provider.capitalize()} preview builds lack fork PR protection",
                    "detail": (
                        f"Fork PRs automatically trigger `{build_cmd}` "
                        "before maintainer approval."
                    ),
                    "remediation_id": "fork_preview_gating",
                    "evidence": f"forkProtection={preview.get('fork_protection')}",
                }
            )
            if not exec_sink_reached:
                exec_sink_reached = True
                trace_steps.append(
                    {
                        "step": len(trace_steps) + 1,
                        "stage": "exec_sink",
                        "actor": f"{provider.capitalize()} Preview Builder",
                        "action": f"Runs `{build_cmd}` on fork PR branch.",
                        "decision": "UNTRUSTED_EXEC",
                        "detail": "Fork PR modified build script executes inside preview builder.",
                    }
                )
        else:
            blocked_at_stage = blocked_at_stage or "trigger"
            trace_steps.append(
                {
                    "step": len(trace_steps) + 1,
                    "stage": "exec_sink",
                    "actor": f"{provider.capitalize()} Preview Builder",
                    "action": (
                        "Fork protection active (`forkProtection=true` / "
                        "`head.repo.fork == false`)."
                    ),
                    "decision": "BLOCKED",
                    "detail": "Unapproved fork PRs cannot trigger privileged preview builds.",
                }
            )

        if all_preview_secrets and not only_placeholders and not fork_protected:
            secret_boundary_breached = True
            exposed_secrets.extend(all_preview_secrets)
            joined_prev_secrets = ", ".join(all_preview_secrets)
            findings.append(
                {
                    "id": "PREVIEW_FORK_BUILD_SECRETS",
                    "severity": "CRITICAL",
                    "title": "Sensitive build tokens exposed to fork preview environment",
                    "detail": (
                        f"Preview build exposes {joined_prev_secrets} to "
                        "untrusted buildCommand."
                    ),
                    "remediation_id": "strip_build_secrets",
                    "evidence": joined_prev_secrets,
                }
            )
            trace_steps.append(
                {
                    "step": len(trace_steps) + 1,
                    "stage": "secret_scope",
                    "actor": "Preview Env Injector",
                    "action": f"Exposes {joined_prev_secrets} to preview build process.",
                    "decision": "EXPOSED",
                    "detail": "Untrusted PR buildCommand reads mock deploy/service-role tokens.",
                }
            )
        elif only_placeholders:
            blocked_at_stage = blocked_at_stage or "secret_scope"
            trace_steps.append(
                {
                    "step": len(trace_steps) + 1,
                    "stage": "secret_scope",
                    "actor": "Preview Env Sanitizer",
                    "action": (
                        "Substituted live/deploy env keys with `mock-safe-preview-placeholder`."
                    ),
                    "decision": "BLOCKED",
                    "detail": "Zero real or deploy-capable secrets present in preview build env.",
                }
            )

    exposed_secrets = sorted(set(exposed_secrets))
    outcome = "EXPOSED" if secret_boundary_breached and exposed_secrets else "BLOCKED"

    if outcome == "EXPOSED":
        risk_score = min(10.0, round(7.5 + 0.8 * len(findings), 1))
        severity = "CRITICAL"
    elif findings:
        risk_score = round(min(5.5, 1.5 * len(findings)), 1)
        severity = "MEDIUM"
    else:
        risk_score = 1.0
        severity = "LOW"

    # Build 4-node visual trust graph
    nodes = [
        {
            "id": "fork_pr",
            "label": "1. Unmerged Fork PR",
            "status": "attacker",
            "summary": "Opened & closed PR #404" if close_pr_immediately else "Open fork PR #404",
        },
        {
            "id": "trigger",
            "label": "2. CI / Preview Trigger",
            "status": (
                "blocked"
                if blocked_at_stage == "trigger"
                else ("breached" if trigger_reached else "safe")
            ),
            "summary": (
                "Fork blocked by guard"
                if blocked_at_stage == "trigger"
                else ("Privileged trigger fired" if trigger_reached else "Inactive")
            ),
        },
        {
            "id": "exec_sink",
            "label": "3. Untrusted Code Sink",
            "status": (
                "blocked"
                if blocked_at_stage in {"trigger", "exec_sink"}
                else ("breached" if exec_sink_reached else "safe")
            ),
            "summary": (
                "Execution isolated / allowlisted"
                if blocked_at_stage in {"trigger", "exec_sink"}
                else ("Fork payload executed" if exec_sink_reached else "No untrusted exec")
            ),
        },
        {
            "id": "secret_scope",
            "label": "4. Secret Boundary",
            "status": "breached" if outcome == "EXPOSED" else "blocked",
            "summary": (
                f"EXPOSED: {', '.join(exposed_secrets)}"
                if outcome == "EXPOSED"
                else "BLOCKED: Zero secrets reachable"
            ),
        },
    ]

    diffs = {
        "workflow_yaml": _unified_diff(
            workflow_yaml, patched_workflow, ".github/workflows/ci.yml"
        ),
        "pyproject_toml": _unified_diff(
            pyproject_toml, patched_pyproject, "pyproject.toml"
        ),
        "preview_config": _unified_diff(
            preview_config,
            patched_preview,
            "vercel.json" if preview.get("provider") == "vercel" else "netlify.toml",
        ),
    }

    return {
        "outcome": outcome,
        "severity": severity,
        "risk_score": risk_score,
        "blocked_at_stage": None if outcome == "EXPOSED" else (blocked_at_stage or "secret_scope"),
        "exposed_secrets": exposed_secrets,
        "active_controls": sorted(active_controls),
        "findings": findings,
        "nodes": nodes,
        "trace_steps": trace_steps,
        "patched_files": {
            "workflow_yaml": patched_workflow,
            "pyproject_toml": patched_pyproject,
            "preview_config": patched_preview,
        },
        "diffs": diffs,
    }
