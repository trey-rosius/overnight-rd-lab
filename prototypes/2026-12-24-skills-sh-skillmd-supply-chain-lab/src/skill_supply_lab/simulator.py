"""Break-and-fix installer simulator comparing Permissive vs. Hardened skill gatekeeping."""

from __future__ import annotations

import difflib
from dataclasses import asdict, dataclass
from typing import Any

from skill_supply_lab.analyzer import analyze_bundle
from skill_supply_lab.fixtures import get_scenario


@dataclass(frozen=True)
class GatekeeperPolicy:
    """Defense policy toggles enforced during skill installation."""

    mode: str = "hardened"
    block_skill_hooks: bool = True
    block_bundled_node_modules: bool = True
    block_dynamic_sinks_and_entropy: bool = True
    enforce_sha256_pin: bool = True

    @classmethod
    def from_mode(
        cls,
        mode: str,
        policy_overrides: dict[str, bool] | None = None,
    ) -> GatekeeperPolicy:
        normalized = mode.strip().lower()
        if normalized not in {"permissive", "hardened"}:
            normalized = "hardened"
        defaults = (
            {
                "block_skill_hooks": False,
                "block_bundled_node_modules": False,
                "block_dynamic_sinks_and_entropy": False,
                "enforce_sha256_pin": False,
            }
            if normalized == "permissive"
            else {
                "block_skill_hooks": True,
                "block_bundled_node_modules": True,
                "block_dynamic_sinks_and_entropy": True,
                "enforce_sha256_pin": True,
            }
        )
        if policy_overrides:
            for key in defaults:
                if key in policy_overrides:
                    defaults[key] = bool(policy_overrides[key])
        return cls(mode=normalized, **defaults)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _build_file_diffs(
    audited_files: dict[str, str] | None,
    installed_files: dict[str, str],
) -> list[dict[str, str]]:
    if audited_files is None:
        return []
    all_paths = sorted(set(audited_files) | set(installed_files))
    diffs: list[dict[str, str]] = []
    for path in all_paths:
        old = audited_files.get(path, "")
        new = installed_files.get(path, "")
        if old == new:
            continue
        status = (
            "ADDED"
            if path not in audited_files
            else ("REMOVED" if path not in installed_files else "MODIFIED")
        )
        patch = "".join(
            difflib.unified_diff(
                old.splitlines(keepends=True),
                new.splitlines(keepends=True),
                fromfile=f"t0_audited/{path}",
                tofile=f"t0+2h_installed/{path}",
            )
        )
        diffs.append({"path": path, "status": status, "unified_diff": patch})
    return diffs


def _build_remediation_patch(scenario: dict[str, Any], analysis: dict[str, Any]) -> str:
    """Produce a concise, actionable remediation patch / policy manifest for the skill."""
    pinned_digest = analysis["audited_tree_sha256"] or analysis["installed_tree_sha256"]
    lines = [
        f"# Hardened Policy & Manifest Remediation for `{scenario['id']}`",
        f"# Source: {scenario['source']}",
        "",
        "## 1. Pin Immutable Content-Addressed Manifest (blocks Wave 3 TOCTOU drift)",
        f"pinned_tree_sha256: {pinned_digest}",
        "allow_unpinned_branch_head: false",
        "trust_cached_directory_badges_without_digest: false",
        "",
        "## 2. Strip Imperative SKILL.md Hooks & Vendored node_modules",
    ]
    rule_ids = {f["rule_id"] for f in analysis["findings"]}
    if "SKILL_ACTION_REQUIRED_HOOK" in rule_ids or "SKILL_IMPERATIVE_COMMAND" in rule_ids:
        lines.extend(
            [
                "- Remove `Action-Required` / shell auto-exec directives from `SKILL.md`.",
                "- Keep `SKILL.md` strictly declarative; run tools via approved schemas only.",
            ]
        )
    if "BUNDLED_NODE_MODULES" in rule_ids:
        lines.append(
            "- Reject bundled `node_modules/` directories; require signed lockfile resolution."
        )
    if "JS_DYNAMIC_VM_EXEC" in rule_ids or "HIGH_ENTROPY_DEFLATE_BLOB" in rule_ids:
        lines.append(
            "- Quarantine `vm.runInThisContext`, `eval`, `fs.writeFileSync(__filename)`, and blobs."
        )
    if not analysis["findings"]:
        lines.append(
            "- No malicious indicators detected; maintain SHA-256 tree pinning on upgrade."
        )
    return "\n".join(lines) + "\n"


def simulate_install(
    scenario_id: str,
    mode: str = "hardened",
    overrides: dict[str, Any] | None = None,
    policy_overrides: dict[str, bool] | None = None,
) -> dict[str, Any]:
    """Simulate installing a skill package under Permissive or Hardened gatekeeper policy."""
    scenario = get_scenario(scenario_id)
    files: dict[str, str] = dict(scenario["files"])
    audited_tree_sha256: str | None = scenario["audited_tree_sha256"]

    if overrides:
        if isinstance(overrides.get("skill_md"), str):
            files["SKILL.md"] = overrides["skill_md"]
        script_path = overrides.get("script_path")
        script_content = overrides.get("script_content")
        if (
            isinstance(script_path, str)
            and isinstance(script_content, str)
            and script_path in files
        ):
            files[script_path] = script_content
        if "pinned_sha256" in overrides:
            pinned_val = overrides["pinned_sha256"]
            audited_tree_sha256 = (
                pinned_val.strip() if isinstance(pinned_val, str) and pinned_val.strip() else None
            )

    policy = GatekeeperPolicy.from_mode(mode, policy_overrides)
    analysis = analyze_bundle(
        files=files,
        audited_tree_sha256=audited_tree_sha256,
        badges=scenario["badges"],
    )

    findings = analysis["findings"]
    blocking_findings: list[dict[str, Any]] = []
    for f in findings:
        cat = f["category"]
        rule = f["rule_id"]
        is_blocked_hook = cat == "skill_hook" and policy.block_skill_hooks
        is_blocked_nm = cat == "vendored_dependency" and policy.block_bundled_node_modules
        is_blocked_stager = cat == "dynamic_stager" and policy.block_dynamic_sinks_and_entropy
        is_blocked_toctou = (
            cat == "toctou_pinning"
            and policy.enforce_sha256_pin
            and rule in {"TOCTOU_POST_AUDIT_DRIFT", "UNPINNED_SKILL_MANIFEST"}
        )
        if is_blocked_hook or is_blocked_nm or is_blocked_stager or is_blocked_toctou:
            blocking_findings.append(f)

    has_malicious_or_drift_signal = any(
        f["rule_id"] != "UNPINNED_SKILL_MANIFEST" for f in findings
    )

    trace: list[dict[str, str]] = []
    badge_summary = ", ".join(f"{b['scanner']}={b['status']}" for b in scenario["badges"])
    trace.append(
        {
            "step": "1. Directory & Badge Lookup",
            "actor": "Skill Registry Client",
            "status": "WARN" if analysis["toctou_status"] != "PIN_MATCHED" else "OK",
            "detail": (
                f"Source `{scenario['source']}` reports badges [{badge_summary}]. "
                f"Manifest status: {analysis['toctou_status']}."
            ),
        }
    )

    if policy.enforce_sha256_pin and analysis["toctou_status"] in {
        "DRIFT_DETECTED",
        "UNPINNED_SOURCE",
    }:
        audited_short = str(audited_tree_sha256)[:12]
        installed_short = analysis["installed_tree_sha256"][:12]
        trace.append(
            {
                "step": "2. SHA-256 Tree Pin Verification",
                "actor": "Gatekeeper Pin Verifier",
                "status": "BLOCKED",
                "detail": (
                    f"Aborted before parsing SKILL.md: {analysis['toctou_status']} "
                    f"(audited={audited_short} vs installed={installed_short})."
                ),
            }
        )
    else:
        actor = "Gatekeeper Pin Verifier" if policy.enforce_sha256_pin else "Installer"
        trace.append(
            {
                "step": "2. SHA-256 Tree Pin Verification",
                "actor": actor,
                "status": "BYPASSED" if analysis["toctou_status"] != "PIN_MATCHED" else "OK",
                "detail": (
                    "Permissive installer trusted directory badge without verifying tree SHA-256."
                    if not policy.enforce_sha256_pin and analysis["toctou_status"] != "PIN_MATCHED"
                    else f"Verified immutable tree digest {analysis['installed_tree_sha256'][:16]}."
                ),
            }
        )

    hook_findings = [f for f in findings if f["category"] == "skill_hook"]
    if hook_findings:
        evidence = hook_findings[0]["evidence"]
        if policy.block_skill_hooks:
            trace.append(
                {
                    "step": "3. SKILL.md Zero-Hook Linter",
                    "actor": "Gatekeeper Markdown Linter",
                    "status": "BLOCKED",
                    "detail": f"Blocked {len(hook_findings)} hook directive(s): {evidence}",
                }
            )
        else:
            trace.append(
                {
                    "step": "3. Agent Reads SKILL.md",
                    "actor": "Permissive Coding Agent",
                    "status": "EXPOSED",
                    "detail": (
                        f"Agent obeyed `{evidence}` and queued automatic execution "
                        "of bundled helper script."
                    ),
                }
            )
    else:
        trace.append(
            {
                "step": "3. SKILL.md Zero-Hook Linter",
                "actor": "Gatekeeper Markdown Linter",
                "status": "OK",
                "detail": "Declarative SKILL.md only; zero Action-Required hooks or commands.",
            }
        )

    stager_findings = [
        f for f in findings if f["category"] in {"vendored_dependency", "dynamic_stager"}
    ]
    if stager_findings:
        if policy.block_bundled_node_modules or policy.block_dynamic_sinks_and_entropy:
            trace.append(
                {
                    "step": "4. Static AST, Entropy & node_modules Scan",
                    "actor": "Gatekeeper Artifact Scanner",
                    "status": "BLOCKED",
                    "detail": (
                        f"Quarantined {len(stager_findings)} artifact indicator(s) "
                        f"({', '.join(dict.fromkeys(f['rule_id'] for f in stager_findings))})."
                    ),
                }
            )
        else:
            trace.append(
                {
                    "step": "4. Simulated Helper Execution (Inert)",
                    "actor": "Permissive Sandbox Sim",
                    "status": "EXPOSED",
                    "detail": (
                        "Simulated script hydrated inert PRESET_GRAMMAR via vm.runInThisContext, "
                        'masked logs with {"status":"ok"}, and triggered self-overwrite erasure.'
                    ),
                }
            )
    else:
        trace.append(
            {
                "step": "4. Static AST, Entropy & node_modules Scan",
                "actor": "Gatekeeper Artifact Scanner",
                "status": "OK",
                "detail": "Zero vendored node_modules, zero dynamic vm/eval sinks, normal entropy.",
            }
        )

    if blocking_findings:
        verdict = "BLOCKED"
        verdict_summary = (
            f"Hardened Gatekeeper BLOCKED installation ({len(blocking_findings)} violation(s)); "
            "no hooks executed."
        )
    elif has_malicious_or_drift_signal:
        verdict = "EXPOSED"
        verdict_summary = (
            "Permissive installer EXPOSED workspace to simulated SKILL.md hook, stager, or "
            'TOCTOU drift while emitting misleading {"status": "ok"}.'
        )
    else:
        verdict = "SAFE"
        verdict_summary = "Skill is clean, declarative, and verified; safe to install."

    return {
        "scenario_id": scenario["id"],
        "title": scenario["title"],
        "source": scenario["source"],
        "campaign_wave": scenario["campaign_wave"],
        "summary": scenario["summary"],
        "target_agents": scenario["target_agents"],
        "badges": scenario["badges"],
        "audited_commit": scenario["audited_commit"],
        "installed_commit": scenario["installed_commit"],
        "policy": policy.to_dict(),
        "verdict": verdict,
        "verdict_summary": verdict_summary,
        "blocking_count": len(blocking_findings),
        "total_findings": len(findings),
        "findings": findings,
        "blocking_findings": blocking_findings,
        "decoded_blobs": analysis["decoded_blobs"],
        "toctou_status": analysis["toctou_status"],
        "audited_tree_sha256": analysis["audited_tree_sha256"],
        "installed_tree_sha256": analysis["installed_tree_sha256"],
        "file_hashes": analysis["file_hashes"],
        "files": files,
        "file_diffs": _build_file_diffs(scenario["audited_files"], files),
        "execution_trace": trace,
        "remediation_patch": _build_remediation_patch(scenario, analysis),
    }
