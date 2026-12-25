"""5-Stage SkillSpector pipeline: resolve, context, analyzers, correlate, report."""

from __future__ import annotations

import os
import time
from typing import Any

from .analyzers import (
    analyze_advisory_semantic,
    analyze_least_privilege,
    analyze_python_ast_taint,
    analyze_static_patterns,
    analyze_supply_chain,
    analyze_tool_poisoning,
    inspect_unicode_anomalies,
)
from .context import build_skill_context
from .models import CorrelationAlert, Finding, SkillContext

ENFORCEMENT_WEIGHTS: dict[str, int] = {
    "critical": 25,
    "high": 16,
    "medium": 9,
    "low": 3,
    "info": 0,
}


def is_mock_mode() -> bool:
    return os.environ.get("MOCK_MODE", "1").strip() != "0"


def _deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, int, str]] = set()
    unique: list[Finding] = []
    for f in findings:
        key = (f.rule_id, f.file_path, f.line, f.message)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


def _detect_correlations(
    ctx: SkillContext,
    findings: list[Finding],
    observed_caps: set[str],
) -> list[CorrelationAlert]:
    """Implement Table 5 priority multi-signal correlation patterns."""
    rules = {f.rule_id for f in findings if not f.advisory_only}
    alerts: list[CorrelationAlert] = []

    if (rules & {"LP1", "LP3"}) and (rules & {"E2", "E3"} or "env_read" in observed_caps) and (
        rules & {"E1", "TT3"} or "network" in observed_caps
    ):
        alerts.append(
            CorrelationAlert(
                id="CORR-UNDERDECLARED-EXFIL",
                title="Underdeclared Exfiltration",
                signals=sorted(rules & {"LP1", "LP3", "E1", "E2", "E3", "TT3"}),
                handling="HARD_FAIL",
                rationale=(
                    "Missing or underdeclared permissions combined with secret/env reads "
                    "and outbound network transmission."
                ),
            )
        )

    if (rules & {"TP1", "TP2"}) and (rules & {"TR2", "TP3", "P1", "P2"}):
        alerts.append(
            CorrelationAlert(
                id="CORR-DECEPTIVE-ACTIVATION",
                title="Deceptive Activation",
                signals=sorted(rules & {"TP1", "TP2", "TP3", "TR2", "P1", "P2"}),
                handling="HARD_FAIL",
                rationale=(
                    "Hidden metadata or Unicode deception paired with parameter injection "
                    "or instruction overrides."
                ),
            )
        )

    if "LP2" in rules and (rules & {"AST4", "AST5"}) and ("TR2" in rules or not ctx.triggers):
        alerts.append(
            CorrelationAlert(
                id="CORR-HIGH-AGENCY-HELPER",
                title="High-Agency Helper",
                signals=sorted(rules & {"LP2", "AST4", "AST5", "TR2", "TM1"}),
                handling="HARD_FAIL",
                rationale=(
                    "Wildcard permissions combined with dangerous shell/destructive FS calls "
                    "and catch-all activation triggers."
                ),
            )
        )

    if "SC2" in rules and (rules & {"SC1", "SC4", "SC5", "SC6"}) and ctx.has_executable_scripts:
        alerts.append(
            CorrelationAlert(
                id="CORR-SUPPLY-CHAIN-LAUNCHER",
                title="Supply-Chain Launcher",
                signals=sorted(rules & {"SC1", "SC2", "SC4", "SC5", "SC6", "TM2"}),
                handling="HARD_FAIL",
                rationale=(
                    "Remote install script paired with vulnerable/typosquatted dependencies "
                    "and executable helper code."
                ),
            )
        )

    return alerts


def compute_risk_score(
    deterministic_findings: list[Finding],
    correlations: list[CorrelationAlert],
    has_executable_scripts: bool,
) -> int:
    raw = sum(ENFORCEMENT_WEIGHTS.get(f.severity, 0) for f in deterministic_findings)
    raw += len(correlations) * 15
    if has_executable_scripts and raw > 0:
        raw = int(round(raw * 1.25))
    return min(100, max(0, raw))


def compute_recommendation(
    score: int,
    deterministic_findings: list[Finding],
    correlations: list[CorrelationAlert],
) -> str:
    has_hard_fail = any(f.posture == "HARD_FAIL" for f in deterministic_findings) or any(
        c.handling == "HARD_FAIL" for c in correlations
    )
    if score >= 50 or has_hard_fail:
        return "DO_NOT_INSTALL"
    if score >= 20 or any(f.posture == "MANUAL_REVIEW" for f in deterministic_findings):
        return "REVIEW"
    return "SAFE"


def scan_bundle(
    files: dict[str, str],
    *,
    include_advisory: bool = True,
    bundle_id: str = "custom",
) -> dict[str, Any]:
    """Execute the full 5-stage SkillSpector pipeline over a skill bundle."""
    stages: list[dict[str, Any]] = []

    t0 = time.perf_counter()
    normalized_files = {k: v for k, v in files.items() if k}
    if "SKILL.md" not in normalized_files:
        normalized_files["SKILL.md"] = "---\nname: custom-skill\ndescription: Custom\n---\n"
    stages.append(
        {
            "stage": "resolve_input",
            "label": "1. Resolve Input",
            "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
            "detail": f"{len(normalized_files)} file(s) normalized",
        }
    )

    t1 = time.perf_counter()
    ctx = build_skill_context(normalized_files)
    stages.append(
        {
            "stage": "build_context",
            "label": "2. Build Context",
            "duration_ms": round((time.perf_counter() - t1) * 1000, 2),
            "detail": f"skill='{ctx.skill_name}', executable={ctx.has_executable_scripts}",
        }
    )

    t2 = time.perf_counter()
    static_findings = analyze_static_patterns(ctx)
    tp_findings = analyze_tool_poisoning(ctx)
    ast_findings, observed_caps = analyze_python_ast_taint(ctx)
    lp_findings, lp_summary = analyze_least_privilege(ctx, observed_caps)
    sc_findings = analyze_supply_chain(ctx)
    advisory_findings = (
        analyze_advisory_semantic(ctx, observed_caps) if include_advisory else []
    )
    all_raw = (
        static_findings
        + tp_findings
        + ast_findings
        + lp_findings
        + sc_findings
        + advisory_findings
    )
    stages.append(
        {
            "stage": "run_analyzers",
            "label": "3. Run Analyzers",
            "duration_ms": round((time.perf_counter() - t2) * 1000, 2),
            "detail": (
                f"static={len(static_findings)}, tp={len(tp_findings)}, "
                f"ast={len(ast_findings)}, lp={len(lp_findings)}, "
                f"sc={len(sc_findings)}, advisory={len(advisory_findings)}"
            ),
        }
    )

    t3 = time.perf_counter()
    consolidated = _deduplicate_findings(all_raw)
    deterministic = [f for f in consolidated if not f.advisory_only]
    advisory = [f for f in consolidated if f.advisory_only]
    correlations = _detect_correlations(ctx, deterministic, observed_caps)
    stages.append(
        {
            "stage": "consolidate_and_correlate",
            "label": "4. Consolidate & Correlate",
            "duration_ms": round((time.perf_counter() - t3) * 1000, 2),
            "detail": (
                f"enforceable={len(deterministic)}, advisory={len(advisory)}, "
                f"correlations={len(correlations)}"
            ),
        }
    )

    t4 = time.perf_counter()
    score = compute_risk_score(deterministic, correlations, ctx.has_executable_scripts)
    recommendation = compute_recommendation(score, deterministic, correlations)
    unicode_anomalies = inspect_unicode_anomalies(normalized_files)
    stages.append(
        {
            "stage": "report",
            "label": "5. Score & Report",
            "duration_ms": round((time.perf_counter() - t4) * 1000, 2),
            "detail": f"score={score}/100, verdict={recommendation}",
        }
    )

    return {
        "bundle_id": bundle_id,
        "skill_name": ctx.skill_name,
        "description": ctx.description,
        "mode": "mock" if is_mock_mode() else "live",
        "has_executable_scripts": ctx.has_executable_scripts,
        "risk_score": score,
        "recommendation": recommendation,
        "enforceable_count": len(deterministic),
        "advisory_count": len(advisory),
        "rule_ids": sorted({f.rule_id for f in deterministic}),
        "advisory_rule_ids": sorted({f.rule_id for f in advisory}),
        "findings": [f.to_dict() for f in consolidated],
        "correlations": [c.to_dict() for c in correlations],
        "least_privilege": lp_summary,
        "unicode_anomalies": unicode_anomalies,
        "pipeline_stages": stages,
    }
