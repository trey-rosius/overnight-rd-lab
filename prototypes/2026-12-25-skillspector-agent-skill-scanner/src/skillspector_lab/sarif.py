"""OASIS SARIF 2.1.0 serializer for SkillSpector scan reports."""

from __future__ import annotations

from typing import Any

from .models import RULE_CATALOG

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

SEVERITY_TO_SARIF_LEVEL: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def report_to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """Convert a scan_bundle() report dict into OASIS SARIF 2.1.0 JSON."""
    findings = report.get("findings", [])
    used_rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in findings:
        rule_id = str(finding["rule_id"])
        if rule_id not in used_rules:
            meta = RULE_CATALOG.get(rule_id, {})
            used_rules[rule_id] = {
                "id": rule_id,
                "name": meta.get("name", rule_id),
                "shortDescription": {"text": meta.get("description", finding["message"])},
                "properties": {
                    "category": finding.get("category", "general"),
                    "posture": finding.get("posture", "MANUAL_REVIEW"),
                    "framework_tags": finding.get("framework_tags", []),
                },
            }

        results.append(
            {
                "ruleId": rule_id,
                "level": SEVERITY_TO_SARIF_LEVEL.get(str(finding["severity"]), "warning"),
                "message": {"text": f"{finding['message']} Remediation: {finding['remediation']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(finding["file_path"])},
                            "region": {"startLine": max(1, int(finding.get("line", 1)))},
                        }
                    }
                ],
                "properties": {
                    "analyzer": finding.get("analyzer"),
                    "posture": finding.get("posture"),
                    "advisory_only": bool(finding.get("advisory_only", False)),
                    "framework_tags": finding.get("framework_tags", []),
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SkillSpector",
                        "version": "0.1.0",
                        "informationUri": "https://arxiv.org/html/2612.38115",
                        "rules": list(used_rules.values()),
                    }
                },
                "properties": {
                    "skill_name": report.get("skill_name"),
                    "risk_score": report.get("risk_score"),
                    "recommendation": report.get("recommendation"),
                    "mode": report.get("mode"),
                },
                "results": results,
            }
        ],
    }
