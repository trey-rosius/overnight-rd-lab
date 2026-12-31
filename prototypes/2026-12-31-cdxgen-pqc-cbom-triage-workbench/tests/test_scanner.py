"""Unit tests for the CycloneDX 1.7 CBOM Call-Path & PQC Triage Scanner."""

from __future__ import annotations

from pathlib import Path

import pytest

from cbom_triage.fixtures import BASELINE_REPO_FILES, PATCHED_REPO_FILES
from cbom_triage.scanner import (
    DAYS_TO_P256_DISTRUST,
    build_remediation_preview,
    scan_directory,
    scan_files,
)


def test_baseline_scan_traces_entry_points_and_classifies_config_vs_code() -> None:
    report = scan_files(BASELINE_REPO_FILES, policy_mode="strict")

    assert report.days_to_p256_distrust == 74
    assert DAYS_TO_P256_DISTRUST == 74
    assert report.summary["total_assets"] == 8
    assert report.summary["config_flip_count"] == 4
    assert report.summary["code_refactor_count"] == 3
    assert report.summary["quantum_safe_count"] == 1
    assert report.summary["p256_distrust_risk_count"] == 4
    assert report.readiness_score == 12.5

    by_id = {f.finding_id: f for f in report.findings}
    assert by_id["py-payments-py-encrypt_pan_legacy"].remediation_kind == "CODE_REFACTOR"
    assert by_id["py-payments-py-encrypt_pan_legacy"].call_path == [
        "POST /api/v1/payments/tokenize",
        "tokenize_card_handler",
        "encrypt_pan_legacy",
        "RSA-2048 + PKCS1v15 + SHA1",
    ]
    assert by_id["py-payments-py-build_kex_profile"].remediation_kind == "CONFIG_FLIP"
    assert by_id["go-auth-go-issueAccessToken"].remediation_kind == "CODE_REFACTOR"
    assert by_id["js-webhook-js-signWebhookPayload"].remediation_kind == "SAFE"
    assert by_id["k8s-tls-p256-ca"].p256_distrust_risk is True


def test_internal_package_policy_strict_vs_permissive() -> None:
    strict_report = scan_files(BASELINE_REPO_FILES, policy_mode="strict")
    assert strict_report.summary["internal_packages_total"] == 4
    assert strict_report.summary["internal_packages_blocked"] == 4
    assert strict_report.summary["internal_packages_leaked"] == 0

    lib_names = [
        c["name"]
        for c in strict_report.cyclonedx_cbom["components"]
        if c["type"] == "library"
    ]
    assert "<redacted-internal-package>" in lib_names
    assert "@acme-corp/internal-kms-sdk" not in lib_names

    perm_report = scan_files(BASELINE_REPO_FILES, policy_mode="permissive")
    assert perm_report.summary["internal_packages_blocked"] == 0
    assert perm_report.summary["internal_packages_leaked"] == 4


def test_cyclonedx_1_7_cbom_structure_and_dependencies() -> None:
    report = scan_files(BASELINE_REPO_FILES, policy_mode="strict")
    cbom = report.cyclonedx_cbom

    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.7"
    assert cbom["serialNumber"].startswith("urn:uuid:")
    crypto_assets = [c for c in cbom["components"] if c["type"] == "cryptographic-asset"]
    assert len(crypto_assets) == 8
    assert all("cryptoProperties" in c for c in crypto_assets)
    assert any(
        dep["ref"].startswith("route:POST /api/v1/payments/tokenize")
        for dep in cbom["dependencies"]
    )


def test_remediation_preview_config_only_and_full_rescan() -> None:
    cfg_only = build_remediation_preview(scope="config_only", policy_mode="strict")
    assert cfg_only["before"]["readiness_score"] == 12.5
    assert cfg_only["after"]["readiness_score"] > cfg_only["before"]["readiness_score"]
    # JS hardcoded P-256 remains when scope is config_only
    assert cfg_only["after"]["summary"]["p256_distrust_risk_count"] == 1
    assert len(cfg_only["diffs"]) == 3

    full = build_remediation_preview(scope="all", policy_mode="strict")
    assert full["after"]["readiness_score"] == 100.0
    assert full["after"]["summary"]["vulnerable_count"] == 0
    assert full["after"]["summary"]["p256_distrust_risk_count"] == 0
    assert len(full["diffs"]) == 6


def test_patched_repo_and_disk_scan(tmp_path: Path) -> None:
    for rel_path, content in PATCHED_REPO_FILES.items():
        dest = tmp_path / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")

    disk_report = scan_directory(tmp_path, policy_mode="strict")
    assert disk_report.scan_mode == "local-disk"
    assert disk_report.readiness_score == 100.0
    assert disk_report.summary["p256_distrust_risk_count"] == 0


def test_invalid_policy_raises() -> None:
    with pytest.raises(ValueError, match="Unsupported policy_mode"):
        scan_files(BASELINE_REPO_FILES, policy_mode="unknown")
