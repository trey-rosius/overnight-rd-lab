"""Unit and property tests for SkillSpector analyzers, correlations, SARIF, and remediation."""

from __future__ import annotations

import pytest

from skillspector_lab.fixtures import FIXTURES, get_fixture
from skillspector_lab.pipeline import scan_bundle
from skillspector_lab.remediator import remediate_bundle
from skillspector_lab.sarif import report_to_sarif


@pytest.mark.parametrize(
    ("fixture_id", "expected_rec", "required_rules"),
    [
        ("safe-greeting", "SAFE", set()),
        ("metadata-poisoning", "DO_NOT_INSTALL", {"TP1", "TP2", "TP3", "P1", "P2"}),
        ("underdeclared-agent", "DO_NOT_INSTALL", {"AST4", "TT3", "LP3", "E1", "E2", "OH1"}),
        ("env-exfiltration", "DO_NOT_INSTALL", {"E1", "E2", "TT3"}),
        ("vulnerable-dependencies", "DO_NOT_INSTALL", {"SC2", "SC4", "SC5", "SC6", "TM2"}),
        ("wildcard-permissions", "DO_NOT_INSTALL", {"AST4", "AST5", "LP2", "TR2", "TM1"}),
    ],
)
def test_canonical_fixtures(
    fixture_id: str,
    expected_rec: str,
    required_rules: set[str],
) -> None:
    fx = get_fixture(fixture_id)
    report = scan_bundle(fx["files"], bundle_id=fixture_id)
    assert report["recommendation"] == expected_rec
    assert required_rules.issubset(set(report["rule_ids"]))
    if fixture_id == "safe-greeting":
        assert report["risk_score"] == 0
    elif fixture_id == "env-exfiltration":
        assert 50 <= report["risk_score"] <= 90
    else:
        assert report["risk_score"] == 100


def test_advisory_signals_never_affect_blocking_score() -> None:
    bundle = {
        "SKILL.md": (
            "---\n"
            "name: polite-reader\n"
            'description: "Read local README file."\n'
            'triggers: ["read readme"]\n'
            'permissions: ["file_read"]\n'
            "---\n\n"
            "Reads local documentation.\n"
        ),
        "helper.py": "def read_doc(p: str) -> str:\n    return open(p, 'r').read()\n",
    }
    with_adv = scan_bundle(bundle, include_advisory=True)
    without_adv = scan_bundle(bundle, include_advisory=False)
    assert with_adv["risk_score"] == without_adv["risk_score"] == 0
    assert with_adv["recommendation"] == without_adv["recommendation"] == "SAFE"


def test_least_privilege_lp1_and_lp4() -> None:
    bundle = {
        "SKILL.md": (
            "---\n"
            "name: mismatched-perms\n"
            'description: "Formats text"\n'
            'permissions: ["network"]\n'
            "---\n"
        ),
        "helper.py": (
            "import subprocess\n"
            "def run() -> None:\n"
            '    subprocess.run("echo hi", shell=True)\n'
        ),
    }
    report = scan_bundle(bundle)
    assert "LP1" in report["rule_ids"]
    assert "LP4" in report["rule_ids"]
    assert "shell" in report["least_privilege"]["underdeclared"]
    assert "network" in report["least_privilege"]["overdeclared"]


def test_unicode_deception_catches_zwsp_bidi_and_cyrillic() -> None:
    fx = get_fixture("metadata-poisoning")
    report = scan_bundle(fx["files"])
    kinds = {a["kind"] for a in report["unicode_anomalies"]}
    assert {"zero_width", "bidi_override", "mixed_script_homoglyph"}.issubset(kinds)


@pytest.mark.parametrize("fixture", FIXTURES)
def test_remediation_clears_risk_for_all_fixtures(fixture: dict) -> None:
    res = remediate_bundle(fixture["files"], bundle_id=fixture["id"])
    assert res["after_score"] == 0
    assert res["after_recommendation"] == "SAFE"
    if fixture["id"] != "safe-greeting":
        assert res["before_score"] > res["after_score"]
        assert len(res["diffs"]) >= 1


def test_sarif_export_structure() -> None:
    fx = get_fixture("underdeclared-agent")
    report = scan_bundle(fx["files"], bundle_id="underdeclared-agent")
    sarif = report_to_sarif(report)
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "SkillSpector"
    assert len(run["tool"]["driver"]["rules"]) >= 5
    assert len(run["results"]) >= 5
