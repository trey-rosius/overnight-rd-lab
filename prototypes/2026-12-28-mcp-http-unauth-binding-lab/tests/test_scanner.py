"""Unit tests for semver-only vs. content-fingerprint scanning."""

from mcp_binding_lab.fixtures import BUNDLES, get_scenario
from mcp_binding_lab.models import LaunchProfile
from mcp_binding_lab.scanner import scan_content_fingerprint, scan_semver_only


def test_unbumped_124_semver_blind_spot_vs_fingerprint() -> None:
    sc = get_scenario("unbumped_124_npm_rce")
    semver = scan_semver_only(sc.bundle)
    fp = scan_content_fingerprint(sc.bundle, sc.launch_profile)

    assert semver.declared_version == "1.2.4"
    assert semver.verdict == "PASS"
    assert semver.blind_spot is True

    assert fp.default_bind_host == "::"
    assert fp.effective_bind_host == "::"
    assert fp.exposes_all_interfaces is True
    assert fp.version_drift_detected is True
    assert fp.posture == "CRITICAL_EXPOSED"
    assert fp.cvss_score == 10.0
    codes = {f.code for f in fp.findings}
    assert {
        "VERSION_DRIFT_UNBUMPED",
        "BIND_WILDCARD_INTERFACE",
        "MISSING_AUTH_MIDDLEWARE",
        "UNAUTHENTICATED_DANGEROUS_SINK",
    }.issubset(codes)


def test_identical_version_124_distinguished_by_sha256() -> None:
    npm_bundle = BUNDLES["npm-1.2.4-wildcard"]
    git_bundle = BUNDLES["git-c2ad42e3-1.2.4"]
    profile = LaunchProfile(
        transport="streamable-http",
        port=8089,
        host_flag=None,
        auth_token_env_set=False,
    )

    assert npm_bundle.package_version == git_bundle.package_version == "1.2.4"
    npm_fp = scan_content_fingerprint(npm_bundle, profile)
    git_fp = scan_content_fingerprint(git_bundle, profile)

    assert npm_fp.sha256_start_server != git_fp.sha256_start_server
    assert npm_fp.default_bind_host == "::"
    assert git_fp.default_bind_host == "127.0.0.1"
    assert git_fp.version_drift_detected is False
    assert git_fp.posture == "HIGH_LOCAL_UNAUTH"


def test_explicit_host_0000_reexposes_patched_source() -> None:
    sc = get_scenario("explicit_host_override_0000")
    fp = scan_content_fingerprint(sc.bundle, sc.launch_profile)

    assert fp.default_bind_host == "127.0.0.1"
    assert fp.effective_bind_host == "0.0.0.0"
    assert fp.exposes_all_interfaces is True
    assert fp.posture == "CRITICAL_EXPOSED"
    assert fp.cvss_score == 10.0


def test_stdio_transport_eliminates_http_exposure() -> None:
    npm_bundle = BUNDLES["npm-1.2.4-wildcard"]
    stdio_profile = LaunchProfile(
        transport="stdio",
        port=None,
        host_flag=None,
        auth_token_env_set=False,
    )
    fp = scan_content_fingerprint(npm_bundle, stdio_profile)

    assert fp.exposes_all_interfaces is False
    assert fp.posture == "HARDENED"
    assert fp.cvss_score == 0.0
