"""Semver-only SBOM vs. AST/content-fingerprint scanner for CVE-2026-81735."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from .models import (
    ArtifactBundle,
    Finding,
    FingerprintCheckResult,
    LaunchProfile,
    SemverCheckResult,
)

WILDCARD_HOSTS = {"::", "0.0.0.0", "[::]"}
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}


def _parse_semver(version: str) -> tuple[int, int, int]:
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", version)
    if not match:
        return (0, 0, 0)
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def extract_default_bind_host(start_server_js: str) -> tuple[str, str]:
    """Inspect JS source for the fallback bind host expression."""
    patterns = (
        r"(?:const|let|var)\s+\w*host\w*\s*=\s*[^;\n]*(?:\|\||\?\?)\s*['\"]([^'\"]+)['\"]",
        r"\.listen\([^,\n]+,\s*[^;\n]*(?:\|\||\?\?)\s*['\"]([^'\"]+)['\"]",
        r"host\s*[:=]\s*['\"](::|0\.0\.0\.0|127\.0\.0\.1|localhost)['\"]",
    )
    for pattern in patterns:
        match = re.search(pattern, start_server_js, re.IGNORECASE)
        if match:
            return match.group(1), match.group(0).strip()
    return "unknown", "(no explicit bind host expression found)"


def scan_semver_only(bundle: ArtifactBundle) -> SemverCheckResult:
    """Simulate a naive SBOM scanner trusting `mcp-http-server >= 1.2.4` as patched."""
    declared = bundle.package_version
    try:
        pkg = json.loads(bundle.package_json)
        if isinstance(pkg, dict) and isinstance(pkg.get("version"), str):
            declared = pkg["version"]
    except json.JSONDecodeError:
        pass

    parsed = _parse_semver(declared)
    advisory_rule = "mcp-http-server >= 1.2.4 (assumes PR #1918 fix shipped in 1.2.4)"
    passes_semver = parsed >= (1, 2, 4)

    default_host, _ = extract_default_bind_host(bundle.start_server_js)
    has_auth = _has_auth_middleware(bundle.start_server_js, bundle.wrapper_js)
    actually_vulnerable = default_host in WILDCARD_HOSTS or not has_auth

    if passes_semver and actually_vulnerable:
        return SemverCheckResult(
            declared_version=declared,
            advisory_rule=advisory_rule,
            verdict="PASS",
            blind_spot=True,
            explanation=(
                f"FALSE GREEN: SBOM sees version '{declared}' >= 1.2.4 and clears the package, "
                f"missing that startServer.js still binds '{default_host}' and/or lacks auth "
                "because upstream commit c2ad42e3 never bumped the package version."
            ),
        )
    if passes_semver:
        return SemverCheckResult(
            declared_version=declared,
            advisory_rule=advisory_rule,
            verdict="PASS",
            blind_spot=False,
            explanation=f"Declared version '{declared}' meets >= 1.2.4 and artifact is hardened.",
        )
    return SemverCheckResult(
        declared_version=declared,
        advisory_rule=advisory_rule,
        verdict="FAIL",
        blind_spot=False,
        explanation=f"Declared version '{declared}' is below 1.2.4.",
    )


def _has_auth_middleware(start_server_js: str, wrapper_js: str) -> bool:
    if re.search(r"middlewares\s*:\s*\[\s*\]", wrapper_js):
        return False
    has_auth_fn = bool(
        re.search(
            r"(requireBearerAuth|authMiddleware|headers\.authorization|timingSafeEqual)",
            start_server_js,
        )
    )
    invokes_auth = bool(
        re.search(r"(authMiddleware\(|requireBearerAuth\(|authToken\s*:)", start_server_js)
        and (
            "authToken:" in wrapper_js
            or "authToken :" in wrapper_js
            or "requireBearerAuth" in wrapper_js
            or "authMiddleware(" in start_server_js
        )
    )
    return has_auth_fn and invokes_auth


def _has_origin_validation(start_server_js: str) -> bool:
    return bool(
        re.search(
            r"(validateOriginAndHost|headers\.origin|allowedOrigins)",
            start_server_js,
        )
    )


def _detect_dangerous_sink(wrapper_js: str) -> tuple[str | None, str]:
    patterns = (
        ("child_process.exec", r"child_process\.exec(?:Sync)?\([^)]*\)"),
        ("fs.writeFile/readFile", r"fs\.(?:readFile|writeFile)\([^)]*\)"),
    )
    for sink_name, pattern in patterns:
        match = re.search(pattern, wrapper_js)
        if match:
            return sink_name, match.group(0)
    return None, ""


def scan_content_fingerprint(
    bundle: ArtifactBundle,
    launch_profile: LaunchProfile,
) -> FingerprintCheckResult:
    """Inspect JS source artifacts + runtime CLI flags without trusting semver alone."""
    default_host, host_excerpt = extract_default_bind_host(bundle.start_server_js)

    if launch_profile.transport == "stdio":
        effective_host = "stdio (no TCP listener)"
    elif launch_profile.host_flag:
        effective_host = launch_profile.host_flag
    else:
        effective_host = default_host

    exposes_all = (
        launch_profile.transport != "stdio" and effective_host in WILDCARD_HOSTS
    )
    has_auth_code = _has_auth_middleware(bundle.start_server_js, bundle.wrapper_js)
    has_auth = has_auth_code and launch_profile.auth_token_env_set
    has_origin = _has_origin_validation(bundle.start_server_js) or bool(
        launch_profile.origin_allowlist
    )
    sink_name, sink_excerpt = _detect_dangerous_sink(bundle.wrapper_js)

    semver_parsed = _parse_semver(bundle.package_version)
    version_drift = semver_parsed == (1, 2, 4) and default_host in WILDCARD_HOSTS

    findings: list[Finding] = []

    if version_drift:
        findings.append(
            Finding(
                code="VERSION_DRIFT_UNBUMPED",
                severity="HIGH",
                title="Unbumped 1.2.4 Supply-Chain Drift Detected",
                detail=(
                    "package.json declares 1.2.4, matching commit c2ad42e3's version string, "
                    "but SHA-256 content inspection proves dist/startServer.js still ships "
                    f"default bind host '{default_host}'."
                ),
                line_excerpt=host_excerpt,
                cwe="CWE-1104",
            )
        )

    if exposes_all:
        if launch_profile.host_flag in WILDCARD_HOSTS:
            detail = (
                f"Launch flag `--host {launch_profile.host_flag}` overrides source defaults "
                f"and binds all network interfaces on port {launch_profile.port}."
            )
            excerpt = (
                f"--transport {launch_profile.transport} "
                f"--port {launch_profile.port} --host {launch_profile.host_flag}"
            )
        else:
            detail = (
                f"Launched with `--port {launch_profile.port}` and no `--host`; "
                f"startServer.js falls back to '{default_host}', exposing MCP over LAN/WAN."
            )
            excerpt = host_excerpt
        findings.append(
            Finding(
                code="BIND_WILDCARD_INTERFACE",
                severity="CRITICAL",
                title="Unrestricted Wildcard Interface Binding",
                detail=detail,
                line_excerpt=excerpt,
                cwe="CWE-1327",
            )
        )

    if launch_profile.transport != "stdio" and not has_auth:
        findings.append(
            Finding(
                code="MISSING_AUTH_MIDDLEWARE",
                severity="CRITICAL" if exposes_all else "HIGH",
                title="Missing Mandatory MCP HTTP Authentication Middleware",
                detail=(
                    "MCP HTTP/SSE endpoints accept unauthenticated JSON-RPC `tools/call` "
                    "requests (auth middleware omitted or LAB_BEARER_TOKEN unset)."
                ),
                line_excerpt=(
                    "middlewares: []"
                    if "middlewares: []" in bundle.wrapper_js
                    else "LAB_BEARER_TOKEN unset"
                ),
                cwe="CWE-306",
            )
        )

    if launch_profile.transport != "stdio" and not has_origin:
        findings.append(
            Finding(
                code="MISSING_ORIGIN_VALIDATION",
                severity="MEDIUM",
                title="Missing Origin / Host Header Validation (DNS Rebinding Risk)",
                detail=(
                    "Even when bound to 127.0.0.1, browser tabs can target localhost MCP "
                    "endpoints unless Origin and Host headers are strictly allowlisted."
                ),
                line_excerpt="No validateOriginAndHost / allowedOrigins check found",
                cwe="CWE-346",
            )
        )

    if sink_name and not has_auth:
        findings.append(
            Finding(
                code="UNAUTHENTICATED_DANGEROUS_SINK",
                severity="CRITICAL" if sink_name == "child_process.exec" else "HIGH",
                title=f"Unauthenticated Dangerous Tool Sink (`{sink_name}`)",
                detail=(
                    f"{bundle.wrapper_package} forwards MCP tool calls directly into "
                    f"{sink_name} without authentication or an allowlist."
                ),
                line_excerpt=sink_excerpt,
                cwe="CWE-78" if "exec" in sink_name else "CWE-22",
            )
        )

    if launch_profile.transport == "stdio" or (
        not exposes_all and has_auth and has_origin
    ):
        posture = "HARDENED"
        cvss = 0.0
    elif exposes_all and sink_name == "child_process.exec" and not has_auth:
        posture = "CRITICAL_EXPOSED"
        cvss = 10.0
    elif exposes_all and not has_auth:
        posture = "CRITICAL_EXPOSED"
        cvss = 9.1
    elif not has_auth:
        posture = "HIGH_LOCAL_UNAUTH"
        cvss = 7.8
    elif not has_origin:
        posture = "MEDIUM_REBINDING_RISK"
        cvss = 5.4
    else:
        posture = "HARDENED"
        cvss = 0.0

    bundle_digest = sha256_text(
        bundle.package_json + "\n---\n" + bundle.start_server_js + "\n---\n" + bundle.wrapper_js
    )

    return FingerprintCheckResult(
        sha256_start_server=sha256_text(bundle.start_server_js),
        sha256_bundle=bundle_digest,
        default_bind_host=default_host,
        effective_bind_host=effective_host,
        exposes_all_interfaces=exposes_all,
        has_auth_middleware=has_auth,
        has_origin_validation=has_origin,
        dangerous_sink_detected=sink_name,
        version_drift_detected=version_drift,
        posture=posture,
        cvss_score=cvss,
        findings=tuple(findings),
    )


def inspect_bundle(bundle: ArtifactBundle, launch_profile: LaunchProfile) -> dict[str, Any]:
    """Run both naive semver and content-fingerprint scans for side-by-side comparison."""
    semver = scan_semver_only(bundle)
    fingerprint = scan_content_fingerprint(bundle, launch_profile)
    return {
        "semver_check": semver.to_dict(),
        "fingerprint_check": fingerprint.to_dict(),
    }
