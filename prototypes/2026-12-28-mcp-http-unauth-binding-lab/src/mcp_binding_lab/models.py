"""Data models for MCP HTTP binding inspection and offline attack/hardening simulation."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class ArtifactBundle:
    """Synthetic offline representation of an installed MCP HTTP server package bundle."""

    bundle_id: str
    package_name: str
    package_version: str
    wrapper_package: str
    wrapper_version: str
    source_origin: str
    start_server_js: str
    wrapper_js: str
    package_json: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class LaunchProfile:
    """CLI launch flags and runtime transport configuration for the MCP server."""

    transport: str  # "streamable-http" | "sse" | "stdio"
    port: int | None
    host_flag: str | None
    auth_token_env_set: bool
    origin_allowlist: tuple[str, ...] = ()
    command_allowlist: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["origin_allowlist"] = list(self.origin_allowlist)
        data["command_allowlist"] = list(self.command_allowlist)
        return data


@dataclass(frozen=True)
class Finding:
    """Single security or supply-chain drift finding detected in code/config."""

    code: str
    severity: str  # "CRITICAL" | "HIGH" | "MEDIUM" | "INFO"
    title: str
    detail: str
    line_excerpt: str
    cwe: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SemverCheckResult:
    """Result from a naive version-only SBOM/advisory check."""

    declared_version: str
    advisory_rule: str
    verdict: str  # "PASS" | "FAIL"
    blind_spot: bool
    explanation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class FingerprintCheckResult:
    """Result from AST/source-fingerprint + launch-profile inspection."""

    sha256_start_server: str
    sha256_bundle: str
    default_bind_host: str
    effective_bind_host: str
    exposes_all_interfaces: bool
    has_auth_middleware: bool
    has_origin_validation: bool
    dangerous_sink_detected: str | None
    version_drift_detected: bool
    posture: str  # "CRITICAL_EXPOSED" | "HIGH_LOCAL_UNAUTH" | "MEDIUM_REBINDING_RISK" | "HARDENED"
    cvss_score: float
    findings: tuple[Finding, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["findings"] = [f.to_dict() for f in self.findings]
        return data


@dataclass(frozen=True)
class SimulatedRequest:
    """Simulated incoming MCP HTTP/SSE or stdio request (never touches live network)."""

    label: str
    source_ip: str
    host_header: str
    origin_header: str | None
    transport: str  # "streamable-http" | "sse" | "stdio"
    endpoint: str
    authorization: str | None
    jsonrpc_method: str
    tool_name: str
    tool_args: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class TraceGate:
    """One deterministic enforcement gate evaluated during MCP request simulation."""

    gate_id: str
    gate_name: str
    outcome: str  # "PASS" | "BYPASSED" | "BLOCKED"
    reason: str
    evidence: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SimulationResult:
    """Outcome of replaying a simulated MCP request against a bundle & launch profile."""

    mode: str  # "vulnerable" | "hardened"
    http_status: int
    status_label: str  # "EXPLOITED_SIMULATED" | "ALLOWED_SAFE" | "BLOCKED"
    reachable: bool
    authenticated: bool
    origin_allowed: bool
    sink_triggered: bool
    simulated_output: str
    gates: tuple[TraceGate, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["gates"] = [g.to_dict() for g in self.gates]
        return data


@dataclass(frozen=True)
class Scenario:
    """Pre-built break-and-fix scenario demonstrating CVE-2026-81735 mechanics."""

    scenario_id: str
    title: str
    subtitle: str
    category_tag: str
    bundle: ArtifactBundle
    launch_profile: LaunchProfile
    default_request: SimulatedRequest
    key_lesson: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "title": self.title,
            "subtitle": self.subtitle,
            "category_tag": self.category_tag,
            "bundle": self.bundle.to_dict(),
            "launch_profile": self.launch_profile.to_dict(),
            "default_request": self.default_request.to_dict(),
            "key_lesson": self.key_lesson,
        }
