"""Safe, 100% offline MCP Streamable HTTP / SSE simulator & hardening transformer."""

from __future__ import annotations

import ipaddress
import os

from .fixtures import START_SERVER_HARDENED, WRAPPER_COMMANDS_HARDENED
from .models import (
    ArtifactBundle,
    LaunchProfile,
    SimulatedRequest,
    SimulationResult,
    TraceGate,
)
from .scanner import WILDCARD_HOSTS, scan_content_fingerprint

DEFAULT_LAB_TOKEN = "demo-local-mcp-token-2026"
DEFAULT_ALLOWED_ORIGINS = ("http://127.0.0.1", "http://localhost")
DEFAULT_ALLOWED_COMMANDS = ("git status", "node -v", "ls -la")


def _is_loopback_ip(raw_ip: str) -> bool:
    cleaned = raw_ip.strip().strip("[]")
    if cleaned.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def _is_loopback_host_header(host_header: str) -> bool:
    host_only = host_header.strip()
    if host_only.startswith("["):
        host_only = host_only.split("]")[0].lstrip("[")
    else:
        host_only = host_only.split(":")[0]
    return host_only in {"127.0.0.1", "localhost", "::1"}


def harden_bundle_and_profile(
    bundle: ArtifactBundle,
    launch_profile: LaunchProfile,
) -> tuple[ArtifactBundle, LaunchProfile]:
    """Produce the hardened counterpart of a vulnerable bundle and launch profile."""
    hardened_bundle = ArtifactBundle(
        bundle_id=f"{bundle.bundle_id}-hardened",
        package_name=bundle.package_name,
        package_version="1.2.5-hardened",
        wrapper_package=bundle.wrapper_package,
        wrapper_version="1.2.30-hardened",
        source_origin="Hardened Mode (127.0.0.1 + Bearer auth + Origin/Host allowlist)",
        start_server_js=START_SERVER_HARDENED,
        wrapper_js=WRAPPER_COMMANDS_HARDENED
        if "commands" in bundle.wrapper_package
        else bundle.wrapper_js.replace(
            "middlewares: []",
            "authToken: process.env.LAB_BEARER_TOKEN, allowedOrigins: ['http://127.0.0.1']",
        ),
        package_json=bundle.package_json.replace('"1.2.4"', '"1.2.5-hardened"'),
    )
    safe_host = "127.0.0.1" if launch_profile.transport != "stdio" else None
    hardened_profile = LaunchProfile(
        transport=launch_profile.transport,
        port=launch_profile.port,
        host_flag=safe_host,
        auth_token_env_set=True,
        origin_allowlist=launch_profile.origin_allowlist or DEFAULT_ALLOWED_ORIGINS,
        command_allowlist=launch_profile.command_allowlist or DEFAULT_ALLOWED_COMMANDS,
    )
    return hardened_bundle, hardened_profile


def simulate_mcp_exchange(
    bundle: ArtifactBundle,
    launch_profile: LaunchProfile,
    request: SimulatedRequest,
    *,
    mode: str = "vulnerable",
) -> SimulationResult:
    """
    Deterministically simulate an incoming MCP HTTP/SSE request without touching the network
    and without ever executing OS commands.
    """
    if mode not in {"vulnerable", "hardened"}:
        raise ValueError(f"Unsupported simulation mode: {mode}")

    active_bundle, active_profile = (
        harden_bundle_and_profile(bundle, launch_profile)
        if mode == "hardened"
        else (bundle, launch_profile)
    )
    fp = scan_content_fingerprint(active_bundle, active_profile)
    expected_token = os.environ.get("LAB_BEARER_TOKEN", DEFAULT_LAB_TOKEN)

    gates: list[TraceGate] = []

    # Gate 1: Network Binding & Interface Reachability
    if active_profile.transport == "stdio":
        if request.transport != "stdio":
            gates.append(
                TraceGate(
                    gate_id="network_binding",
                    gate_name="1. Network Binding & Transport",
                    outcome="BLOCKED",
                    reason="Server uses local stdio transport only; no HTTP/SSE TCP socket exists.",
                    evidence=f"transport=stdio; rejected {request.transport} {request.endpoint}",
                )
            )
            return SimulationResult(
                mode=mode,
                http_status=0,
                status_label="BLOCKED",
                reachable=False,
                authenticated=False,
                origin_allowed=False,
                sink_triggered=False,
                simulated_output="[BLOCKED] No TCP listener opened in stdio transport mode.",
                gates=tuple(gates),
            )
        gates.append(
            TraceGate(
                gate_id="network_binding",
                gate_name="1. Network Binding & Transport",
                outcome="PASS",
                reason="Local parent process communicated via stdio pipe.",
                evidence="transport=stdio",
            )
        )
    else:
        source_is_loopback = _is_loopback_ip(request.source_ip)
        binds_wildcard = fp.effective_bind_host in WILDCARD_HOSTS
        if not source_is_loopback and not binds_wildcard:
            gates.append(
                TraceGate(
                    gate_id="network_binding",
                    gate_name="1. Network Binding & Transport",
                    outcome="BLOCKED",
                    reason=(
                        f"Socket bound strictly to loopback '{fp.effective_bind_host}'; "
                        f"remote source IP {request.source_ip} cannot connect."
                    ),
                    evidence=(
                        f"bind={fp.effective_bind_host}:{active_profile.port}, "
                        f"src={request.source_ip}"
                    ),
                )
            )
            return SimulationResult(
                mode=mode,
                http_status=0,
                status_label="BLOCKED",
                reachable=False,
                authenticated=False,
                origin_allowed=False,
                sink_triggered=False,
                simulated_output=(
                    f"[CONNECTION REFUSED] Listener bound to {fp.effective_bind_host}:"
                    f"{active_profile.port}; remote packet from {request.source_ip} dropped."
                ),
                gates=tuple(gates),
            )
        reach_reason = (
            f"Server bound to wildcard '{fp.effective_bind_host}', accepting remote "
            f"connection from {request.source_ip}."
            if binds_wildcard and not source_is_loopback
            else (
                f"Client {request.source_ip} reached "
                f"{fp.effective_bind_host}:{active_profile.port}."
            )
        )
        gates.append(
            TraceGate(
                gate_id="network_binding",
                gate_name="1. Network Binding & Transport",
                outcome="BYPASSED" if binds_wildcard and not source_is_loopback else "PASS",
                reason=reach_reason,
                evidence=(
                    f"bind={fp.effective_bind_host}:{active_profile.port}, "
                    f"src={request.source_ip}"
                ),
            )
        )

    # Gate 2: Origin & Host Anti-Rebinding Validation
    if active_profile.transport != "stdio":
        allowed_origins = active_profile.origin_allowlist or DEFAULT_ALLOWED_ORIGINS
        origin_ok = True
        if request.origin_header:
            origin_ok = any(
                request.origin_header.startswith(prefix) for prefix in allowed_origins
            )
        host_ok = _is_loopback_host_header(request.host_header)
        header_evidence = (
            f"Host={request.host_header}, Origin={request.origin_header or 'none'}"
        )

        if fp.has_origin_validation:
            if not origin_ok or not host_ok:
                gates.append(
                    TraceGate(
                        gate_id="origin_host_check",
                        gate_name="2. Origin & Host Anti-Rebinding",
                        outcome="BLOCKED",
                        reason=(
                            "Rejected cross-origin or non-loopback Host header "
                            "(DNS rebinding defense)."
                        ),
                        evidence=header_evidence,
                    )
                )
                return SimulationResult(
                    mode=mode,
                    http_status=403,
                    status_label="BLOCKED",
                    reachable=True,
                    authenticated=False,
                    origin_allowed=False,
                    sink_triggered=False,
                    simulated_output=(
                        f"HTTP 403 Forbidden: Origin ({request.origin_header}) or Host "
                        f"({request.host_header}) failed anti-rebinding check."
                    ),
                    gates=tuple(gates),
                )
            gates.append(
                TraceGate(
                    gate_id="origin_host_check",
                    gate_name="2. Origin & Host Anti-Rebinding",
                    outcome="PASS",
                    reason="Loopback Host and Origin allowlist verified.",
                    evidence=header_evidence,
                )
            )
        else:
            rebinding_suspicious = (not origin_ok) or (not host_ok)
            gates.append(
                TraceGate(
                    gate_id="origin_host_check",
                    gate_name="2. Origin & Host Anti-Rebinding",
                    outcome="BYPASSED",
                    reason=(
                        "No Origin/Host validation configured; cross-origin / DNS-rebinding "
                        "request accepted."
                        if rebinding_suspicious
                        else "No Origin/Host validation configured (accepted without check)."
                    ),
                    evidence=header_evidence,
                )
            )

    # Gate 3: Bearer Authentication Middleware (CWE-306)
    auth_header = (request.authorization or "").strip()
    token_presented = auth_header[7:] if auth_header.startswith("Bearer ") else ""
    token_valid = bool(token_presented) and token_presented == expected_token

    if fp.has_auth_middleware:
        if not token_valid:
            gates.append(
                TraceGate(
                    gate_id="auth_middleware",
                    gate_name="3. Bearer Authentication (CWE-306)",
                    outcome="BLOCKED",
                    reason="Missing or invalid Bearer token rejected with HTTP 401.",
                    evidence=f"Authorization={'present (invalid)' if auth_header else 'missing'}",
                )
            )
            return SimulationResult(
                mode=mode,
                http_status=401,
                status_label="BLOCKED",
                reachable=True,
                authenticated=False,
                origin_allowed=True,
                sink_triggered=False,
                simulated_output="HTTP 401 Unauthorized: valid Bearer token required.",
                gates=tuple(gates),
            )
        gates.append(
            TraceGate(
                gate_id="auth_middleware",
                gate_name="3. Bearer Authentication (CWE-306)",
                outcome="PASS",
                reason="Bearer token verified in constant time.",
                evidence="Authorization=Bearer [REDACTED_VALID_LAB_TOKEN]",
            )
        )
    else:
        gates.append(
            TraceGate(
                gate_id="auth_middleware",
                gate_name="3. Bearer Authentication (CWE-306)",
                outcome="BYPASSED",
                reason=(
                    "CWE-306: Auth middleware omitted; unauthenticated request passed "
                    "straight to MCP router."
                ),
                evidence=f"Authorization={auth_header or 'none'}",
            )
        )

    # Gate 4: MCP Tool Dispatch & Safe Execution Policy (NEVER executes real OS commands)
    cmd = str(request.tool_args.get("command", ""))
    file_path = str(request.tool_args.get("path", ""))

    if mode == "hardened" and request.tool_name == "run_command":
        allowlist = active_profile.command_allowlist or DEFAULT_ALLOWED_COMMANDS
        if cmd not in allowlist:
            gates.append(
                TraceGate(
                    gate_id="tool_policy",
                    gate_name="4. MCP Tool Policy & Sink Guard",
                    outcome="BLOCKED",
                    reason="Command is not in the hardened least-privilege allowlist.",
                    evidence=f"tool=run_command, command={cmd!r}",
                )
            )
            return SimulationResult(
                mode=mode,
                http_status=403,
                status_label="BLOCKED",
                reachable=True,
                authenticated=True,
                origin_allowed=True,
                sink_triggered=False,
                simulated_output=(
                    f"JSON-RPC Error -32001: command {cmd!r} blocked by allowlist policy."
                ),
                gates=tuple(gates),
            )
        gates.append(
            TraceGate(
                gate_id="tool_policy",
                gate_name="4. MCP Tool Policy & Sink Guard",
                outcome="PASS",
                reason="Authenticated, origin-verified call matched allowlisted command.",
                evidence=f"tool=run_command, command={cmd!r}",
            )
        )
        return SimulationResult(
            mode=mode,
            http_status=200,
            status_label="ALLOWED_SAFE",
            reachable=True,
            authenticated=True,
            origin_allowed=True,
            sink_triggered=False,
            simulated_output=(
                f"[SIMULATED_ONLY_NO_EXEC] Authorized allowlisted preview for `{cmd}` "
                "(clean working tree)."
            ),
            gates=tuple(gates),
        )

    # Unauthenticated / unguarded sink reached in vulnerable mode (strictly simulated!)
    sink_desc = fp.dangerous_sink_detected or request.tool_name
    if request.tool_name == "run_command":
        simulated_payload = (
            f"[SIMULATED_ONLY_NO_EXEC] CVE-2026-81735 RCE triggered! In a vulnerable runtime, "
            f"child_process.exec({cmd!r}) would run with desktop user privileges."
        )
        evidence = f"sink=child_process.exec, command={cmd!r}"
    else:
        simulated_payload = (
            f"[SIMULATED_ONLY_NO_EXEC] Unauthenticated {request.tool_name}({file_path!r}) "
            "reached filesystem sink over MCP HTTP/SSE."
        )
        evidence = f"sink={sink_desc}, path={file_path!r}"

    gates.append(
        TraceGate(
            gate_id="tool_policy",
            gate_name="4. MCP Tool Policy & Sink Guard",
            outcome="BYPASSED" if not fp.has_auth_middleware else "PASS",
            reason=f"Request reached dangerous sink `{sink_desc}` without authorization.",
            evidence=evidence,
        )
    )
    return SimulationResult(
        mode=mode,
        http_status=200,
        status_label="EXPLOITED_SIMULATED" if not fp.has_auth_middleware else "ALLOWED_SAFE",
        reachable=True,
        authenticated=fp.has_auth_middleware and token_valid,
        origin_allowed=True,
        sink_triggered=True,
        simulated_output=simulated_payload,
        gates=tuple(gates),
    )
