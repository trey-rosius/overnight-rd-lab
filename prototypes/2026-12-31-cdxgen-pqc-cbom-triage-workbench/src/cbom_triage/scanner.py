"""CycloneDX 1.7 CBOM Entry-Point Call-Path Scanner & PQC Triage Engine."""

from __future__ import annotations

import ast
import datetime as dt
import difflib
import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .fixtures import BASELINE_REPO_FILES, PATCHED_REPO_FILES

SCAN_REFERENCE_DATE = dt.date(2026, 12, 31)
P256_DISTRUST_DATE = dt.date(2027, 3, 15)
DAYS_TO_P256_DISTRUST = (P256_DISTRUST_DATE - SCAN_REFERENCE_DATE).days

INTERNAL_PACKAGE_PATTERNS = (
    re.compile(r"^@acme-corp/"),
    re.compile(r"^acme-internal-"),
    re.compile(r"^internal-"),
)

ALGO_CATALOG: dict[str, dict[str, Any]] = {
    "RSA-2048": {
        "oid": "1.2.840.113549.1.1.1",
        "primitive": "pke",
        "classical_bits": 112,
        "nist_quantum_level": 0,
        "quantum_safe": False,
        "severity": "CRITICAL",
        "p256_distrust": False,
        "recommendation": "Replace hardcoded RSA-2048/PKCS1v15/SHA1 with ML-KEM-768 + AES-256-GCM.",
    },
    "RS256": {
        "oid": "1.2.840.113549.1.1.11",
        "primitive": "signature",
        "classical_bits": 112,
        "nist_quantum_level": 0,
        "quantum_safe": False,
        "severity": "CRITICAL",
        "p256_distrust": False,
        "recommendation": "Migrate JWT signing from RS256 to ML-DSA-44 (FIPS 204).",
    },
    "P-256/ECDHE-RSA": {
        "oid": "1.2.840.10045.3.1.7",
        "primitive": "key-agree",
        "classical_bits": 128,
        "nist_quantum_level": 0,
        "quantum_safe": False,
        "severity": "CRITICAL",
        "p256_distrust": True,
        "recommendation": (
            "Enforce TLS 1.3 and switch curve policy to X25519MLKEM768:X25519 "
            "(eliminates P-256 & HNDL risk)."
        ),
    },
    "ECDSA-P256-CA": {
        "oid": "1.2.840.10045.4.3.2",
        "primitive": "signature",
        "classical_bits": 128,
        "nist_quantum_level": 0,
        "quantum_safe": False,
        "severity": "CRITICAL",
        "p256_distrust": True,
        "recommendation": (
            "Re-issue ingress TLS Secret from a P-384 / hybrid CA before the "
            "March 15, 2027 P-256 CA distrust cutoff."
        ),
    },
    "X25519-ONLY": {
        "oid": "1.3.101.110",
        "primitive": "key-agree",
        "classical_bits": 128,
        "nist_quantum_level": 0,
        "quantum_safe": False,
        "severity": "HIGH",
        "p256_distrust": False,
        "recommendation": "Flip TLS_KEM_GROUP config to X25519MLKEM768 hybrid KEM.",
    },
    "P-256-TLS": {
        "oid": "1.2.840.10045.3.1.7",
        "primitive": "key-agree",
        "classical_bits": 128,
        "nist_quantum_level": 0,
        "quantum_safe": False,
        "severity": "HIGH",
        "p256_distrust": True,
        "recommendation": "Upgrade Node.js TLS context to minVersion TLSv1.3 and X25519MLKEM768.",
    },
    "ML-KEM-768": {
        "oid": "2.16.840.1.101.3.4.4.2",
        "primitive": "kem",
        "classical_bits": 192,
        "nist_quantum_level": 3,
        "quantum_safe": True,
        "severity": "LOW",
        "p256_distrust": False,
        "recommendation": "Quantum-safe FIPS 203 ML-KEM-768 active.",
    },
    "X25519MLKEM768": {
        "oid": "1.3.6.1.5.5.7.6.34",
        "primitive": "key-agree",
        "classical_bits": 128,
        "nist_quantum_level": 3,
        "quantum_safe": True,
        "severity": "LOW",
        "p256_distrust": False,
        "recommendation": "Hybrid post-quantum key exchange (X25519MLKEM768) active.",
    },
    "ML-DSA-44": {
        "oid": "2.16.840.1.101.3.4.3.17",
        "primitive": "signature",
        "classical_bits": 128,
        "nist_quantum_level": 2,
        "quantum_safe": True,
        "severity": "LOW",
        "p256_distrust": False,
        "recommendation": "Quantum-safe FIPS 204 ML-DSA-44 signature active.",
    },
    "ECDSA-P384-HYBRID": {
        "oid": "1.2.840.10045.4.3.3",
        "primitive": "signature",
        "classical_bits": 192,
        "nist_quantum_level": 2,
        "quantum_safe": True,
        "severity": "LOW",
        "p256_distrust": False,
        "recommendation": "P-256 CA chain replaced with P-384 + X25519MLKEM768 hybrid policy.",
    },
    "HMAC-SHA256": {
        "oid": "1.2.840.113549.2.9",
        "primitive": "mac",
        "classical_bits": 256,
        "nist_quantum_level": 1,
        "quantum_safe": True,
        "severity": "LOW",
        "p256_distrust": False,
        "recommendation": "Symmetric MAC meets baseline post-quantum security margin.",
    },
}


@dataclass
class CryptoFinding:
    """Single cryptographic asset + entry-point call-path triage item."""

    finding_id: str
    service: str
    language: str
    file_path: str
    line: int
    entry_point: str
    exposure: str
    call_path: list[str]
    algorithm: str
    config_source: str
    remediation_kind: str  # CONFIG_FLIP | CODE_REFACTOR | SAFE
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW
    quantum_safe: bool
    p256_distrust_risk: bool
    recommendation: str
    evidence_snippet: str
    oid: str
    primitive: str
    classical_bits: int
    nist_quantum_level: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PackagePolicyEvent:
    """Result of evaluating a dependency against --internal-package-policy."""

    package_name: str
    version_spec: str
    manifest_path: str
    ecosystem: str
    is_internal: bool
    policy_mode: str
    registry_egress: str
    leak_risk: bool
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanReport:
    """Complete CBOM triage report produced by scanning a repository."""

    scan_mode: str
    workspace_state: str
    policy_mode: str
    days_to_p256_distrust: int
    readiness_score: float
    summary: dict[str, int]
    findings: list[CryptoFinding] = field(default_factory=list)
    package_events: list[PackagePolicyEvent] = field(default_factory=list)
    cyclonedx_cbom: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_mode": self.scan_mode,
            "workspace_state": self.workspace_state,
            "policy_mode": self.policy_mode,
            "days_to_p256_distrust": self.days_to_p256_distrust,
            "readiness_score": self.readiness_score,
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
            "package_events": [p.to_dict() for p in self.package_events],
            "cyclonedx_cbom": self.cyclonedx_cbom,
        }


def _make_finding(
    *,
    finding_id: str,
    service: str,
    language: str,
    file_path: str,
    line: int,
    entry_point: str,
    exposure: str,
    call_path: list[str],
    algo_key: str,
    config_source: str,
    remediation_kind: str,
    evidence_snippet: str,
) -> CryptoFinding:
    meta = ALGO_CATALOG[algo_key]
    effective_kind = "SAFE" if meta["quantum_safe"] else remediation_kind
    return CryptoFinding(
        finding_id=finding_id,
        service=service,
        language=language,
        file_path=file_path,
        line=line,
        entry_point=entry_point,
        exposure=exposure,
        call_path=call_path,
        algorithm=algo_key,
        config_source=config_source,
        remediation_kind=effective_kind,
        severity=meta["severity"],
        quantum_safe=meta["quantum_safe"],
        p256_distrust_risk=meta["p256_distrust"],
        recommendation=meta["recommendation"],
        evidence_snippet=evidence_snippet.strip(),
        oid=meta["oid"],
        primitive=meta["primitive"],
        classical_bits=meta["classical_bits"],
        nist_quantum_level=meta["nist_quantum_level"],
    )


def _line_snippet(content: str, line_no: int) -> str:
    lines = content.splitlines()
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1].strip()
    return ""


def _scan_python(path: str, content: str) -> list[CryptoFinding]:
    """Use Python AST to trace HTTP route decorators through helper calls to crypto calls."""
    findings: list[CryptoFinding] = []
    try:
        tree = ast.parse(content, filename=path)
    except SyntaxError:
        return findings

    functions: dict[str, ast.FunctionDef] = {}
    routes: list[tuple[str, str, int]] = []  # (route_label, handler_name, line)

    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            functions[node.name] = node
            for dec in node.decorator_list:
                if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                    method = dec.func.attr.upper()
                    if method in {"GET", "POST", "PUT", "DELETE", "PATCH"} and dec.args:
                        arg0 = dec.args[0]
                        if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                            routes.append((f"{method} {arg0.value}", node.name, node.lineno))

    def _collect_calls(fn_node: ast.FunctionDef) -> list[str]:
        called: list[str] = []
        for sub in ast.walk(fn_node):
            if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name):
                called.append(sub.func.id)
        return called

    def _extract_literals(fn_node: ast.FunctionDef) -> tuple[list[str], int, bool]:
        strings: list[str] = []
        env_driven = False
        first_line = fn_node.lineno
        for sub in ast.walk(fn_node):
            if (
                isinstance(sub, ast.Call)
                and isinstance(sub.func, ast.Attribute)
                and sub.func.attr in {"getenv", "get"}
            ):
                env_driven = True
            if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                strings.append(sub.value)
        return strings, first_line, env_driven

    service = Path(path).parts[1] if len(Path(path).parts) > 1 else "python-service"

    for route_label, handler_name, _route_line in routes:
        handler_node = functions.get(handler_name)
        if not handler_node:
            continue

        # Breadth-first 1-hop helper trace from route handler
        targets = [handler_name] + [c for c in _collect_calls(handler_node) if c in functions]
        for helper_name in targets[1:] if len(targets) > 1 else targets:
            fn_node = functions[helper_name]
            lits, lineno, env_driven = _extract_literals(fn_node)
            joined = " ".join(lits)
            call_path = (
                [route_label, handler_name, helper_name]
                if helper_name != handler_name
                else [route_label, handler_name]
            )

            if "RSA-2048" in joined or "PKCS1v15" in joined or "SHA1" in joined:
                findings.append(
                    _make_finding(
                        finding_id=f"py-{service}-{helper_name}",
                        service=service,
                        language="Python",
                        file_path=path,
                        line=lineno,
                        entry_point=route_label,
                        exposure="internet-facing",
                        call_path=[*call_path, "RSA-2048 + PKCS1v15 + SHA1"],
                        algo_key="RSA-2048",
                        config_source="Hardcoded string literals in AST",
                        remediation_kind="CODE_REFACTOR",
                        evidence_snippet=_line_snippet(content, lineno + 2),
                    )
                )
            elif "ML-KEM-768" in joined:
                findings.append(
                    _make_finding(
                        finding_id=f"py-{service}-{helper_name}",
                        service=service,
                        language="Python",
                        file_path=path,
                        line=lineno,
                        entry_point=route_label,
                        exposure="internet-facing",
                        call_path=[*call_path, "ML-KEM-768 + AES-256-GCM"],
                        algo_key="ML-KEM-768",
                        config_source="FIPS 203 ML-KEM-768 code binding",
                        remediation_kind="SAFE",
                        evidence_snippet=_line_snippet(content, lineno + 2),
                    )
                )
            elif "X25519MLKEM768" in joined:
                findings.append(
                    _make_finding(
                        finding_id=f"py-{service}-{helper_name}",
                        service=service,
                        language="Python",
                        file_path=path,
                        line=lineno,
                        entry_point=route_label,
                        exposure="internet-facing",
                        call_path=[*call_path, "os.getenv(TLS_KEM_GROUP) -> X25519MLKEM768"],
                        algo_key="X25519MLKEM768",
                        config_source="env:TLS_KEM_GROUP",
                        remediation_kind="SAFE",
                        evidence_snippet=_line_snippet(content, lineno + 2),
                    )
                )
            elif env_driven and "X25519" in joined:
                findings.append(
                    _make_finding(
                        finding_id=f"py-{service}-{helper_name}",
                        service=service,
                        language="Python",
                        file_path=path,
                        line=lineno,
                        entry_point=route_label,
                        exposure="internet-facing",
                        call_path=[*call_path, "os.getenv(TLS_KEM_GROUP, X25519)"],
                        algo_key="X25519-ONLY",
                        config_source="env:TLS_KEM_GROUP (fallback X25519)",
                        remediation_kind="CONFIG_FLIP",
                        evidence_snippet=_line_snippet(content, lineno + 2),
                    )
                )

    return findings


def _scan_go(path: str, content: str) -> list[CryptoFinding]:
    """Trace Go http.HandleFunc entry routes to helper functions and JWT primitives."""
    findings: list[CryptoFinding] = []
    service = Path(path).parts[1] if len(Path(path).parts) > 1 else "go-service"

    route_matches = re.findall(r'http\.HandleFunc\("([^"]+)",\s*([A-Za-z0-9_]+)\)', content)
    func_blocks = re.finditer(r"func\s+([A-Za-z0-9_]+)\([^)]*\)[^{]*\{([\s\S]*?)^\}", content, re.M)
    bodies: dict[str, tuple[str, int]] = {}
    for m in func_blocks:
        start_line = content[: m.start()].count("\n") + 1
        bodies[m.group(1)] = (m.group(2), start_line)

    for route, handler_name in route_matches:
        entry_point = f"GET/POST {route}"
        handler_body, handler_line = bodies.get(handler_name, ("", 1))
        called = re.findall(r"\b([a-z][A-Za-z0-9_]+)\(", handler_body)
        targets = [c for c in called if c in bodies] or [handler_name]
        for helper in targets:
            body, start_line = bodies.get(helper, (handler_body, handler_line))
            call_path = (
                [entry_point, handler_name, helper]
                if helper != handler_name
                else [entry_point, handler_name]
            )
            if "SigningMethodRS256" in body:
                line_offset = body.splitlines().index(
                    next(ln for ln in body.splitlines() if "SigningMethodRS256" in ln)
                )
                exact_line = start_line + line_offset
                findings.append(
                    _make_finding(
                        finding_id=f"go-{service}-{helper}",
                        service=service,
                        language="Go",
                        file_path=path,
                        line=exact_line,
                        entry_point=entry_point,
                        exposure="internet-facing",
                        call_path=[*call_path, "jwt.SigningMethodRS256"],
                        algo_key="RS256",
                        config_source="Hardcoded Go JWT signing method",
                        remediation_kind="CODE_REFACTOR",
                        evidence_snippet=_line_snippet(content, exact_line),
                    )
                )
            elif "SigningMethodMLDSA44" in body:
                line_offset = body.splitlines().index(
                    next(ln for ln in body.splitlines() if "SigningMethodMLDSA44" in ln)
                )
                exact_line = start_line + line_offset
                findings.append(
                    _make_finding(
                        finding_id=f"go-{service}-{helper}",
                        service=service,
                        language="Go",
                        file_path=path,
                        line=exact_line,
                        entry_point=entry_point,
                        exposure="internet-facing",
                        call_path=[*call_path, "jwt.SigningMethodMLDSA44"],
                        algo_key="ML-DSA-44",
                        config_source="FIPS 204 ML-DSA-44 code binding",
                        remediation_kind="SAFE",
                        evidence_snippet=_line_snippet(content, exact_line),
                    )
                )

    return findings


def _scan_js(path: str, content: str) -> list[CryptoFinding]:
    """Trace Express routes in JS to helper crypto/tls calls."""
    findings: list[CryptoFinding] = []
    service = Path(path).parts[1] if len(Path(path).parts) > 1 else "js-service"

    routes = re.findall(
        r'app\.(get|post|put|delete)\("([^"]+)",\s*([A-Za-z0-9_]+)\)', content, re.I
    )
    func_blocks = re.finditer(
        r"function\s+([A-Za-z0-9_]+)\([^)]*\)\s*\{([\s\S]*?)^\}", content, re.M
    )
    bodies: dict[str, tuple[str, int]] = {}
    for m in func_blocks:
        start_line = content[: m.start()].count("\n") + 1
        bodies[m.group(1)] = (m.group(2), start_line)

    for method, route, handler_name in routes:
        entry_point = f"{method.upper()} {route}"
        handler_body, handler_line = bodies.get(handler_name, ("", 1))
        called = re.findall(r"\b([a-z][A-Za-z0-9_]+)\(", handler_body)
        targets = [c for c in called if c in bodies] or [handler_name]
        for helper in targets:
            body, start_line = bodies.get(helper, (handler_body, handler_line))
            call_path = (
                [entry_point, handler_name, helper]
                if helper != handler_name
                else [entry_point, handler_name]
            )
            if 'createHmac("sha256"' in body:
                exact_line = start_line + 1
                findings.append(
                    _make_finding(
                        finding_id=f"js-{service}-{helper}",
                        service=service,
                        language="JavaScript",
                        file_path=path,
                        line=exact_line,
                        entry_point=entry_point,
                        exposure="internet-facing",
                        call_path=[*call_path, 'crypto.createHmac("sha256")'],
                        algo_key="HMAC-SHA256",
                        config_source="Node.js crypto.createHmac",
                        remediation_kind="SAFE",
                        evidence_snippet=_line_snippet(content, exact_line),
                    )
                )
            elif "createSecureContext" in body:
                exact_line = start_line + 2
                if "X25519MLKEM768" in body and "TLSv1.3" in body:
                    findings.append(
                        _make_finding(
                            finding_id=f"js-{service}-{helper}",
                            service=service,
                            language="JavaScript",
                            file_path=path,
                            line=exact_line,
                            entry_point=entry_point,
                            exposure="partner-mtls",
                            call_path=[*call_path, "tls.createSecureContext(X25519MLKEM768)"],
                            algo_key="X25519MLKEM768",
                            config_source="Node.js tls.createSecureContext",
                            remediation_kind="SAFE",
                            evidence_snippet=_line_snippet(content, exact_line),
                        )
                    )
                elif "prime256v1" in body:
                    findings.append(
                        _make_finding(
                            finding_id=f"js-{service}-{helper}",
                            service=service,
                            language="JavaScript",
                            file_path=path,
                            line=exact_line,
                            entry_point=entry_point,
                            exposure="partner-mtls",
                            call_path=[
                                *call_path,
                                'tls.createSecureContext(ecdhCurve:"prime256v1")',
                            ],
                            algo_key="P-256-TLS",
                            config_source="Hardcoded ecdhCurve in routes.js",
                            remediation_kind="CODE_REFACTOR",
                            evidence_snippet=_line_snippet(content, exact_line),
                        )
                    )

    return findings


def _scan_nginx(path: str, content: str) -> list[CryptoFinding]:
    findings: list[CryptoFinding] = []
    locations = re.findall(r"location\s+([^\s{]+)", content)
    route_label = ", ".join(locations) if locations else "TLS :443"
    lines = content.splitlines()
    curve_line = next(
        (idx + 1 for idx, ln in enumerate(lines) if "ssl_ecdh_curve" in ln), 1
    )
    curve_text = _line_snippet(content, curve_line)

    if "X25519MLKEM768" in curve_text and "prime256v1" not in curve_text:
        findings.append(
            _make_finding(
                finding_id="infra-nginx-tls",
                service="edge-gateway",
                language="nginx",
                file_path=path,
                line=curve_line,
                entry_point=f"HTTPS :443 ({route_label})",
                exposure="internet-facing",
                call_path=["HTTPS :443", "nginx:ssl_ecdh_curve", "X25519MLKEM768:X25519"],
                algo_key="X25519MLKEM768",
                config_source=path,
                remediation_kind="SAFE",
                evidence_snippet=curve_text,
            )
        )
    elif "prime256v1" in curve_text or "ECDHE-RSA" in content:
        findings.append(
            _make_finding(
                finding_id="infra-nginx-tls",
                service="edge-gateway",
                language="nginx",
                file_path=path,
                line=curve_line,
                entry_point=f"HTTPS :443 ({route_label})",
                exposure="internet-facing",
                call_path=["HTTPS :443", "nginx:ssl_ecdh_curve", "prime256v1 + ECDHE-RSA"],
                algo_key="P-256/ECDHE-RSA",
                config_source=path,
                remediation_kind="CONFIG_FLIP",
                evidence_snippet=curve_text,
            )
        )
    return findings


def _scan_envoy(path: str, content: str) -> list[CryptoFinding]:
    findings: list[CryptoFinding] = []
    lines = content.splitlines()
    curve_line = next((idx + 1 for idx, ln in enumerate(lines) if "ecdh_curves" in ln), 1)
    curve_text = _line_snippet(content, curve_line)

    if "X25519MLKEM768" in curve_text and "P-256" not in curve_text:
        findings.append(
            _make_finding(
                finding_id="infra-envoy-ingress",
                service="service-mesh",
                language="Envoy YAML",
                file_path=path,
                line=curve_line,
                entry_point="Envoy :8443 ingress_https",
                exposure="internet-facing",
                call_path=["Envoy :8443", "DownstreamTlsContext", "X25519MLKEM768"],
                algo_key="X25519MLKEM768",
                config_source=path,
                remediation_kind="SAFE",
                evidence_snippet=curve_text,
            )
        )
    elif "P-256" in curve_text or "TLSv1_2" in content:
        findings.append(
            _make_finding(
                finding_id="infra-envoy-ingress",
                service="service-mesh",
                language="Envoy YAML",
                file_path=path,
                line=curve_line,
                entry_point="Envoy :8443 ingress_https",
                exposure="internet-facing",
                call_path=["Envoy :8443", "DownstreamTlsContext", "P-256 + TLSv1_2"],
                algo_key="P-256/ECDHE-RSA",
                config_source=path,
                remediation_kind="CONFIG_FLIP",
                evidence_snippet=curve_text,
            )
        )
    return findings


def _scan_k8s_tls_secret(path: str, content: str) -> list[CryptoFinding]:
    findings: list[CryptoFinding] = []
    if "kubernetes.io/tls" not in content:
        return findings

    lines = content.splitlines()
    curve_line = next((idx + 1 for idx, ln in enumerate(lines) if "curve:" in ln), 1)
    curve_text = _line_snippet(content, curve_line)

    if "prime256v1" in content or "ecdsa-with-SHA256" in content:
        findings.append(
            _make_finding(
                finding_id="k8s-tls-p256-ca",
                service="prod-edge-k8s",
                language="Kubernetes YAML",
                file_path=path,
                line=curve_line,
                entry_point="K8s Secret edge-gateway-tls",
                exposure="internet-facing",
                call_path=[
                    "K8s Secret/edge-gateway-tls",
                    "Internal-Root-P256-CA",
                    "ecdsa-with-SHA256 (prime256v1)",
                ],
                algo_key="ECDSA-P256-CA",
                config_source=path,
                remediation_kind="CONFIG_FLIP",
                evidence_snippet=curve_text,
            )
        )
    elif "secp384r1" in content and "X25519MLKEM768" in content:
        findings.append(
            _make_finding(
                finding_id="k8s-tls-p256-ca",
                service="prod-edge-k8s",
                language="Kubernetes YAML",
                file_path=path,
                line=curve_line,
                entry_point="K8s Secret edge-gateway-tls",
                exposure="internet-facing",
                call_path=[
                    "K8s Secret/edge-gateway-tls",
                    "Public-Trust-P384-Hybrid-CA",
                    "secp384r1 + X25519MLKEM768",
                ],
                algo_key="ECDSA-P384-HYBRID",
                config_source=path,
                remediation_kind="SAFE",
                evidence_snippet=curve_text,
            )
        )
    return findings


def _is_internal_package(name: str) -> bool:
    return any(pat.match(name) for pat in INTERNAL_PACKAGE_PATTERNS)


def _evaluate_packages(files: dict[str, str], policy_mode: str) -> list[PackagePolicyEvent]:
    events: list[PackagePolicyEvent] = []
    strict = policy_mode == "strict"

    for path, content in sorted(files.items()):
        if path.endswith("requirements.txt"):
            for raw in content.splitlines():
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if "==" in line:
                    pkg, ver = line.split("==", 1)
                else:
                    pkg, ver = line, "*"
                internal = _is_internal_package(pkg)
                if internal:
                    events.append(
                        PackagePolicyEvent(
                            package_name=pkg,
                            version_spec=ver,
                            manifest_path=path,
                            ecosystem="pypi",
                            is_internal=True,
                            policy_mode=policy_mode,
                            registry_egress="BLOCKED" if strict else "LEAKED_TO_PYPI",
                            leak_risk=not strict,
                            detail=(
                                "Blocked external PyPI metadata query "
                                "(--internal-package-policy strict)."
                                if strict
                                else "Permissive mode leaked internal package coordinate "
                                "to public PyPI lookup."
                            ),
                        )
                    )
                else:
                    events.append(
                        PackagePolicyEvent(
                            package_name=pkg,
                            version_spec=ver,
                            manifest_path=path,
                            ecosystem="pypi",
                            is_internal=False,
                            policy_mode=policy_mode,
                            registry_egress="LOCAL_CACHE_FIXTURE",
                            leak_risk=False,
                            detail="Public OSS dependency resolved via offline fixture metadata.",
                        )
                    )

        elif path.endswith("package.json"):
            try:
                pkg_json = json.loads(content)
            except json.JSONDecodeError:
                continue
            deps = pkg_json.get("dependencies", {})
            for pkg, ver in deps.items():
                internal = _is_internal_package(pkg)
                if internal:
                    events.append(
                        PackagePolicyEvent(
                            package_name=pkg,
                            version_spec=str(ver),
                            manifest_path=path,
                            ecosystem="npm",
                            is_internal=True,
                            policy_mode=policy_mode,
                            registry_egress="BLOCKED" if strict else "LEAKED_TO_NPMJS",
                            leak_risk=not strict,
                            detail=(
                                "Blocked scoped internal npm lookup "
                                "(--internal-package-policy strict)."
                                if strict
                                else "Permissive mode leaked scoped internal package name "
                                "to public npmjs."
                            ),
                        )
                    )
                else:
                    events.append(
                        PackagePolicyEvent(
                            package_name=pkg,
                            version_spec=str(ver),
                            manifest_path=path,
                            ecosystem="npm",
                            is_internal=False,
                            policy_mode=policy_mode,
                            registry_egress="LOCAL_CACHE_FIXTURE",
                            leak_risk=False,
                            detail="Public OSS dependency resolved via offline fixture metadata.",
                        )
                    )

    return events


def _build_cyclonedx_1_7(
    findings: list[CryptoFinding],
    package_events: list[PackagePolicyEvent],
    policy_mode: str,
) -> dict[str, Any]:
    """Emit a deterministic CycloneDX 1.7 CBOM JSON document."""
    digest_seed = json.dumps(
        [(f.finding_id, f.algorithm, f.remediation_kind) for f in findings] + [policy_mode],
        sort_keys=True,
    )
    serial_hex = hashlib.sha256(digest_seed.encode("utf-8")).hexdigest()[:32]
    serial_uuid = (
        f"urn:uuid:{serial_hex[:8]}-{serial_hex[8:12]}-"
        f"{serial_hex[12:16]}-{serial_hex[16:20]}-{serial_hex[20:32]}"
    )

    components: list[dict[str, Any]] = []
    dependencies: list[dict[str, Any]] = []
    route_refs: dict[str, list[str]] = {}

    for finding in findings:
        bom_ref = f"crypto:{finding.finding_id}"
        route_ref = f"route:{finding.entry_point}"
        route_refs.setdefault(route_ref, []).append(bom_ref)

        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": bom_ref,
                "name": finding.algorithm,
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": finding.primitive,
                        "classicalSecurityLevel": finding.classical_bits,
                        "nistQuantumSecurityLevel": finding.nist_quantum_level,
                    },
                    "oid": finding.oid,
                },
                "evidence": {
                    "occurrences": [
                        {
                            "location": f"{finding.file_path}:{finding.line}",
                            "line": finding.line,
                            "additionalContext": finding.evidence_snippet,
                        }
                    ]
                },
                "properties": [
                    {"name": "cdx:entryPoint", "value": finding.entry_point},
                    {"name": "cdx:callPath", "value": " -> ".join(finding.call_path)},
                    {"name": "cdx:remediationKind", "value": finding.remediation_kind},
                    {"name": "cdx:configSource", "value": finding.config_source},
                    {
                        "name": "cdx:p256DistrustRisk",
                        "value": str(finding.p256_distrust_risk).lower(),
                    },
                    {"name": "cdx:severity", "value": finding.severity},
                ],
            }
        )

    for evt in package_events:
        if evt.is_internal and evt.policy_mode == "strict":
            pkg_hash = hashlib.sha256(evt.package_name.encode()).hexdigest()[:10]
            pkg_ref = f"pkg:internal-redacted/{pkg_hash}"
            display_name = "<redacted-internal-package>"
        else:
            pkg_ref = f"pkg:{evt.ecosystem}/{evt.package_name}@{evt.version_spec}"
            display_name = evt.package_name

        components.append(
            {
                "type": "library",
                "bom-ref": pkg_ref,
                "name": display_name,
                "version": evt.version_spec,
                "properties": [
                    {"name": "cdx:internalPackage", "value": str(evt.is_internal).lower()},
                    {"name": "cdx:internalPackagePolicy", "value": evt.policy_mode},
                    {"name": "cdx:registryEgress", "value": evt.registry_egress},
                ],
            }
        )

    for route_ref, targets in sorted(route_refs.items()):
        dependencies.append({"ref": route_ref, "dependsOn": targets})

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": serial_uuid,
        "version": 1,
        "metadata": {
            "timestamp": "2026-12-31T00:00:00Z",
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "cbom-triage-workbench",
                        "version": "0.1.0",
                        "description": "cdxgen v13.12.0 CycloneDX 1.7 CBOM vertical slice",
                    }
                ]
            },
            "properties": [
                {"name": "cdx:internalPackagePolicy", "value": policy_mode},
                {"name": "cdx:p256DistrustDeadline", "value": P256_DISTRUST_DATE.isoformat()},
            ],
        },
        "components": components,
        "dependencies": dependencies,
    }


def scan_files(
    files: dict[str, str],
    *,
    policy_mode: str = "strict",
    workspace_state: str = "baseline",
    scan_mode: str = "mock",
) -> ScanReport:
    """Scan a mapping of repo relative paths -> contents into a ScanReport."""
    if policy_mode not in {"strict", "permissive"}:
        raise ValueError(f"Unsupported policy_mode: {policy_mode}")

    findings: list[CryptoFinding] = []
    for path, content in sorted(files.items()):
        if path.endswith(".py"):
            findings.extend(_scan_python(path, content))
        elif path.endswith(".go"):
            findings.extend(_scan_go(path, content))
        elif path.endswith(".js"):
            findings.extend(_scan_js(path, content))
        elif path.endswith("nginx.conf"):
            findings.extend(_scan_nginx(path, content))
        elif "envoy" in path and path.endswith((".yaml", ".yml")):
            findings.extend(_scan_envoy(path, content))
        elif path.endswith((".yaml", ".yml")):
            findings.extend(_scan_k8s_tls_secret(path, content))

    severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda item: (severity_rank.get(item.severity, 9), item.file_path, item.line))

    package_events = _evaluate_packages(files, policy_mode)

    total = len(findings)
    safe_count = sum(1 for f in findings if f.quantum_safe)
    config_flip_count = sum(1 for f in findings if f.remediation_kind == "CONFIG_FLIP")
    code_refactor_count = sum(1 for f in findings if f.remediation_kind == "CODE_REFACTOR")
    p256_risk_count = sum(1 for f in findings if f.p256_distrust_risk)
    critical_count = sum(1 for f in findings if f.severity == "CRITICAL")
    high_count = sum(1 for f in findings if f.severity == "HIGH")
    leaked_pkg_count = sum(1 for p in package_events if p.leak_risk)
    blocked_pkg_count = sum(
        1 for p in package_events if p.is_internal and p.registry_egress == "BLOCKED"
    )

    readiness_score = round((safe_count / total) * 100.0, 1) if total else 100.0

    summary = {
        "total_assets": total,
        "quantum_safe_count": safe_count,
        "vulnerable_count": total - safe_count,
        "config_flip_count": config_flip_count,
        "code_refactor_count": code_refactor_count,
        "p256_distrust_risk_count": p256_risk_count,
        "critical_count": critical_count,
        "high_count": high_count,
        "internal_packages_total": sum(1 for p in package_events if p.is_internal),
        "internal_packages_blocked": blocked_pkg_count,
        "internal_packages_leaked": leaked_pkg_count,
    }

    cbom = _build_cyclonedx_1_7(findings, package_events, policy_mode)
    return ScanReport(
        scan_mode=scan_mode,
        workspace_state=workspace_state,
        policy_mode=policy_mode,
        days_to_p256_distrust=DAYS_TO_P256_DISTRUST,
        readiness_score=readiness_score,
        summary=summary,
        findings=findings,
        package_events=package_events,
        cyclonedx_cbom=cbom,
    )


def scan_directory(root: Path, *, policy_mode: str = "strict") -> ScanReport:
    """Scan local source/config files on disk into a ScanReport."""
    allowed_suffixes = {".py", ".go", ".js", ".yaml", ".yml", ".conf", ".txt", ".json"}
    files: dict[str, str] = {}
    for file_path in sorted(root.rglob("*")):
        if not file_path.is_file():
            continue
        if file_path.suffix not in allowed_suffixes and file_path.name != "nginx.conf":
            continue
        rel = file_path.relative_to(root).as_posix()
        files[rel] = file_path.read_text(encoding="utf-8")
    return scan_files(
        files,
        policy_mode=policy_mode,
        workspace_state="disk",
        scan_mode="local-disk",
    )


def build_remediation_preview(
    *,
    scope: str = "all",
    policy_mode: str = "strict",
) -> dict[str, Any]:
    """Compute Before/After PQC remediation unified diffs and re-scan the patched repo."""
    if scope not in {"all", "config_only", "code_only"}:
        raise ValueError(f"Unsupported remediation scope: {scope}")

    before_report = scan_files(
        BASELINE_REPO_FILES, policy_mode=policy_mode, workspace_state="baseline"
    )

    config_files = {
        "gateway/nginx.conf",
        "mesh/envoy-ingress.yaml",
        "k8s/tls-ingress-secret.yaml",
    }
    code_files = {
        "services/payments-py/app.py",
        "services/auth-go/handler.go",
        "services/webhook-js/routes.js",
    }

    target_files = dict(BASELINE_REPO_FILES)
    selected_paths: set[str]
    if scope == "config_only":
        selected_paths = config_files
    elif scope == "code_only":
        selected_paths = code_files
    else:
        selected_paths = config_files | code_files

    diffs: list[dict[str, Any]] = []
    for rel_path in sorted(selected_paths):
        old_text = BASELINE_REPO_FILES[rel_path]
        new_text = PATCHED_REPO_FILES[rel_path]
        target_files[rel_path] = new_text
        diff_lines = list(
            difflib.unified_diff(
                old_text.splitlines(),
                new_text.splitlines(),
                fromfile=f"a/{rel_path}",
                tofile=f"b/{rel_path}",
                lineterm="",
            )
        )
        if diff_lines:
            rem_kind = "CONFIG_FLIP" if rel_path in config_files else "CODE_REFACTOR"
            diffs.append(
                {
                    "file_path": rel_path,
                    "remediation_kind": rem_kind,
                    "diff": "\n".join(diff_lines),
                }
            )

    after_report = scan_files(
        target_files, policy_mode=policy_mode, workspace_state=f"remediated-{scope}"
    )

    return {
        "scope": scope,
        "policy_mode": policy_mode,
        "before": {
            "readiness_score": before_report.readiness_score,
            "summary": before_report.summary,
        },
        "after": {
            "readiness_score": after_report.readiness_score,
            "summary": after_report.summary,
            "findings": [f.to_dict() for f in after_report.findings],
            "cyclonedx_cbom": after_report.cyclonedx_cbom,
        },
        "diffs": diffs,
    }
