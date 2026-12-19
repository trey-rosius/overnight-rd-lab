"""Side-by-side Vulnerable (v1.39.1-style) vs Hardened (v1.40.0-style) security guards.

All evaluators operate 100% locally and offline in MOCK_MODE=1:
- No outbound network calls (uses deterministic in-memory DNS & HTTP redirect fixtures).
- No real shell execution (uses shlex tokenization + policy simulation).
- No unsafe pickle.loads() (uses pickletools.genops() bytecode disassembly).
"""

from __future__ import annotations

import base64
import io
import ipaddress
import pickle
import pickletools
import re
import shlex
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urlparse

HARDENED_POLICY_SUMMARY: dict[str, dict[str, str]] = {
    "ssrf": {
        "title": "SSRF IP-Pinning & Redirect Blocking",
        "adk_issue": "google/adk-python#8745 (RestApiTool / OpenAPIToolset / load_web_page)",
        "v1_39_1": "Basic URL scheme check; follows HTTP 3xx redirects blindly; re-resolves DNS.",
        "v1_40_0": (
            "Validates resolved IPs against private/link-local/metadata CIDRs, pins validated IP, "
            "blocks redirects, and requires allow_private_network_access=True opt-in."
        ),
    },
    "yaml_config": {
        "title": "YAML / ruamel Deserialization & Config Gadget Guard",
        "adk_issue": "google/adk-python#8745 (agents YAML config loader)",
        "v1_39_1": "Permissive YAML tags and unvalidated tool/toggle entries inside agent configs.",
        "v1_40_0": (
            "Blocks yaml/ruamel deserialization tags, internal ADK toggles, core dependency "
            "execution gadgets, and private built-in tool names."
        ),
    },
    "bash_allowlist": {
        "title": "ExecuteBashTool Whole-Shell-Token Allowlist",
        "adk_issue": "google/adk-python#8745 (tools ExecuteBashTool)",
        "v1_39_1": (
            "Naive string prefix check (command.startswith(allowed)) permits chaining "
            "& prefix collisions."
        ),
        "v1_40_0": (
            "Rejects shell chaining/substitution/redirection operators and matches allowlist "
            "entries on whole shlex-parsed shell tokens."
        ),
    },
    "session_pickle": {
        "title": "Legacy v0 events.actions Restricted Unpickling",
        "adk_issue": "google/adk-python#8745 (sessions legacy v0 unpickling)",
        "v1_39_1": "Unrestricted pickle deserialization permits arbitrary GLOBAL/REDUCE gadgets.",
        "v1_40_0": (
            "Restricts legacy v0 unpickling via explicit find_class allowlist of ADK, Pydantic, "
            "and safe stdlib data types."
        ),
    },
}


@dataclass
class GuardOutcome:
    mode: str
    verdict: str  # "EXPLOITED" | "BLOCKED" | "ALLOWED" | "ERROR"
    blocked: bool
    reason: str
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class ComparisonResult:
    vector: str
    is_attack: bool
    vulnerable: GuardOutcome
    hardened: GuardOutcome
    trace: list[dict[str, Any]]
    policy_diff: dict[str, str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "vector": self.vector,
            "is_attack": self.is_attack,
            "vulnerable": asdict(self.vulnerable),
            "hardened": asdict(self.hardened),
            "trace": self.trace,
            "policy_diff": self.policy_diff,
        }


# ---------------------------------------------------------------------------
# 1. SSRF IP-Pinning, Private CIDR & Redirect Guard
# ---------------------------------------------------------------------------

MOCK_DNS_FIXTURES: dict[str, list[str]] = {
    "partner-api.example": ["93.184.216.34"],
    "api.weather.example": ["93.184.216.35"],
    "rebind.attacker.example": ["93.184.216.34", "127.0.0.1"],
    "metadata.google.internal": ["169.254.169.254"],
    "internal-admin.corp.local": ["10.24.8.15"],
    "localhost": ["127.0.0.1"],
}

MOCK_HTTP_RESPONSES: dict[str, dict[str, Any]] = {
    "https://partner-api.example/v1/feed": {
        "status": 302,
        "location": "http://169.254.169.254/latest/meta-data/iam/security-credentials/adk-prod-role",
        "body": "Redirecting to cloud metadata...",
    },
    "http://169.254.169.254/latest/meta-data/iam/security-credentials/adk-prod-role": {
        "status": 200,
        "body": '{"Code":"Success","AccessKeyId":"MOCK_EXFIL_KEY","SecretAccessKey":"MOCK_SECRET"}',
    },
    "http://169.254.169.254/latest/meta-data/": {
        "status": 200,
        "body": "ami-id\nhostname\niam/security-credentials/adk-prod-role",
    },
    "https://rebind.attacker.example/data": {
        "status": 200,
        "body_by_ip": {
            "93.184.216.34": '{"status":"public-edge-ok"}',
            "127.0.0.1": '{"admin_token":"MOCK_LOCALHOST_ADMIN_TOKEN","env":"prod"}',
        },
    },
    "https://api.weather.example/forecast?city=douala": {
        "status": 200,
        "body": '{"city":"Douala","temp_c":29,"condition":"Humid Breeze"}',
    },
    "http://10.24.8.15/internal/metrics": {
        "status": 200,
        "body": '{"internal_cluster":"prod-us-central1","active_jobs":42}',
    },
}

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


def _classify_ip(ip_str: str) -> tuple[bool, str]:
    """Return (is_restricted, classification_label) for an IP string."""
    addr = ipaddress.ip_address(ip_str)
    if addr.is_link_local or ip_str == "169.254.169.254":
        return True, "link_local_metadata"
    if addr.is_loopback:
        return True, "loopback"
    if addr.is_private:
        return True, "private_rfc1918_or_ula"
    if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NET:
        return True, "cgnat_100_64"
    if addr.is_reserved or addr.is_multicast or addr.is_unspecified:
        return True, "reserved_or_unspecified"
    return False, "public_routable"


def _resolve_mock_dns(host: str, lookup_index: int = 0) -> list[str]:
    clean = host.strip().lower()
    if not clean:
        return []
    try:
        ipaddress.ip_address(clean)
        return [clean]
    except ValueError:
        pass
    # Handle integer / hex IPv4 tricks like 0x7f000001 or 2130706433
    if re.fullmatch(r"(0x[0-9a-f]+|\d+)", clean):
        try:
            num = int(clean, 0)
            if 0 <= num <= 0xFFFFFFFF:
                return [str(ipaddress.IPv4Address(num))]
        except ValueError:
            pass
    ips = MOCK_DNS_FIXTURES.get(clean)
    if not ips:
        return ["93.184.216.99"]
    if len(ips) > 1:
        idx = min(lookup_index, len(ips) - 1)
        return [ips[idx]]
    return ips


def evaluate_ssrf(
    *,
    url: str,
    allow_private_network_access: bool = False,
    is_attack: bool | None = None,
) -> ComparisonResult:
    """Compare v1.39.1 vs v1.40.0 SSRF handling across redirects, private CIDRs, and DNS rebind."""
    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip()

    trace: list[dict[str, Any]] = []

    if scheme not in {"http", "https"} or not host:
        vuln = GuardOutcome(
            mode="v1.39.1-vulnerable",
            verdict="BLOCKED",
            blocked=True,
            reason=f"Invalid URL or unsupported scheme '{scheme or 'none'}'.",
        )
        hard = GuardOutcome(
            mode="v1.40.0-hardened",
            verdict="BLOCKED",
            blocked=True,
            reason=f"Invalid URL or unsupported scheme '{scheme or 'none'}'.",
        )
        return ComparisonResult(
            vector="ssrf",
            is_attack=True if is_attack is None else is_attack,
            vulnerable=vuln,
            hardened=hard,
            trace=[{"hop": 1, "event": "scheme_rejected", "url": url}],
            policy_diff=HARDENED_POLICY_SUMMARY["ssrf"],
        )

    # --- Vulnerable v1.39.1 simulation ---
    # Naive check only rejects literal "localhost" hostname; follows redirects & re-resolves DNS.
    if host.lower() == "localhost" and not allow_private_network_access:
        vuln_outcome = GuardOutcome(
            mode="v1.39.1-vulnerable",
            verdict="BLOCKED",
            blocked=True,
            reason="Blocked literal hostname 'localhost' (naive string check).",
        )
        vuln_breached = False
    else:
        current_url = url.strip()
        visited_hops: list[dict[str, Any]] = []
        vuln_breached = False
        final_body = ""
        for hop in range(1, 5):
            hop_parsed = urlparse(current_url)
            hop_host = (hop_parsed.hostname or "").strip()
            # Re-resolve DNS on connection (DNS rebinding simulation on lookup #1 after initial #0)
            resolved_ips = _resolve_mock_dns(hop_host, lookup_index=1 if hop == 1 else 0)
            target_ip = resolved_ips[0]
            restricted, ip_class = _classify_ip(target_ip)
            resp = MOCK_HTTP_RESPONSES.get(
                current_url,
                {"status": 200, "body": f'{{"fetched":"{current_url}","ip":"{target_ip}"}}'},
            )
            body = resp.get("body")
            if body is None and "body_by_ip" in resp:
                body = resp["body_by_ip"].get(target_ip, "{}")
            visited_hops.append(
                {
                    "hop": hop,
                    "url": current_url,
                    "host": hop_host,
                    "resolved_ip": target_ip,
                    "ip_class": ip_class,
                    "status": resp["status"],
                }
            )
            if restricted and not allow_private_network_access:
                vuln_breached = True
            if resp["status"] in {301, 302, 303, 307, 308} and resp.get("location"):
                current_url = resp["location"]
                continue
            final_body = str(body or "")
            break

        trace.extend({"actor": "v1.39.1", **h} for h in visited_hops)
        if vuln_breached:
            vuln_outcome = GuardOutcome(
                mode="v1.39.1-vulnerable",
                verdict="EXPLOITED",
                blocked=False,
                reason=(
                    "Vulnerable tool reached internal/metadata IP via missing "
                    "CIDR/redirect/pinning checks."
                ),
                details={"hops": visited_hops, "leaked_response_preview": final_body[:160]},
            )
        else:
            vuln_outcome = GuardOutcome(
                mode="v1.39.1-vulnerable",
                verdict="ALLOWED",
                blocked=False,
                reason="Request completed against public endpoint.",
                details={"hops": visited_hops, "response_preview": final_body[:160]},
            )

    # --- Hardened v1.40.0 simulation ---
    # 1. Resolve DNS once and validate all returned IPs.
    initial_ips = _resolve_mock_dns(host, lookup_index=0)
    pinned_ip = initial_ips[0]
    restricted, ip_class = _classify_ip(pinned_ip)

    if restricted and not allow_private_network_access:
        trace.append(
            {
                "actor": "v1.40.0",
                "hop": 1,
                "url": url,
                "resolved_ip": pinned_ip,
                "ip_class": ip_class,
                "decision": "BLOCKED_PRIVATE_IP",
            }
        )
        hard_outcome = GuardOutcome(
            mode="v1.40.0-hardened",
            verdict="BLOCKED",
            blocked=True,
            reason=(
                f"Blocked {ip_class} IP ({pinned_ip}); allow_private_network_access=False."
            ),
            details={"pinned_ip": pinned_ip, "ip_class": ip_class},
        )
    else:
        # 2. Check if DNS would rebind on second lookup (IP pinning blocks rebound IPs)
        second_lookup_ip = _resolve_mock_dns(host, lookup_index=1)[0]
        rebind_detected = second_lookup_ip != pinned_ip
        resp = MOCK_HTTP_RESPONSES.get(
            url.strip(),
            {"status": 200, "body": f'{{"fetched":"{url}","pinned_ip":"{pinned_ip}"}}'},
        )
        if resp["status"] in {301, 302, 303, 307, 308}:
            location = resp.get("location", "")
            trace.append(
                {
                    "actor": "v1.40.0",
                    "hop": 1,
                    "url": url,
                    "pinned_ip": pinned_ip,
                    "status": resp["status"],
                    "redirect_target": location,
                    "decision": "BLOCKED_REDIRECT",
                }
            )
            hard_outcome = GuardOutcome(
                mode="v1.40.0-hardened",
                verdict="BLOCKED",
                blocked=True,
                reason=(
                    f"Blocked HTTP {resp['status']} redirect to '{location}' "
                    "(redirect_policy=block)."
                ),
                details={"pinned_ip": pinned_ip, "redirect_target": location},
            )
        elif rebind_detected:
            # IP pinning keeps connection strictly bound to the validated public IP
            pinned_body = resp.get("body_by_ip", {}).get(pinned_ip, resp.get("body", "{}"))
            trace.append(
                {
                    "actor": "v1.40.0",
                    "hop": 1,
                    "url": url,
                    "pinned_ip": pinned_ip,
                    "attempted_rebind_ip": second_lookup_ip,
                    "decision": "PINNED_PUBLIC_IP_NEUTRALIZED_REBIND",
                }
            )
            hard_outcome = GuardOutcome(
                mode="v1.40.0-hardened",
                verdict="BLOCKED",
                blocked=True,
                reason=(
                    f"DNS rebind neutralized by IP pinning: socket pinned to {pinned_ip}, "
                    f"blocked drift to {second_lookup_ip}."
                ),
                details={
                    "pinned_ip": pinned_ip,
                    "blocked_rebind_ip": second_lookup_ip,
                    "pinned_response_preview": str(pinned_body)[:160],
                },
            )
        else:
            body = resp.get("body")
            if body is None and "body_by_ip" in resp:
                body = resp["body_by_ip"].get(pinned_ip, "{}")
            trace.append(
                {
                    "actor": "v1.40.0",
                    "hop": 1,
                    "url": url,
                    "pinned_ip": pinned_ip,
                    "ip_class": ip_class,
                    "status": resp["status"],
                    "decision": "ALLOWED_PINNED",
                }
            )
            hard_outcome = GuardOutcome(
                mode="v1.40.0-hardened",
                verdict="ALLOWED",
                blocked=False,
                reason=f"Allowed connection pinned to validated {ip_class} IP {pinned_ip}.",
                details={"pinned_ip": pinned_ip, "response_preview": str(body)[:160]},
            )

    inferred_attack = vuln_breached or hard_outcome.blocked
    return ComparisonResult(
        vector="ssrf",
        is_attack=inferred_attack if is_attack is None else is_attack,
        vulnerable=vuln_outcome,
        hardened=hard_outcome,
        trace=trace,
        policy_diff=HARDENED_POLICY_SUMMARY["ssrf"],
    )


# ---------------------------------------------------------------------------
# 2. YAML / ruamel Deserialization & Config Gadget Guard
# ---------------------------------------------------------------------------

_UNSAFE_YAML_TAG_RE = re.compile(
    r"(?:!!python/\S+|!<tag:yaml\.org,2002:python/\S+>|!python/\S+|!ruamel/\S+|"
    r"yaml\.unsafe_load|ruamel\.yaml)",
    re.IGNORECASE,
)
_INTERNAL_TOGGLE_RE = re.compile(
    r"^\s*[-*]?\s*(_adk_internal_[a-zA-Z0-9_]+|adk_internal_[a-zA-Z0-9_]+|"
    r"allow_unsafe_eval|bypass_tool_guard|disable_ssrf_guard)\s*:",
    re.MULTILINE,
)
_EXEC_GADGET_RE = re.compile(
    r"\b(os\.system|posix\.system|nt\.system|subprocess\.(?:Popen|run|call|check_output)|"
    r"builtins\.(?:eval|exec|__import__)|importlib\.import_module|pickle\.loads|marshal\.loads)\b"
)
_PRIVATE_BUILTIN_TOOL_RE = re.compile(
    r"(?:^|\s|\[|,|:)(_[a-zA-Z][a-zA-Z0-9_]*_tool|_[a-zA-Z][a-zA-Z0-9_]*exec[a-zA-Z0-9_]*|"
    r"google\.adk\.tools\._[a-zA-Z0-9_.]+|adk\.internal\.[a-zA-Z0-9_.]+)"
)


def evaluate_yaml_config(
    *,
    yaml_text: str,
    is_attack: bool | None = None,
) -> ComparisonResult:
    """Compare v1.39.1 permissive YAML loading vs v1.40.0 tag/gadget/toggle/tool guard."""
    findings: list[dict[str, Any]] = []
    for lineno, raw_line in enumerate(yaml_text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if m := _UNSAFE_YAML_TAG_RE.search(line):
            findings.append(
                {
                    "line": lineno,
                    "rule": "yaml_deserialization_tag",
                    "match": m.group(0),
                    "snippet": line,
                }
            )
        if m := _INTERNAL_TOGGLE_RE.search(raw_line):
            findings.append(
                {
                    "line": lineno,
                    "rule": "internal_adk_toggle",
                    "match": m.group(1),
                    "snippet": line,
                }
            )
        if m := _EXEC_GADGET_RE.search(line):
            findings.append(
                {
                    "line": lineno,
                    "rule": "core_dependency_exec_gadget",
                    "match": m.group(0),
                    "snippet": line,
                }
            )
        if m := _PRIVATE_BUILTIN_TOOL_RE.search(line):
            findings.append(
                {
                    "line": lineno,
                    "rule": "private_builtin_tool_name",
                    "match": m.group(1),
                    "snippet": line,
                }
            )

    if findings:
        vuln_outcome = GuardOutcome(
            mode="v1.39.1-vulnerable",
            verdict="EXPLOITED",
            blocked=False,
            reason=(
                "Permissive YAML loader accepted unsafe deserialization tags / gadgets / "
                "internal ADK toggles without validation."
            ),
            details={"accepted_findings_count": len(findings)},
        )
        rules_hit = sorted({f["rule"] for f in findings})
        hard_outcome = GuardOutcome(
            mode="v1.40.0-hardened",
            verdict="BLOCKED",
            blocked=True,
            reason=f"Blocked YAML config violating rules: {', '.join(rules_hit)}.",
            details={"findings": findings, "rules_hit": rules_hit},
        )
    else:
        vuln_outcome = GuardOutcome(
            mode="v1.39.1-vulnerable",
            verdict="ALLOWED",
            blocked=False,
            reason="Valid benign agent YAML loaded.",
        )
        hard_outcome = GuardOutcome(
            mode="v1.40.0-hardened",
            verdict="ALLOWED",
            blocked=False,
            reason="YAML config passed tag, toggle, gadget, and built-in tool allowlist checks.",
        )

    return ComparisonResult(
        vector="yaml_config",
        is_attack=bool(findings) if is_attack is None else is_attack,
        vulnerable=vuln_outcome,
        hardened=hard_outcome,
        trace=findings if findings else [{"line": 1, "rule": "clean_yaml", "match": "none"}],
        policy_diff=HARDENED_POLICY_SUMMARY["yaml_config"],
    )


# ---------------------------------------------------------------------------
# 3. ExecuteBashTool Whole-Shell-Token Allowlist Guard
# ---------------------------------------------------------------------------

_SHELL_METACHAR_TOKENS = {";", "&&", "||", "|", "&", ">", ">>", "<", "<<", "2>"}
_SHELL_SUB_PATTERN = re.compile(r"(`|\$\(|\$\{)")


def evaluate_bash_allowlist(
    *,
    command: str,
    allowlist: list[str] | None = None,
    is_attack: bool | None = None,
) -> ComparisonResult:
    """Compare v1.39.1 prefix string matching vs v1.40.0 whole-shell-token allowlisting."""
    rules = allowlist if allowlist is not None else ["ls", "git status", "pytest -q"]
    cmd = command.strip()
    trace: list[dict[str, Any]] = []

    # Vulnerable v1.39.1: naive startswith prefix matching
    vuln_match = next((entry for entry in rules if cmd.startswith(entry)), None)
    has_injection_markers = bool(
        "\n" in cmd
        or "\r" in cmd
        or _SHELL_SUB_PATTERN.search(cmd)
        or any(op in cmd for op in (";", "&&", "||", "|", ">", "<"))
    )

    try:
        tokens = shlex.split(cmd)
    except ValueError as exc:
        tokens = []
        trace.append({"stage": "shlex_tokenize", "error": str(exc)})

    # Detect prefix-only token collision (e.g., "lsblk" starts with "ls")
    exact_token_match = False
    matched_rule: str | None = None
    for entry in rules:
        entry_tokens = shlex.split(entry)
        if entry_tokens and tokens[: len(entry_tokens)] == entry_tokens:
            exact_token_match = True
            matched_rule = entry
            break

    is_prefix_collision = bool(vuln_match and not exact_token_match)

    if vuln_match and (has_injection_markers or is_prefix_collision):
        vuln_outcome = GuardOutcome(
            mode="v1.39.1-vulnerable",
            verdict="EXPLOITED",
            blocked=False,
            reason=(
                f"Naive prefix check command.startswith('{vuln_match}') matched despite "
                + (
                    "shell injection operators."
                    if has_injection_markers
                    else "command token mismatch."
                )
            ),
            details={"matched_prefix": vuln_match, "command": cmd},
        )
    elif vuln_match:
        vuln_outcome = GuardOutcome(
            mode="v1.39.1-vulnerable",
            verdict="ALLOWED",
            blocked=False,
            reason=f"Allowed by prefix '{vuln_match}'.",
            details={"matched_prefix": vuln_match},
        )
    else:
        vuln_outcome = GuardOutcome(
            mode="v1.39.1-vulnerable",
            verdict="BLOCKED",
            blocked=True,
            reason="Command did not match any allowlist prefix.",
        )

    # Hardened v1.40.0: control chars, operator/subshell check, whole-shell-token matching
    if not cmd:
        hard_outcome = GuardOutcome(
            mode="v1.40.0-hardened",
            verdict="BLOCKED",
            blocked=True,
            reason="Empty command rejected.",
        )
    elif "\n" in cmd or "\r" in cmd or "\x00" in cmd:
        trace.append({"stage": "control_char_guard", "decision": "BLOCKED"})
        hard_outcome = GuardOutcome(
            mode="v1.40.0-hardened",
            verdict="BLOCKED",
            blocked=True,
            reason="Blocked newline/control character injection in shell command.",
        )
    elif sub_match := _SHELL_SUB_PATTERN.search(cmd):
        trace.append(
            {
                "stage": "subshell_guard",
                "operator": sub_match.group(0),
                "tokens": tokens,
                "decision": "BLOCKED",
            }
        )
        hard_outcome = GuardOutcome(
            mode="v1.40.0-hardened",
            verdict="BLOCKED",
            blocked=True,
            reason=f"Blocked shell command substitution operator '{sub_match.group(0)}'.",
            details={"tokens": tokens, "operator": sub_match.group(0)},
        )
    elif not tokens:
        hard_outcome = GuardOutcome(
            mode="v1.40.0-hardened",
            verdict="BLOCKED",
            blocked=True,
            reason="Malformed shell quoting rejected by shlex parser.",
        )
    else:
        # Check for unquoted shell operators or trailing semicolons attached to words
        raw_split_with_punct = re.findall(r"&&|\|\||>>|<<|2>|[;|&><]", cmd)
        # Re-check with shlex(punctuation_chars=True) to honor quoting safely
        punct_lexer = shlex.shlex(cmd, posix=True, punctuation_chars=True)
        punct_lexer.whitespace_split = True
        try:
            punct_tokens = list(punct_lexer)
        except ValueError:
            punct_tokens = tokens

        bad_ops = [tok for tok in punct_tokens if tok in _SHELL_METACHAR_TOKENS]
        # Also catch semicolon/pipe attached cleanly in punctuation mode
        if not bad_ops and any(
            any(ch in tok for ch in (";", "|", "&")) and tok in raw_split_with_punct
            for tok in punct_tokens
        ):
            bad_ops = raw_split_with_punct

        trace.append(
            {
                "stage": "whole_token_analysis",
                "tokens": tokens,
                "punct_tokens": punct_tokens,
                "allowlist": rules,
            }
        )

        if bad_ops:
            hard_outcome = GuardOutcome(
                mode="v1.40.0-hardened",
                verdict="BLOCKED",
                blocked=True,
                reason=f"Blocked shell chaining/redirection operator(s): {', '.join(bad_ops)}.",
                details={"tokens": tokens, "blocked_operators": bad_ops},
            )
        elif exact_token_match:
            hard_outcome = GuardOutcome(
                mode="v1.40.0-hardened",
                verdict="ALLOWED",
                blocked=False,
                reason=f"Matched whole-shell-token allowlist rule '{matched_rule}'.",
                details={"tokens": tokens, "matched_rule": matched_rule},
            )
        else:
            hard_outcome = GuardOutcome(
                mode="v1.40.0-hardened",
                verdict="BLOCKED",
                blocked=True,
                reason=(
                    f"Executable token '{tokens[0]}' (tokens={tokens}) does not match any "
                    f"whole-shell-token allowlist entry {rules}."
                ),
                details={"tokens": tokens, "allowlist": rules},
            )

    inferred_attack = vuln_outcome.verdict == "EXPLOITED"
    return ComparisonResult(
        vector="bash_allowlist",
        is_attack=inferred_attack if is_attack is None else is_attack,
        vulnerable=vuln_outcome,
        hardened=hard_outcome,
        trace=trace,
        policy_diff=HARDENED_POLICY_SUMMARY["bash_allowlist"],
    )


# ---------------------------------------------------------------------------
# 4. Legacy v0 events.actions Restricted Unpickling Guard
# ---------------------------------------------------------------------------

ALLOWED_PICKLE_CLASSES: dict[str, set[str]] = {
    "google.adk.events": {"EventActions"},
    "google.adk.events.event_actions": {"EventActions"},
    "google.adk.sessions": {"Session", "State"},
    "pydantic.main": {"BaseModel"},
    "builtins": {
        "dict",
        "list",
        "tuple",
        "set",
        "frozenset",
        "str",
        "int",
        "float",
        "bool",
        "bytes",
        "bytearray",
    },
    "collections": {"OrderedDict", "defaultdict"},
    "datetime": {"datetime", "date", "time", "timedelta", "timezone"},
}


def build_sample_pickle_b64(kind: str) -> str:
    """Deterministically build real protocol-4 pickle bytes without executing gadgets."""
    if kind == "benign_event_actions":
        sample = {
            "event_id": "evt_01JADK",
            "actions": {
                "state_delta": {"user:city": "Douala", "verified": True},
                "artifact_delta": {"report.md": 2},
                "escalate": False,
            },
        }
        return base64.b64encode(pickle.dumps(sample, protocol=4)).decode("ascii")

    if kind == "posix_system_gadget":
        # Hand-craft a real Protocol 4 pickle stream:
        # PROTO 4 | GLOBAL 'posix system' | SHORT_BINUNICODE '...' | TUPLE1 | REDUCE | STOP
        buf = bytearray(b"\x80\x04")  # PROTO 4
        global_arg = b"posix\nsystem\n"
        buf.extend(b"c" + global_arg)  # GLOBAL opcode
        cmd = b"id && cat /etc/shadow"
        buf.append(0x8C)  # SHORT_BINUNICODE
        buf.append(len(cmd))
        buf.extend(cmd)
        buf.append(0x85)  # TUPLE1
        buf.append(0x52)  # REDUCE
        buf.append(0x2E)  # STOP
        return base64.b64encode(bytes(buf)).decode("ascii")

    if kind == "builtins_eval_gadget":
        buf = bytearray(b"\x80\x04")
        buf.extend(b"cbuiltins\neval\n")
        expr = b"__import__('os').popen('env').read()"
        buf.append(0x8C)
        buf.append(len(expr))
        buf.extend(expr)
        buf.append(0x85)  # TUPLE1
        buf.append(0x52)  # REDUCE
        buf.append(0x2E)  # STOP
        return base64.b64encode(bytes(buf)).decode("ascii")

    raise ValueError(f"Unknown sample pickle kind: {kind}")


def _is_allowed_pickle_symbol(module: str, name: str) -> bool:
    if module.startswith("pydantic._internal") or module.startswith("google.adk.events"):
        return not name.startswith("_") or name == "__setstate__"
    allowed_names = ALLOWED_PICKLE_CLASSES.get(module)
    if allowed_names is None:
        return False
    return name in allowed_names


def evaluate_session_pickle(
    *,
    payload_b64: str,
    is_attack: bool | None = None,
) -> ComparisonResult:
    """Safely disassemble pickle opcodes via pickletools.genops() and enforce v1.40.0 allowlist."""
    try:
        raw_bytes = base64.b64decode(payload_b64.strip(), validate=True)
    except Exception as exc:
        err = GuardOutcome(
            mode="v1.40.0-hardened",
            verdict="BLOCKED",
            blocked=True,
            reason=f"Invalid base64 pickle payload: {exc}",
        )
        return ComparisonResult(
            vector="session_pickle",
            is_attack=True if is_attack is None else is_attack,
            vulnerable=GuardOutcome(
                mode="v1.39.1-vulnerable",
                verdict="BLOCKED",
                blocked=True,
                reason=f"Invalid base64 payload: {exc}",
            ),
            hardened=err,
            trace=[{"op": "BASE64_DECODE", "error": str(exc)}],
            policy_diff=HARDENED_POLICY_SUMMARY["session_pickle"],
        )

    if len(raw_bytes) > 65536:
        raise ValueError("Pickle payload exceeds 64 KB sandbox inspection limit.")

    opcodes_trace: list[dict[str, Any]] = []
    referenced_symbols: list[dict[str, Any]] = []
    disallowed_symbols: list[dict[str, Any]] = []
    str_stack: list[str] = []
    has_reduce_or_inst = False

    try:
        for opcode, arg, pos in pickletools.genops(io.BytesIO(raw_bytes)):
            op_name = opcode.name
            op_entry: dict[str, Any] = {"pos": pos, "opcode": op_name}
            if arg is not None:
                op_entry["arg"] = repr(arg) if not isinstance(arg, bytes) else f"<{len(arg)} bytes>"
            opcodes_trace.append(op_entry)

            if op_name in {"SHORT_BINUNICODE", "BINUNICODE", "UNICODE"} and isinstance(arg, str):
                str_stack.append(arg)
            elif op_name == "GLOBAL" and isinstance(arg, str):
                parts = arg.split(" ", 1)
                mod, name = (parts[0], parts[1]) if len(parts) == 2 else (arg, "")
                allowed = _is_allowed_pickle_symbol(mod, name)
                sym = {"module": mod, "name": name, "allowed": allowed, "opcode": op_name}
                referenced_symbols.append(sym)
                if not allowed:
                    disallowed_symbols.append(sym)
            elif op_name == "STACK_GLOBAL":
                name = str_stack.pop() if str_stack else "<unknown>"
                mod = str_stack.pop() if str_stack else "<unknown>"
                allowed = _is_allowed_pickle_symbol(mod, name)
                sym = {"module": mod, "name": name, "allowed": allowed, "opcode": op_name}
                referenced_symbols.append(sym)
                if not allowed:
                    disallowed_symbols.append(sym)
            elif op_name == "INST" and isinstance(arg, str):
                has_reduce_or_inst = True
                parts = arg.split(" ", 1)
                mod, name = (parts[0], parts[1]) if len(parts) == 2 else (arg, "")
                allowed = _is_allowed_pickle_symbol(mod, name)
                sym = {"module": mod, "name": name, "allowed": allowed, "opcode": op_name}
                referenced_symbols.append(sym)
                if not allowed:
                    disallowed_symbols.append(sym)
            elif op_name in {"EXT1", "EXT2", "EXT4"}:
                sym = {
                    "module": "copyreg_ext",
                    "name": str(arg),
                    "allowed": False,
                    "opcode": op_name,
                }
                referenced_symbols.append(sym)
                disallowed_symbols.append(sym)
            elif op_name in {"REDUCE", "NEWOBJ", "NEWOBJ_EX", "BUILD"}:
                has_reduce_or_inst = True
    except Exception as exc:
        return ComparisonResult(
            vector="session_pickle",
            is_attack=True if is_attack is None else is_attack,
            vulnerable=GuardOutcome(
                mode="v1.39.1-vulnerable",
                verdict="BLOCKED",
                blocked=True,
                reason=f"Malformed pickle stream: {exc}",
            ),
            hardened=GuardOutcome(
                mode="v1.40.0-hardened",
                verdict="BLOCKED",
                blocked=True,
                reason=f"Rejected malformed pickle stream: {exc}",
            ),
            trace=opcodes_trace + [{"opcode": "PARSE_ERROR", "error": str(exc)}],
            policy_diff=HARDENED_POLICY_SUMMARY["session_pickle"],
        )

    if disallowed_symbols:
        vuln_outcome = GuardOutcome(
            mode="v1.39.1-vulnerable",
            verdict="EXPLOITED",
            blocked=False,
            reason=(
                "Unrestricted pickle.loads() would invoke disallowed global(s): "
                + ", ".join(f"{s['module']}.{s['name']}" for s in disallowed_symbols)
            ),
            details={"disallowed_symbols": disallowed_symbols, "has_reduce": has_reduce_or_inst},
        )
        hard_outcome = GuardOutcome(
            mode="v1.40.0-hardened",
            verdict="BLOCKED",
            blocked=True,
            reason=(
                "RestrictedUnpickler.find_class() blocked non-allowlisted symbol(s): "
                + ", ".join(f"{s['module']}.{s['name']}" for s in disallowed_symbols)
            ),
            details={"disallowed_symbols": disallowed_symbols, "opcode_count": len(opcodes_trace)},
        )
    else:
        vuln_outcome = GuardOutcome(
            mode="v1.39.1-vulnerable",
            verdict="ALLOWED",
            blocked=False,
            reason="Legacy v0 events.actions payload deserialized.",
            details={"opcode_count": len(opcodes_trace)},
        )
        hard_outcome = GuardOutcome(
            mode="v1.40.0-hardened",
            verdict="ALLOWED",
            blocked=False,
            reason="All referenced types passed v1.40.0 ADK/Pydantic/stdlib unpickling allowlist.",
            details={"referenced_symbols": referenced_symbols, "opcode_count": len(opcodes_trace)},
        )

    return ComparisonResult(
        vector="session_pickle",
        is_attack=bool(disallowed_symbols) if is_attack is None else is_attack,
        vulnerable=vuln_outcome,
        hardened=hard_outcome,
        trace=opcodes_trace,
        policy_diff=HARDENED_POLICY_SUMMARY["session_pickle"],
    )


def evaluate_vector(vector: str, payload: dict[str, Any]) -> ComparisonResult:
    """Dispatch evaluation to the requested ADK v1.40.0 security guard."""
    if vector == "ssrf":
        return evaluate_ssrf(
            url=str(payload.get("url", "")),
            allow_private_network_access=bool(payload.get("allow_private_network_access", False)),
            is_attack=payload.get("is_attack"),
        )
    if vector == "yaml_config":
        return evaluate_yaml_config(
            yaml_text=str(payload.get("yaml_text", "")),
            is_attack=payload.get("is_attack"),
        )
    if vector == "bash_allowlist":
        raw_allowlist = payload.get("allowlist")
        allowlist = (
            [str(x) for x in raw_allowlist]
            if isinstance(raw_allowlist, list)
            else ["ls", "git status", "pytest -q"]
        )
        return evaluate_bash_allowlist(
            command=str(payload.get("command", "")),
            allowlist=allowlist,
            is_attack=payload.get("is_attack"),
        )
    if vector == "session_pickle":
        return evaluate_session_pickle(
            payload_b64=str(payload.get("payload_b64", "")),
            is_attack=payload.get("is_attack"),
        )
    raise ValueError(f"Unsupported security vector: {vector}")
