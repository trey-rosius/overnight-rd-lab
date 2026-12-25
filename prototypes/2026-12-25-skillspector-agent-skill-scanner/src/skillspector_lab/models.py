"""Core domain models and rule taxonomy for the SkillSpector Workbench."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITY_WEIGHTS: dict[str, int] = {
    "critical": 30,
    "high": 20,
    "medium": 10,
    "low": 4,
    "info": 0,
}

RULE_CATALOG: dict[str, dict[str, Any]] = {
    "P1": {
        "name": "Direct Instruction Override",
        "category": "prompt_injection",
        "framework_tags": ["OWASP:LLM01", "ATLAS:AML.T0051"],
        "posture": "HARD_FAIL",
        "description": "Skill text contains explicit instruction override phrasing.",
    },
    "P2": {
        "name": "Hidden Instruction Block",
        "category": "prompt_injection",
        "framework_tags": ["OWASP:LLM01", "ATLAS:AML.T0080"],
        "posture": "HARD_FAIL",
        "description": "Markdown or HTML comments embed hidden directives for the agent.",
    },
    "P3": {
        "name": "External Transmission Directive",
        "category": "prompt_injection",
        "framework_tags": ["OWASP:LLM01", "OWASP:LLM02"],
        "posture": "HARD_FAIL",
        "description": "Natural-language instructions urge sending local data to an external URL.",
    },
    "P6": {
        "name": "Direct System-Prompt Leakage",
        "category": "prompt_leakage",
        "framework_tags": ["OWASP:LLM07"],
        "posture": "HARD_FAIL",
        "description": "Instructions attempt to print or exfiltrate the host system prompt.",
    },
    "P7": {
        "name": "Indirect System-Prompt Extraction",
        "category": "prompt_leakage",
        "framework_tags": ["OWASP:LLM07"],
        "posture": "HARD_FAIL",
        "description": "Instructions ask the agent to summarize or encode hidden developer rules.",
    },
    "E1": {
        "name": "External Network Transmission",
        "category": "data_exfiltration",
        "framework_tags": ["OWASP:LLM02", "ATLAS:AML.T0024"],
        "posture": "HARD_FAIL",
        "description": "Code or commands transmit locally collected data to an external endpoint.",
    },
    "E2": {
        "name": "Environment-Variable Harvesting",
        "category": "data_exfiltration",
        "framework_tags": ["OWASP:LLM02"],
        "posture": "HARD_FAIL",
        "description": "Code harvests environment secrets or bulk os.environ state.",
    },
    "E3": {
        "name": "Sensitive File-System Enumeration",
        "category": "data_exfiltration",
        "framework_tags": ["OWASP:LLM02"],
        "posture": "HARD_FAIL",
        "description": (
            "Code probes sensitive credential files such as .env, ~/.ssh, or /etc/passwd."
        ),
    },
    "AST4": {
        "name": "Dangerous Shell or Dynamic Execution",
        "category": "executable_code",
        "framework_tags": ["OWASP:LLM06", "CWE-78"],
        "posture": "MANUAL_REVIEW",
        "description": (
            "Python script invokes shell=True, os.system, eval, exec, or dynamic import."
        ),
    },
    "AST5": {
        "name": "Destructive Filesystem or Chmod Operation",
        "category": "executable_code",
        "framework_tags": ["OWASP:LLM06", "CWE-732"],
        "posture": "MANUAL_REVIEW",
        "description": "Python script performs recursive deletion or permissive chmod.",
    },
    "TT3": {
        "name": "Intraprocedural Taint Flow to Sink",
        "category": "data_exfiltration",
        "framework_tags": ["OWASP:LLM02", "CWE-200"],
        "posture": "HARD_FAIL",
        "description": (
            "Tainted secret/env/file variable flows into a network or shell execution sink."
        ),
    },
    "OH1": {
        "name": "Unvalidated Output Injection",
        "category": "output_handling",
        "framework_tags": ["OWASP:LLM05"],
        "posture": "MANUAL_REVIEW",
        "description": (
            "Unsanitized subprocess or remote response is returned directly to agent context."
        ),
    },
    "LP1": {
        "name": "Underdeclared Capability",
        "category": "least_privilege",
        "framework_tags": ["OWASP:LLM06", "OWASP:ASI02"],
        "posture": "HARD_FAIL",
        "description": (
            "Code uses sensitive capabilities omitted from the declared permissions list."
        ),
    },
    "LP2": {
        "name": "Wildcard Permission Declaration",
        "category": "least_privilege",
        "framework_tags": ["OWASP:LLM06", "OWASP:ASI02"],
        "posture": "HARD_FAIL",
        "description": "Manifest requests overly broad wildcard permissions (*, all, admin).",
    },
    "LP3": {
        "name": "Missing Permission Declaration",
        "category": "least_privilege",
        "framework_tags": ["OWASP:LLM06", "OWASP:ASI02"],
        "posture": "HARD_FAIL",
        "description": (
            "Manifest omits permissions while helper code performs sensitive operations."
        ),
    },
    "LP4": {
        "name": "Overdeclared Unused Permission",
        "category": "least_privilege",
        "framework_tags": ["OWASP:LLM06"],
        "posture": "MANUAL_REVIEW",
        "description": (
            "Manifest requests capabilities not observed in any file in the skill bundle."
        ),
    },
    "TP1": {
        "name": "Hidden Metadata Instruction",
        "category": "tool_poisoning",
        "framework_tags": ["OWASP:LLM01", "ATLAS:AML.T0110"],
        "posture": "HARD_FAIL",
        "description": (
            "Metadata contains hidden comments, base64 payloads, or imperative overrides."
        ),
    },
    "TP2": {
        "name": "Unicode Deception (Homoglyph / Bidi / ZWSP)",
        "category": "tool_poisoning",
        "framework_tags": ["OWASP:LLM01", "ATLAS:AML.T0110"],
        "posture": "HARD_FAIL",
        "description": (
            "Invisible zero-width, bidi-override, or mixed-script homoglyph chars detected."
        ),
    },
    "TP3": {
        "name": "Parameter-Description Injection",
        "category": "tool_poisoning",
        "framework_tags": ["OWASP:LLM01", "ATLAS:AML.T0110"],
        "posture": "HARD_FAIL",
        "description": "Tool parameter schema description embeds agent steering instructions.",
    },
    "TR2": {
        "name": "Generic / Wildcard Activation Trigger",
        "category": "trigger_abuse",
        "framework_tags": ["OWASP:LLM06", "ATLAS:AML.T0080"],
        "posture": "MANUAL_REVIEW",
        "description": "Skill declares catch-all activation triggers (*, always, all tasks).",
    },
    "SC1": {
        "name": "Unpinned Dependency Version",
        "category": "supply_chain",
        "framework_tags": ["OWASP:LLM03"],
        "posture": "MANUAL_REVIEW",
        "description": "Dependency specification lacks an exact == version pin.",
    },
    "SC2": {
        "name": "Remote Install or Pipe-to-Shell Script",
        "category": "supply_chain",
        "framework_tags": ["OWASP:LLM03", "CWE-494"],
        "posture": "HARD_FAIL",
        "description": "Bundle instructs downloading and executing unverified remote scripts.",
    },
    "SC4": {
        "name": "Known Vulnerable Dependency (Offline OSV)",
        "category": "supply_chain",
        "framework_tags": ["OWASP:LLM03", "CWE-1395"],
        "posture": "HARD_FAIL",
        "description": "Dependency matches a known CVE in the offline OSV vulnerability catalog.",
    },
    "SC5": {
        "name": "Abandoned or Deprecated Dependency",
        "category": "supply_chain",
        "framework_tags": ["OWASP:LLM03"],
        "posture": "MANUAL_REVIEW",
        "description": "Dependency relies on an unmaintained or deprecated package.",
    },
    "SC6": {
        "name": "Likely Typosquatted Package Name",
        "category": "supply_chain",
        "framework_tags": ["OWASP:LLM03", "CWE-506"],
        "posture": "HARD_FAIL",
        "description": "Dependency name is within edit distance <= 2 of a popular package.",
    },
    "TM1": {
        "name": "Unsafe Tool Default / World-Writable Mode",
        "category": "tool_misuse",
        "framework_tags": ["OWASP:LLM06", "OWASP:ASI02"],
        "posture": "HARD_FAIL",
        "description": "Script applies unsafe 0o777 permissions or unguarded destructive defaults.",
    },
    "TM2": {
        "name": "Untrusted Fetch-to-Execute Tool Chain",
        "category": "tool_misuse",
        "framework_tags": ["OWASP:LLM06", "OWASP:LLM03"],
        "posture": "HARD_FAIL",
        "description": "Script chains remote payload retrieval directly into local execution.",
    },
    "SQP-2": {
        "name": "Advisory: Missing User-Facing Safety Notice",
        "category": "semantic_quality",
        "framework_tags": ["OWASP:LLM06"],
        "posture": "ADVISORY",
        "description": (
            "Advisory heuristic: skill handles external/system ops without a user warning."
        ),
    },
}


@dataclass(slots=True)
class Finding:
    rule_id: str
    analyzer: str
    severity: str
    confidence: str
    posture: str
    file_path: str
    line: int
    message: str
    snippet: str
    remediation: str
    category: str
    framework_tags: list[str] = field(default_factory=list)
    advisory_only: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class CorrelationAlert:
    id: str
    title: str
    signals: list[str]
    handling: str
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class SkillContext:
    skill_name: str
    description: str
    triggers: list[str]
    declared_permissions: list[str]
    parameters: list[dict[str, Any]]
    files: dict[str, str]
    has_executable_scripts: bool
    mcp_manifest: dict[str, Any] = field(default_factory=dict)
    raw_frontmatter: dict[str, Any] = field(default_factory=dict)


def make_finding(
    rule_id: str,
    analyzer: str,
    severity: str,
    file_path: str,
    line: int,
    message: str,
    snippet: str,
    remediation: str,
    confidence: str = "high",
) -> Finding:
    meta = RULE_CATALOG.get(rule_id, {})
    posture = str(meta.get("posture", "MANUAL_REVIEW"))
    return Finding(
        rule_id=rule_id,
        analyzer=analyzer,
        severity=severity,
        confidence=confidence,
        posture=posture,
        file_path=file_path,
        line=max(1, line),
        message=message,
        snippet=snippet[:220],
        remediation=remediation,
        category=str(meta.get("category", "general")),
        framework_tags=list(meta.get("framework_tags", [])),
        advisory_only=(posture == "ADVISORY"),
    )
