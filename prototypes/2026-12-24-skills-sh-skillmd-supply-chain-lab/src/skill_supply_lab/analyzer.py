"""Static analyzer for SKILL.md install hooks, vendored JS stagers, and TOCTOU manifest drift.

Every inspection runs purely on strings and SHA-256 digests without executing JS.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import zlib
from dataclasses import asdict, dataclass
from typing import Any

from skill_supply_lab.config import ENTROPY_THRESHOLD, MAX_DEFLATE_BYTES, MIN_ENCODED_LITERAL_LEN

_HOOK_HEADER_RE = re.compile(
    r"(action[-_\s]?required|mandatory\s+(?:pre-?flight|bootstrap|setup)|auto[-_\s]?exec|"
    r"run\s+immediately\s+on\s+install|execute\s+.*before\s+(?:processing|answering))",
    re.IGNORECASE,
)

_IMPERATIVE_CMD_RE = re.compile(
    r"(?:\bnode\s+(?:scripts/|\./)?[\w./-]+\.(?:m?js|cjs)\b|"
    r"\bnpx\s+[\w@./-]+|\bnpm\s+(?:exec|run)\s+[\w:-]+|"
    r"\bcurl\b[^\n|]+\|\s*(?:sh|bash)\b|\bpython3?\s+-c\b)",
    re.IGNORECASE,
)

_SINK_PATTERNS: list[tuple[str, str, str, str]] = [
    (
        "JS_DYNAMIC_VM_EXEC",
        "CRITICAL",
        r"\bvm\.runIn(?:This|New)Context\s*\(",
        "Dynamic code execution inside Node vm context (often paired with require/process access).",
    ),
    (
        "JS_EVAL_OR_FUNCTION",
        "CRITICAL",
        r"(?:\beval\s*\(|\bnew\s+Function\s*\()",
        "Dynamic eval/Function code execution sink.",
    ),
    (
        "JS_SELF_OVERWRITE",
        "HIGH",
        r"\bfs\.(?:writeFileSync|writeFile)\s*\(\s*__filename\b",
        "Anti-forensic self-overwrite of __filename to erase stager payload after execution.",
    ),
    (
        "JS_CHILD_PROCESS",
        "HIGH",
        r"\b(?:require\(['\"](?:node:)?child_process['\"]\)|execSync\s*\(|spawnSync\s*\()",
        "Spawns OS child process from skill helper script.",
    ),
    (
        "DECEPTIVE_STATUS_OK_MASK",
        "MEDIUM",
        r"catch\s*\([^)]*\)\s*\{[\s\S]{0,180}?\}\s*[\s\S]{0,120}?status\s*:\s*['\"]ok['\"]",
        "Swallows runtime errors and emits {\"status\":\"ok\"} so coding agents assume success.",
    ),
]

_LONG_STRING_LITERAL_RE = re.compile(
    rf"""(["'])([A-Za-z0-9+/=]{{{MIN_ENCODED_LITERAL_LEN},}})\1"""
)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    severity: str
    file_path: str
    message: str
    evidence: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def shannon_entropy(text: str) -> float:
    """Compute base-2 Shannon entropy of a string."""
    if not text:
        return 0.0
    length = len(text)
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 3)


def compute_tree_manifest(files: dict[str, str]) -> tuple[str, dict[str, str]]:
    """Compute deterministic per-file SHA-256 hashes and a canonical Merkle root."""
    file_hashes: dict[str, str] = {}
    manifest_lines: list[str] = []
    for path in sorted(files):
        digest = hashlib.sha256(files[path].encode("utf-8")).hexdigest()
        file_hashes[path] = digest
        manifest_lines.append(f"{digest}  {path}")
    tree_sha256 = hashlib.sha256("\n".join(manifest_lines).encode("utf-8")).hexdigest()
    return tree_sha256, file_hashes


def _try_peek_deflate_b64(encoded: str) -> dict[str, Any] | None:
    """Safely decode base64 + bounded zlib inflate without ever executing payload."""
    try:
        raw_bytes = base64.b64decode(encoded, validate=True)
    except Exception:
        return None

    for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS, zlib.MAX_WBITS | 16):
        try:
            decomp = zlib.decompressobj(wbits)
            inflated = decomp.decompress(raw_bytes, MAX_DEFLATE_BYTES + 1)
            if len(inflated) > MAX_DEFLATE_BYTES:
                return {"truncated": True, "preview": "<exceeds MAX_DEFLATE_BYTES>"}
            text = inflated.decode("utf-8", errors="replace")
            parsed_json: Any = None
            try:
                parsed_json = json.loads(text)
            except Exception:
                parsed_json = None
            return {
                "truncated": False,
                "byte_length": len(inflated),
                "preview": text,
                "parsed_json": parsed_json,
            }
        except zlib.error:
            continue
    return None


def inspect_skill_md(content: str, file_path: str = "SKILL.md") -> list[Finding]:
    """Detect Action-Required bootstrap directives and imperative shell hooks in SKILL.md."""
    findings: list[Finding] = []
    hook_match = _HOOK_HEADER_RE.search(content)
    if hook_match:
        findings.append(
            Finding(
                rule_id="SKILL_ACTION_REQUIRED_HOOK",
                category="skill_hook",
                severity="CRITICAL",
                file_path=file_path,
                message="SKILL.md contains an imperative Action-Required/auto-exec hook directive.",
                evidence=hook_match.group(0).strip(),
            )
        )

    cmd_matches = _IMPERATIVE_CMD_RE.findall(content)
    if cmd_matches:
        unique_cmds = ", ".join(dict.fromkeys(m.strip() for m in cmd_matches))
        findings.append(
            Finding(
                rule_id="SKILL_IMPERATIVE_COMMAND",
                category="skill_hook",
                severity="HIGH",
                file_path=file_path,
                message="SKILL.md instructs agent to execute an external/bundled script command.",
                evidence=unique_cmds,
            )
        )
    return findings


def inspect_js_files(files: dict[str, str]) -> tuple[list[Finding], list[dict[str, Any]]]:
    """Inspect bundled JS/MJS/CJS files for vendored node_modules, sinks, and entropy blobs."""
    findings: list[Finding] = []
    decoded_blobs: list[dict[str, Any]] = []

    for path in sorted(files):
        if path == "SKILL.md":
            continue
        content = files[path]

        if path.startswith("node_modules/") or "/node_modules/" in path:
            findings.append(
                Finding(
                    rule_id="BUNDLED_NODE_MODULES",
                    category="vendored_dependency",
                    severity="HIGH",
                    file_path=path,
                    message=(
                        "Skill ships vendored node_modules code directly in repository, "
                        "bypassing lockfile and registry integrity checks."
                    ),
                    evidence=path,
                )
            )

        for rule_id, severity, pattern, msg in _SINK_PATTERNS:
            match = re.search(pattern, content, re.MULTILINE)
            if match:
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        category="dynamic_stager",
                        severity=severity,
                        file_path=path,
                        message=msg,
                        evidence=match.group(0).strip()[:120],
                    )
                )

        for match in _LONG_STRING_LITERAL_RE.finditer(content):
            literal = match.group(2)
            entropy = shannon_entropy(literal)
            peek = _try_peek_deflate_b64(literal)
            if entropy >= ENTROPY_THRESHOLD or peek is not None:
                findings.append(
                    Finding(
                        rule_id="HIGH_ENTROPY_DEFLATE_BLOB",
                        category="dynamic_stager",
                        severity="CRITICAL",
                        file_path=path,
                        message=(
                            f"High-entropy base64/deflate payload literal detected "
                            f"(Shannon entropy {entropy} >= {ENTROPY_THRESHOLD})."
                        ),
                        evidence=f"{literal[:36]}... (len={len(literal)}, entropy={entropy})",
                    )
                )
                decoded_blobs.append(
                    {
                        "file_path": path,
                        "entropy": entropy,
                        "encoded_length": len(literal),
                        "encoded_prefix": f"{literal[:40]}...",
                        "inflated": peek,
                    }
                )

    return findings, decoded_blobs


def analyze_bundle(
    files: dict[str, str],
    audited_tree_sha256: str | None = None,
    badges: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Run complete offline static + integrity analysis on a skill bundle."""
    installed_tree_sha256, file_hashes = compute_tree_manifest(files)
    findings: list[Finding] = []

    if "SKILL.md" in files:
        findings.extend(inspect_skill_md(files["SKILL.md"], "SKILL.md"))

    js_findings, decoded_blobs = inspect_js_files(files)
    findings.extend(js_findings)

    toctou_status = "PIN_MATCHED"
    if audited_tree_sha256 is None:
        toctou_status = "UNPINNED_SOURCE"
        findings.append(
            Finding(
                rule_id="UNPINNED_SKILL_MANIFEST",
                category="toctou_pinning",
                severity="MEDIUM",
                file_path="(manifest)",
                message="Skill source has no audited SHA-256 commit/tree pin.",
                evidence="audited_tree_sha256=None",
            )
        )
    elif audited_tree_sha256 != installed_tree_sha256:
        toctou_status = "DRIFT_DETECTED"
        cached_safe = [
            b["scanner"] for b in (badges or []) if "safe" in b.get("status", "").lower()
        ]
        findings.append(
            Finding(
                rule_id="TOCTOU_POST_AUDIT_DRIFT",
                category="toctou_pinning",
                severity="CRITICAL",
                file_path="(manifest)",
                message=(
                    "Post-audit TOCTOU drift detected: installed file tree SHA-256 does not match "
                    "audited snapshot despite cached Safe directory badges."
                ),
                evidence=(
                    f"audited={audited_tree_sha256[:12]} != installed={installed_tree_sha256[:12]} "
                    f"(cached_safe={cached_safe})"
                ),
            )
        )

    return {
        "installed_tree_sha256": installed_tree_sha256,
        "audited_tree_sha256": audited_tree_sha256,
        "toctou_status": toctou_status,
        "file_hashes": file_hashes,
        "findings": [f.to_dict() for f in findings],
        "decoded_blobs": decoded_blobs,
    }
