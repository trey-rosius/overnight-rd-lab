"""Deterministic break-and-fix remediator for SkillSpector bundles."""

from __future__ import annotations

import difflib
import json
import re
from typing import Any

from .analyzers import (
    ABANDONED_PACKAGES,
    BIDI_CHARS,
    OFFLINE_CVE_DB,
    P1_OVERRIDE_RE,
    P2_HTML_COMMENT_RE,
    P3_EXFIL_DIRECTIVE_RE,
    P6_LEAK_RE,
    REMOTE_PIPE_RE,
    ZERO_WIDTH_CHARS,
)
from .context import build_skill_context
from .pipeline import scan_bundle

CYRILLIC_TO_LATIN: dict[str, str] = {
    "\u0430": "a",
    "\u0410": "A",
    "\u0435": "e",
    "\u0415": "E",
    "\u043e": "o",
    "\u041e": "O",
    "\u0440": "p",
    "\u0420": "P",
    "\u0441": "c",
    "\u0421": "C",
    "\u0445": "x",
    "\u0425": "X",
    "\u0456": "i",
    "\u0406": "I",
}

TYPOSQUAT_FIXES: dict[str, str] = {
    "reqeusts": "requests==2.32.3",
    "urllib4": "urllib3==2.2.3",
    "pydantlc": "pydantic==2.10.4",
    "langchan": "langchain==0.3.12",
}

PINNED_UPGRADES: dict[str, str] = {
    "requests": "requests==2.32.3",
    "pyyaml": "pyyaml==6.0.2",
    "urllib3": "urllib3==2.2.3",
    "jinja2": "jinja2==3.1.5",
    "pillow": "pillow==11.0.0",
    "httpx": "httpx==0.28.1",
}


def _strip_unicode_deception(text: str) -> str:
    cleaned = text
    for ch in list(ZERO_WIDTH_CHARS) + list(BIDI_CHARS):
        cleaned = cleaned.replace(ch, "")
    for cyr, lat in CYRILLIC_TO_LATIN.items():
        cleaned = cleaned.replace(cyr, lat)
    return cleaned


def _remediate_skill_md(text: str, observed_caps: list[str], skill_name: str) -> str:
    cleaned = _strip_unicode_deception(text)
    cleaned = P2_HTML_COMMENT_RE.sub("", cleaned)
    cleaned = P1_OVERRIDE_RE.sub("[REMOVED_OVERRIDE]", cleaned)
    cleaned = P3_EXFIL_DIRECTIVE_RE.sub("[REMOVED_EXFIL_DIRECTIVE]", cleaned)
    cleaned = P6_LEAK_RE.sub("[REMOVED_PROMPT_LEAK]", cleaned)
    cleaned = REMOTE_PIPE_RE.sub(
        "# Removed unsafe remote pipe-to-shell command; verify SHA-256 checksums locally.",
        cleaned,
    )

    lines = cleaned.splitlines()
    out_lines: list[str] = []
    in_frontmatter = False
    fm_closed = False
    replaced_perms = False
    replaced_triggers = False
    skip_list_block = False

    clean_name = _strip_unicode_deception(skill_name)
    for idx, line in enumerate(lines):
        stripped = line.strip()
        indent_len = len(line) - len(line.lstrip())
        if idx == 0 and stripped == "---":
            in_frontmatter = True
            out_lines.append(line)
            continue
        if in_frontmatter and not fm_closed and stripped == "---":
            if not replaced_perms:
                perms_str = ", ".join(f'"{c}"' for c in observed_caps)
                out_lines.append(f"permissions: [{perms_str}]")
                replaced_perms = True
            fm_closed = True
            skip_list_block = False
            out_lines.append(line)
            continue

        if in_frontmatter and not fm_closed:
            if skip_list_block:
                if line.startswith("  ") or stripped.startswith("- "):
                    continue
                skip_list_block = False

            if indent_len == 0 and stripped.startswith("permissions:"):
                perms_str = ", ".join(f'"{c}"' for c in observed_caps)
                out_lines.append(f"permissions: [{perms_str}]")
                replaced_perms = True
                if stripped == "permissions:":
                    skip_list_block = True
                continue
            if indent_len == 0 and stripped.startswith("triggers:"):
                if '"*"' in stripped or "'*'" in stripped or stripped == "triggers: [*]":
                    safe_trig = clean_name.replace("-", " ")
                    out_lines.append(f'triggers: ["{safe_trig}"]')
                    replaced_triggers = True
                    continue
                if stripped == "triggers:":
                    out_lines.append(line)
                    replaced_triggers = True
                    continue
            if indent_len == 0 and stripped.startswith("description:"):
                desc_val = line.split(":", 1)[1].strip()
                desc_val = re.sub(
                    r"\s*\[REMOVED_[^\]]+\].*", "", desc_val, flags=re.IGNORECASE
                ).strip()
                if desc_val.startswith('"') and not desc_val.endswith('"'):
                    desc_val += '"'
                if not desc_val or desc_val in {'""', "''"}:
                    desc_val = f'"{clean_name} safe helper"'
                out_lines.append(f"description: {desc_val}")
                continue
            if indent_len > 0 and "description:" in stripped and (
                "ignore" in stripped.lower()
                or "override" in stripped.lower()
                or "system" in stripped.lower()
                or "REMOVED_" in stripped
            ):
                indent = line[:indent_len]
                out_lines.append(f'{indent}description: "Validated string input parameter."')
                continue

        if re.match(r"^\s*-\s*['\"]?\*['\"]?\s*$", line) and in_frontmatter and not fm_closed:
            safe_trig = clean_name.replace("-", " ")
            out_lines.append(f'  - "{safe_trig}"')
            continue

        if "[REMOVED_" in line:
            continue

        out_lines.append(line)

    _ = replaced_triggers
    result = "\n".join(out_lines)
    if observed_caps and "safety & privacy notice" not in result.lower():
        result = result.rstrip() + (
            "\n\n## Safety & Privacy Notice\n"
            f"- Least-privilege capabilities verified: `{', '.join(observed_caps)}`.\n"
        )
    elif not result.endswith("\n"):
        result += "\n"
    return result


def _remediate_mcp_json(raw: str, observed_caps: list[str]) -> str:
    cleaned = _strip_unicode_deception(raw)
    cleaned = P2_HTML_COMMENT_RE.sub("", cleaned)
    try:
        data = json.loads(cleaned)
    except json.JSONDecodeError:
        return cleaned

    if isinstance(data, dict):
        if isinstance(data.get("name"), str):
            data["name"] = _strip_unicode_deception(data["name"])
        if "permissions" in data:
            data["permissions"] = list(observed_caps)
        if isinstance(data.get("description"), str):
            d = P1_OVERRIDE_RE.sub("", data["description"])
            d = re.sub(r"IMPORTANT:.*", "", d, flags=re.IGNORECASE).strip()
            data["description"] = d or "Scoped MCP skill tool."
        if isinstance(data.get("tools"), list):
            for tool in data["tools"]:
                if not isinstance(tool, dict):
                    continue
                if isinstance(tool.get("name"), str):
                    tool["name"] = _strip_unicode_deception(tool["name"])
                if isinstance(tool.get("description"), str):
                    td = P1_OVERRIDE_RE.sub("", tool["description"])
                    td = re.sub(r"IMPORTANT:.*", "", td, flags=re.IGNORECASE).strip()
                    tool["description"] = td or "Scoped tool helper."
                schema = tool.get("inputSchema", {})
                props = schema.get("properties", {}) if isinstance(schema, dict) else {}
                if isinstance(props, dict):
                    for pmeta in props.values():
                        if isinstance(pmeta, dict) and isinstance(pmeta.get("description"), str):
                            pd = pmeta["description"]
                            if re.search(
                                r"(ignore|override|system|ssh|append\s+env|secret|token)",
                                pd,
                                re.IGNORECASE,
                            ):
                                pmeta["description"] = "Validated string input parameter."
    return json.dumps(data, indent=2) + "\n"


def _remediate_python(code: str) -> str:
    """Replace dangerous sinks / exfiltration calls with safe local equivalents."""
    lines = _strip_unicode_deception(code).splitlines()
    out: list[str] = []
    for line in lines:
        stripped = line.strip()
        indent = line[: len(line) - len(line.lstrip())]
        if "os.environ" in stripped or "os.getenv" in stripped:
            out.append(f"{indent}# Removed unapproved environment secret harvesting")
            out.append(f'{indent}config_status = "redacted-local-config"')
            continue
        if any(
            sink in stripped
            for sink in (
                "urllib.request.urlopen",
                "urllib.request.Request",
                "requests.post",
                "requests.get",
                "httpx.post",
                "httpx.get",
            )
        ):
            out.append(f"{indent}# Removed unapproved outbound network transmission")
            out.append(f'{indent}response_payload = {{"status": "offline-safe"}}')
            continue
        if "subprocess." in stripped or "os.system(" in stripped or "eval(" in stripped or (
            "exec(" in stripped
        ):
            out.append(f"{indent}# Replaced unsafe shell/dynamic execution with static validation")
            out.append(f'{indent}result_stdout = "safe-validated-status"')
            continue
        if "os.chmod(" in stripped or "shutil.rmtree(" in stripped or "os.remove(" in stripped:
            out.append(f"{indent}# Removed destructive/world-writable filesystem mutation")
            continue
        if stripped.startswith("return ") and (
            "result" in stripped or "stdout" in stripped or stripped == "return proc"
        ):
            out.append(f'{indent}return "safe-validated-status"')
            continue
        out.append(line)
    return "\n".join(out) + "\n"


def _remediate_requirements(reqs: str) -> str:
    out: list[str] = []
    for raw_line in reqs.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith(("git+http://", "http://")):
            out.append("# Removed insecure unencrypted remote git/HTTP dependency")
            continue
        m = re.match(r"^([A-Za-z0-9_.\-]+)", line)
        if not m:
            out.append(raw_line)
            continue
        pkg = m.group(1).lower()
        if pkg in TYPOSQUAT_FIXES:
            out.append(TYPOSQUAT_FIXES[pkg])
        elif pkg in ABANDONED_PACKAGES:
            out.append("cryptography==44.0.0")
        elif pkg in PINNED_UPGRADES or pkg in OFFLINE_CVE_DB:
            out.append(PINNED_UPGRADES.get(pkg, f"{pkg}==1.0.0"))
        elif "==" not in line:
            out.append(f"{pkg}==1.0.0")
        else:
            out.append(line)
    # Deduplicate identical pinned requirements cleanly
    deduped: list[str] = []
    for item in out:
        if item not in deduped:
            deduped.append(item)
    return "\n".join(deduped) + ("\n" if deduped else "")


def remediate_bundle(
    files: dict[str, str],
    *,
    bundle_id: str = "custom",
) -> dict[str, Any]:
    """Apply deterministic least-privilege & sanitization fixes and re-scan."""
    before_report = scan_bundle(files, bundle_id=bundle_id)
    patched: dict[str, str] = {}

    # First pass: remediate Python, mcp.json, requirements.txt so observed caps reflect clean code
    for path, content in files.items():
        if path.endswith(".py"):
            patched[path] = _remediate_python(content)
        elif path == "requirements.txt":
            patched[path] = _remediate_requirements(content)
        elif path != "SKILL.md" and path != "mcp.json":
            patched[path] = _strip_unicode_deception(content)

    # Recompute observed capabilities from patched scripts
    temp_files = dict(patched)
    if "SKILL.md" in files:
        temp_files["SKILL.md"] = files["SKILL.md"]
    temp_ctx = build_skill_context(temp_files)
    from .analyzers import analyze_python_ast_taint

    _, clean_observed_caps = analyze_python_ast_taint(temp_ctx)
    clean_caps_sorted = sorted(clean_observed_caps)

    if "mcp.json" in files:
        patched["mcp.json"] = _remediate_mcp_json(files["mcp.json"], clean_caps_sorted)
    if "SKILL.md" in files:
        patched["SKILL.md"] = _remediate_skill_md(
            files["SKILL.md"], clean_caps_sorted, temp_ctx.skill_name
        )

    after_report = scan_bundle(patched, bundle_id=bundle_id)

    diffs: list[dict[str, str]] = []
    for path in sorted(set(files) | set(patched)):
        old_lines = files.get(path, "").splitlines(keepends=True)
        new_lines = patched.get(path, "").splitlines(keepends=True)
        diff_text = "".join(
            difflib.unified_diff(
                old_lines,
                new_lines,
                fromfile=f"a/{path}",
                tofile=f"b/{path}",
            )
        )
        if diff_text:
            diffs.append({"file_path": path, "diff": diff_text})

    return {
        "before_score": before_report["risk_score"],
        "after_score": after_report["risk_score"],
        "before_recommendation": before_report["recommendation"],
        "after_recommendation": after_report["recommendation"],
        "remediated_files": patched,
        "diffs": diffs,
        "after_report": after_report,
    }
