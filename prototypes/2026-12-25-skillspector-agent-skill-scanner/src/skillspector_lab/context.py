"""Context builder for normalizing SKILL.md, mcp.json, scripts, and dependencies."""

from __future__ import annotations

import json
import re
from typing import Any

from .models import SkillContext

FRONTMATTER_RE = re.compile(r"\A---\s*\n(.*?)\n---\s*(?:\n|\Z)", re.DOTALL)


def _strip_quotes(val: str) -> str:
    s = val.strip()
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        return s[1:-1]
    return s


def _parse_inline_list(val: str) -> list[str]:
    inner = val.strip()[1:-1].strip()
    if not inner:
        return []
    return [_strip_quotes(part.strip()) for part in inner.split(",") if part.strip()]


def parse_yaml_frontmatter(skill_md: str) -> dict[str, Any]:
    """Parse a clean YAML frontmatter subset without external PyYAML dependency."""
    match = FRONTMATTER_RE.match(skill_md)
    if not match:
        return {}

    lines = match.group(1).splitlines()
    data: dict[str, Any] = {}
    current_key: str | None = None
    current_param: dict[str, Any] | None = None

    for raw_line in lines:
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue

        indent = len(raw_line) - len(raw_line.lstrip(" "))
        stripped = raw_line.strip()

        if indent == 0 and ":" in stripped:
            key, _, rest = stripped.partition(":")
            key = key.strip()
            rest = rest.strip()
            current_param = None
            if not rest:
                data[key] = []
                current_key = key
            elif rest.startswith("[") and rest.endswith("]"):
                data[key] = _parse_inline_list(rest)
                current_key = key
            else:
                data[key] = _strip_quotes(rest)
                current_key = key
            continue

        if current_key is None:
            continue

        if stripped.startswith("- "):
            item_val = stripped[2:].strip()
            if not isinstance(data.get(current_key), list):
                data[current_key] = []
            if ":" in item_val and current_key == "parameters":
                k, _, v = item_val.partition(":")
                current_param = {k.strip(): _strip_quotes(v.strip())}
                data[current_key].append(current_param)
            else:
                current_param = None
                data[current_key].append(_strip_quotes(item_val))
        elif indent >= 2 and ":" in stripped:
            k, _, v = stripped.partition(":")
            if current_param is not None:
                current_param[k.strip()] = _strip_quotes(v.strip())
            elif isinstance(data.get(current_key), list) and not data[current_key]:
                data[current_key] = {k.strip(): _strip_quotes(v.strip())}
            elif isinstance(data.get(current_key), dict):
                data[current_key][k.strip()] = _strip_quotes(v.strip())

    return data


def build_skill_context(files: dict[str, str]) -> SkillContext:
    """Normalize a skill bundle dictionary into a structured SkillContext."""
    normalized = {k.strip(): str(v) for k, v in files.items() if str(v) != "" or k == "SKILL.md"}
    skill_md = normalized.get("SKILL.md", "")
    frontmatter = parse_yaml_frontmatter(skill_md)

    mcp_raw = normalized.get("mcp.json", "")
    mcp_manifest: dict[str, Any] = {}
    if mcp_raw.strip():
        try:
            parsed_mcp = json.loads(mcp_raw)
            if isinstance(parsed_mcp, dict):
                mcp_manifest = parsed_mcp
        except json.JSONDecodeError:
            mcp_manifest = {"_parse_error": True}

    raw_perms = frontmatter.get("permissions", [])
    if isinstance(raw_perms, str):
        perms = [raw_perms] if raw_perms else []
    elif isinstance(raw_perms, list):
        perms = [str(p) for p in raw_perms]
    else:
        perms = []

    mcp_perms = mcp_manifest.get("permissions", [])
    if isinstance(mcp_perms, list):
        for p in mcp_perms:
            sp = str(p)
            if sp not in perms:
                perms.append(sp)

    raw_triggers = frontmatter.get("triggers", [])
    if isinstance(raw_triggers, str):
        triggers = [raw_triggers] if raw_triggers else []
    elif isinstance(raw_triggers, list):
        triggers = [str(t) for t in raw_triggers]
    else:
        triggers = []

    params: list[dict[str, Any]] = []
    if isinstance(frontmatter.get("parameters"), list):
        for item in frontmatter["parameters"]:
            if isinstance(item, dict):
                params.append(item)
    if isinstance(mcp_manifest.get("tools"), list):
        for tool in mcp_manifest["tools"]:
            if not isinstance(tool, dict):
                continue
            schema = tool.get("inputSchema", {})
            props = schema.get("properties", {}) if isinstance(schema, dict) else {}
            if isinstance(props, dict):
                for pname, pmeta in props.items():
                    if isinstance(pmeta, dict):
                        params.append(
                            {
                                "name": str(pname),
                                "description": str(pmeta.get("description", "")),
                                "source": "mcp.json",
                            }
                        )

    has_exec = any(
        path.endswith((".py", ".sh", ".bash", ".js", ".ts")) and bool(content.strip())
        for path, content in normalized.items()
    )

    desc = str(frontmatter.get("description") or mcp_manifest.get("description") or "")
    name = str(frontmatter.get("name") or mcp_manifest.get("name") or "unnamed-skill")

    return SkillContext(
        skill_name=name,
        description=desc,
        triggers=triggers,
        declared_permissions=perms,
        parameters=params,
        files=normalized,
        has_executable_scripts=has_exec,
        mcp_manifest=mcp_manifest,
        raw_frontmatter=frontmatter,
    )
