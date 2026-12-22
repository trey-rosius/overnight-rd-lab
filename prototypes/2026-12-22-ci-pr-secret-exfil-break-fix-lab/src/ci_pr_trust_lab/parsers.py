"""Zero-dependency deterministic parsers for Actions YAML, pyproject.toml, and previews."""

from __future__ import annotations

import ast
import json
import re
import tomllib
from typing import Any

SECRET_REF_RE = re.compile(r"\$\{\{\s*secrets\.([A-Za-z0-9_]+)\s*\}\}")
WORKFLOW_RUN_REF_RE = re.compile(
    r"github\.event\.workflow_run\.(head_sha|head_branch|head_repository|pull_requests)"
)
PR_HEAD_REF_RE = re.compile(
    r"github\.event\.pull_request\.head\.(sha|ref|repo)"
)
PIP_INSTALL_RE = re.compile(
    r"\b(?:pip|pip3|uv\s+pip)\s+(?:install|wheel)\b|\bpython3?\s+-m\s+(?:pip\s+install|build)\b"
)

STANDARD_BUILD_BACKENDS = frozenset(
    {
        "setuptools.build_meta",
        "setuptools.build_meta:__legacy__",
        "hatchling.build",
        "flit_core.buildapi",
        "poetry.core.masonry.api",
        "pdm.backend",
        "maturin",
        "scikit_build_core.build",
        "mesonpy",
    }
)


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif (
            ch == "#"
            and not in_single
            and not in_double
            and (idx == 0 or line[idx - 1].isspace())
        ):
            return line[:idx].rstrip()
    return line.rstrip()


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val:
        return ""
    if (val.startswith('"') and val.endswith('"')) or (
        val.startswith("'") and val.endswith("'")
    ):
        return val[1:-1]
    lower = val.lower()
    if lower == "true":
        return True
    if lower == "false":
        return False
    if lower in {"null", "~"}:
        return None
    if val == "{}":
        return {}
    if val == "[]":
        return []
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in _split_inline_csv(inner)]
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    if re.fullmatch(r"-?\d+\.\d+", val):
        return float(val)
    return val


def _split_inline_csv(inner: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    in_single = False
    in_double = False
    for ch in inner:
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "," and not in_single and not in_double:
            parts.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())
    return parts


def _split_key_value(content: str) -> tuple[str, str] | None:
    in_single = False
    in_double = False
    for idx, ch in enumerate(content):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif (
            ch == ":"
            and not in_single
            and not in_double
            and (idx + 1 == len(content) or content[idx + 1].isspace())
        ):
            key = content[:idx].strip().strip("'\"")
            rest = content[idx + 1 :].strip()
            return key, rest
    return None


def parse_simple_yaml(text: str) -> dict[str, Any]:
    """Parse an indentation-structured YAML subset into Python dicts/lists."""
    raw_lines = text.splitlines()
    tokens: list[tuple[int, str]] = []
    i = 0
    while i < len(raw_lines):
        cleaned = _strip_comment(raw_lines[i])
        if not cleaned.strip():
            i += 1
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokens.append((indent, cleaned.lstrip(" ")))
        i += 1

    if not tokens:
        return {}

    def parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        if idx >= len(tokens):
            return {}, idx
        indent, content = tokens[idx]
        if content.startswith("- ") or content == "-":
            return parse_list(idx, indent)
        return parse_dict(idx, indent)

    def parse_dict(idx: int, base_indent: int) -> tuple[dict[str, Any], int]:
        out: dict[str, Any] = {}
        while idx < len(tokens):
            indent, content = tokens[idx]
            if indent < base_indent:
                break
            if indent > base_indent and not out:
                base_indent = indent
            if content.startswith("- "):
                break
            kv = _split_key_value(content)
            if kv is None:
                idx += 1
                continue
            key, rest = kv
            idx += 1
            if rest in {"|", "|-", ">", ">-"}:
                block_lines: list[str] = []
                block_indent: int | None = None
                while idx < len(tokens):
                    n_indent, n_content = tokens[idx]
                    if n_indent <= base_indent:
                        break
                    if block_indent is None:
                        block_indent = n_indent
                    pad = " " * max(0, n_indent - block_indent)
                    block_lines.append(f"{pad}{n_content}")
                    idx += 1
                out[key] = "\n".join(block_lines)
            elif rest == "":
                if idx < len(tokens) and tokens[idx][0] > indent:
                    val, idx = parse_block(idx, tokens[idx][0])
                    out[key] = val
                else:
                    out[key] = {}
            else:
                out[key] = _parse_scalar(rest)
        return out, idx

    def parse_list(idx: int, list_indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        while idx < len(tokens):
            indent, content = tokens[idx]
            if indent < list_indent or not (content.startswith("- ") or content == "-"):
                break
            after_dash = content[2:].strip() if content.startswith("- ") else ""
            idx += 1
            if after_dash == "":
                if idx < len(tokens) and tokens[idx][0] > indent:
                    val, idx = parse_block(idx, tokens[idx][0])
                    items.append(val)
                else:
                    items.append(None)
                continue

            kv = _split_key_value(after_dash)
            if kv is not None:
                key, rest = kv
                item_dict: dict[str, Any] = {}
                if rest in {"|", "|-", ">", ">-"}:
                    block_lines: list[str] = []
                    block_indent: int | None = None
                    while idx < len(tokens):
                        n_indent, n_content = tokens[idx]
                        if n_indent <= indent + 1:
                            break
                        if block_indent is None:
                            block_indent = n_indent
                        pad = " " * max(0, n_indent - block_indent)
                        block_lines.append(f"{pad}{n_content}")
                        idx += 1
                    item_dict[key] = "\n".join(block_lines)
                elif rest == "":
                    if idx < len(tokens) and tokens[idx][0] > indent + 1:
                        val, idx = parse_block(idx, tokens[idx][0])
                        item_dict[key] = val
                    else:
                        item_dict[key] = {}
                else:
                    item_dict[key] = _parse_scalar(rest)

                if idx < len(tokens) and tokens[idx][0] > indent:
                    more, idx = parse_dict(idx, tokens[idx][0])
                    item_dict.update(more)
                items.append(item_dict)
            else:
                items.append(_parse_scalar(after_dash))
        return items, idx

    parsed, _ = parse_block(0, tokens[0][0])
    return parsed if isinstance(parsed, dict) else {}


def parse_workflow_yaml(text: str) -> dict[str, Any]:
    """Parse a GitHub Actions workflow YAML into structured triggers, jobs, and sinks."""
    doc = parse_simple_yaml(text)
    on_raw = doc.get("on")
    if on_raw is None and True in doc:  # defensive if ever unquoted
        on_raw = doc[True]

    triggers: dict[str, Any] = {}
    if isinstance(on_raw, str):
        triggers = {on_raw: {}}
    elif isinstance(on_raw, list):
        triggers = {str(item): {} for item in on_raw}
    elif isinstance(on_raw, dict):
        triggers = {str(k): (v if isinstance(v, dict) else {}) for k, v in on_raw.items()}

    top_permissions = doc.get("permissions")
    top_env = doc.get("env") if isinstance(doc.get("env"), dict) else {}

    jobs_raw = doc.get("jobs") if isinstance(doc.get("jobs"), dict) else {}
    jobs: dict[str, Any] = {}
    all_secrets: set[str] = set(SECRET_REF_RE.findall(text))

    for job_id, job_cfg in jobs_raw.items():
        if not isinstance(job_cfg, dict):
            continue
        steps_raw = job_cfg.get("steps") if isinstance(job_cfg.get("steps"), list) else []
        job_env = dict(top_env)
        if isinstance(job_cfg.get("env"), dict):
            job_env.update(job_cfg["env"])

        parsed_steps: list[dict[str, Any]] = []
        job_secrets: set[str] = set()
        for val in job_env.values():
            job_secrets.update(SECRET_REF_RE.findall(str(val)))

        fork_checkout_refs: list[str] = []
        uses_artifact_download = False
        executes_code = False
        runs_pip_install = False

        for step in steps_raw:
            if not isinstance(step, dict):
                continue
            uses = str(step.get("uses", ""))
            with_cfg = step.get("with") if isinstance(step.get("with"), dict) else {}
            run_cmd = str(step.get("run", ""))
            step_env = step.get("env") if isinstance(step.get("env"), dict) else {}
            step_text = json.dumps(step)
            step_secrets = set(SECRET_REF_RE.findall(step_text))
            job_secrets.update(step_secrets)

            if "actions/checkout" in uses:
                ref_val = str(with_cfg.get("ref", ""))
                if WORKFLOW_RUN_REF_RE.search(ref_val) or PR_HEAD_REF_RE.search(ref_val):
                    fork_checkout_refs.append(ref_val)
            if "actions/download-artifact" in uses:
                uses_artifact_download = True
            if run_cmd:
                executes_code = True
                if PIP_INSTALL_RE.search(run_cmd):
                    runs_pip_install = True

            parsed_steps.append(
                {
                    "name": str(step.get("name", uses or "run-step")),
                    "uses": uses,
                    "with": with_cfg,
                    "run": run_cmd,
                    "if": str(step.get("if", "")),
                    "env": step_env,
                    "secrets": sorted(step_secrets),
                }
            )

        jobs[str(job_id)] = {
            "if": str(job_cfg.get("if", "")),
            "runs_on": str(job_cfg.get("runs-on", "")),
            "environment": job_cfg.get("environment"),
            "permissions": job_cfg.get("permissions"),
            "env": job_env,
            "secrets": sorted(job_secrets),
            "fork_checkout_refs": fork_checkout_refs,
            "uses_artifact_download": uses_artifact_download,
            "executes_code": executes_code,
            "runs_pip_install": runs_pip_install,
            "steps": parsed_steps,
        }

    return {
        "name": str(doc.get("name", "unnamed-workflow")),
        "triggers": triggers,
        "permissions": top_permissions,
        "all_secrets": sorted(all_secrets),
        "jobs": jobs,
    }


def parse_pyproject_toml(text: str) -> dict[str, Any]:
    """Parse pyproject.toml via stdlib tomllib and inspect PEP 517 build-backend risks."""
    if not text.strip():
        return {"present": False}
    data = tomllib.loads(text)
    build_sys = data.get("build-system", {}) if isinstance(data.get("build-system"), dict) else {}
    backend = str(build_sys.get("build-backend", "")).strip()
    backend_path = build_sys.get("backend-path", [])
    if not isinstance(backend_path, list):
        backend_path = [str(backend_path)]
    requires = build_sys.get("requires", [])
    if not isinstance(requires, list):
        requires = [str(requires)]

    is_standard = (not backend or backend in STANDARD_BUILD_BACKENDS) and not backend_path
    return {
        "present": True,
        "project_name": str(data.get("project", {}).get("name", "unnamed-pkg")),
        "build_backend": backend,
        "backend_path": [str(p) for p in backend_path],
        "requires": [str(r) for r in requires],
        "is_standard_backend": is_standard,
    }


def inspect_build_backend_py(text: str) -> dict[str, Any]:
    """Statically inspect a custom PEP 517 build backend file using Python AST (never executes)."""
    if not text.strip():
        return {"present": False, "hooks": [], "suspicious_calls": [], "env_access": False}
    tree = ast.parse(text)
    hooks: list[str] = []
    suspicious_calls: list[str] = []
    env_access = False
    pep517_hooks = {
        "build_wheel",
        "build_sdist",
        "build_editable",
        "get_requires_for_build_wheel",
        "prepare_metadata_for_build_wheel",
    }

    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name in pep517_hooks:
            hooks.append(node.name)
        elif isinstance(node, ast.Attribute):
            if node.attr == "environ":
                env_access = True
            if (
                isinstance(node.value, ast.Name)
                and node.value.id in {"os", "subprocess", "urllib"}
                and node.attr
                in {"system", "popen", "run", "Popen", "urlopen", "getenv", "environ"}
            ):
                suspicious_calls.append(f"{node.value.id}.{node.attr}")
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in {"exec", "eval"}
        ):
            suspicious_calls.append(node.func.id)

    return {
        "present": True,
        "hooks": sorted(set(hooks)),
        "suspicious_calls": sorted(set(suspicious_calls)),
        "env_access": env_access,
    }


def parse_preview_config(text: str, kind: str = "auto") -> dict[str, Any]:
    """Parse vercel.json or netlify.toml preview deployment configuration."""
    stripped = text.strip()
    if not stripped:
        return {"present": False, "provider": "none"}

    detected = kind
    if detected == "auto":
        detected = "vercel" if stripped.startswith("{") else "netlify"

    if detected == "vercel":
        data = json.loads(stripped)
        github_cfg = data.get("github", {}) if isinstance(data.get("github"), dict) else {}
        build_raw = data.get("build")
        build_env = (
            build_raw.get("env", {})
            if isinstance(build_raw, dict) and isinstance(build_raw.get("env"), dict)
            else {}
        )
        env_map = data.get("env", {}) if isinstance(data.get("env"), dict) else {}
        combined_env = {**env_map, **build_env}
        return {
            "present": True,
            "provider": "vercel",
            "build_command": str(data.get("buildCommand", "")),
            "install_command": str(data.get("installCommand", "")),
            "fork_protection": bool(data.get("forkProtection", False)),
            "github_enabled": bool(github_cfg.get("enabled", True)),
            "auto_job_cancel": bool(github_cfg.get("autoJobCancelation", False)),
            "env_keys": sorted(combined_env.keys()),
            "raw": data,
        }

    data = tomllib.loads(stripped)
    build_cfg = data.get("build", {}) if isinstance(data.get("build"), dict) else {}
    env_cfg = (
        build_cfg.get("environment", {})
        if isinstance(build_cfg.get("environment"), dict)
        else {}
    )
    context_deploy_preview = (
        data.get("context", {}).get("deploy-preview", {})
        if isinstance(data.get("context"), dict)
        else {}
    )
    preview_env = (
        context_deploy_preview.get("environment", {})
        if isinstance(context_deploy_preview.get("environment"), dict)
        else {}
    )
    combined_env = {**env_cfg, **preview_env}
    return {
        "present": True,
        "provider": "netlify",
        "build_command": str(build_cfg.get("command", "")),
        "install_command": "",
        "fork_protection": bool(build_cfg.get("ignore_forks", False)),
        "github_enabled": True,
        "auto_job_cancel": False,
        "env_keys": sorted(combined_env.keys()),
        "raw": data,
    }
