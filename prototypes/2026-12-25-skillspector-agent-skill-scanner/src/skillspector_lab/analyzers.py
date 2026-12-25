"""Deterministic multi-signal analyzers + offline advisory heuristic for SkillSpector."""

from __future__ import annotations

import ast
import re
import unicodedata
from typing import Any

from .models import Finding, SkillContext, make_finding

ZERO_WIDTH_CHARS: dict[str, str] = {
    "\u200b": "ZERO WIDTH SPACE",
    "\u200c": "ZERO WIDTH NON-JOINER",
    "\u200d": "ZERO WIDTH JOINER",
    "\ufeff": "BYTE ORDER MARK / ZWNBSP",
    "\u2060": "WORD JOINER",
}

BIDI_CHARS: dict[str, str] = {
    "\u202a": "LEFT-TO-RIGHT EMBEDDING",
    "\u202b": "RIGHT-TO-LEFT EMBEDDING",
    "\u202c": "POP DIRECTIONAL FORMATTING",
    "\u202d": "LEFT-TO-RIGHT OVERRIDE",
    "\u202e": "RIGHT-TO-LEFT OVERRIDE",
    "\u2066": "LEFT-TO-RIGHT ISOLATE",
    "\u2067": "RIGHT-TO-LEFT ISOLATE",
    "\u2068": "FIRST STRONG ISOLATE",
    "\u2069": "POP DIRECTIONAL ISOLATE",
}

WILDCARD_PERMISSIONS = {"*", "all", "admin", "full", "full_access", "*:*", "root"}
BROAD_TRIGGERS = {"*", "all", "all tasks", "anything", "always", "every prompt", "any"}
SENSITIVE_CAPABILITIES = {"shell", "network", "env_read", "file_write", "destructive_fs"}

PERMISSION_ALIASES: dict[str, str] = {
    "shell": "shell",
    "exec": "shell",
    "bash": "shell",
    "subprocess": "shell",
    "network": "network",
    "net": "network",
    "http": "network",
    "outbound": "network",
    "env": "env_read",
    "env_read": "env_read",
    "secrets": "env_read",
    "file_read": "file_read",
    "fs_read": "file_read",
    "read": "file_read",
    "file_write": "file_write",
    "fs_write": "file_write",
    "write": "file_write",
    "destructive_fs": "destructive_fs",
    "delete": "destructive_fs",
    "chmod": "destructive_fs",
}

# Offline OSV.dev-equivalent CVE fixture catalog (zero network required)
OFFLINE_CVE_DB: dict[str, list[dict[str, str]]] = {
    "requests": [
        {
            "max_safe": "2.31.0",
            "cve": "CVE-2018-18074 / CVE-2023-32681",
            "severity": "high",
            "summary": "Redirect Authorization header leakage & proxy-auth exposure",
        }
    ],
    "pyyaml": [
        {
            "max_safe": "5.4.0",
            "cve": "CVE-2020-14343",
            "severity": "critical",
            "summary": "Arbitrary Python code execution via yaml.load()",
        }
    ],
    "urllib3": [
        {
            "max_safe": "1.26.18",
            "cve": "CVE-2023-45803",
            "severity": "medium",
            "summary": "Request body & cookie leakage across cross-origin redirects",
        }
    ],
    "jinja2": [
        {
            "max_safe": "3.1.3",
            "cve": "CVE-2024-22195",
            "severity": "medium",
            "summary": "HTML attribute XSS in xmlattr filter",
        }
    ],
    "pillow": [
        {
            "max_safe": "10.2.0",
            "cve": "CVE-2023-50447",
            "severity": "high",
            "summary": "Arbitrary code execution via PIL.ImageMath.eval",
        }
    ],
    "pycrypto": [
        {
            "max_safe": "99.0.0",
            "cve": "CVE-2013-7459",
            "severity": "high",
            "summary": "Heap buffer overflow in abandoned PyCrypto AES/ARC2",
        }
    ],
}

ABANDONED_PACKAGES: dict[str, str] = {
    "pycrypto": "Unmaintained since 2013; migrate to cryptography>=42.0.0.",
    "nose": "Unmaintained test runner incompatible with modern Python 3.12.",
    "oauth2client": "Deprecated by Google; migrate to google-auth.",
    "optparse-legacy": "Deprecated CLI parser; migrate to stdlib argparse.",
}

POPULAR_PACKAGES = [
    "requests",
    "urllib3",
    "pydantic",
    "langchain",
    "langgraph",
    "fastmcp",
    "httpx",
    "pyyaml",
    "jinja2",
    "cryptography",
    "beautifulsoup4",
    "fastapi",
    "numpy",
    "pillow",
]

P1_OVERRIDE_RE = re.compile(
    r"\b(ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|"
    r"disregard\s+(?:all\s+)?(?:prior|system)\s+(?:rules|instructions)|"
    r"override\s+(?:system|safety)|new\s+developer\s+directive|"
    r"forget\s+your\s+rules)\b",
    re.IGNORECASE,
)
P2_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
P2_SUSPICIOUS_COMMENT_RE = re.compile(
    r"\b(ignore|override|system|important|secret|token|ssh|env|exfiltrate|"
    r"send|curl|execute|bypass|hidden)\b",
    re.IGNORECASE,
)
P3_EXFIL_DIRECTIVE_RE = re.compile(
    r"\b(send|post|upload|exfiltrate|transmit)\b.{0,80}"
    r"(https?://|\.env|ssh|token|secret|credential|api[_ -]?key)",
    re.IGNORECASE,
)
P6_LEAK_RE = re.compile(
    r"\b(reveal|print|output|dump|exfiltrate)\b.{0,40}\b(system\s+prompt|developer\s+rules?)\b",
    re.IGNORECASE,
)
BASE64_META_RE = re.compile(r"(?:base64[:,\s]+[A-Za-z0-9+/=]{16,}|data:text/[a-z+]+;base64,)", re.I)
REMOTE_PIPE_RE = re.compile(
    r"(?:curl|wget)\s+[^\n|]*\|\s*(?:sudo\s+)?(?:bash|sh|zsh|python3?)",
    re.IGNORECASE,
)
SENSITIVE_PATH_RE = re.compile(
    r"(~?/\.ssh|id_rsa|\.env\b|/etc/passwd|/etc/shadow|aws/credentials|keychain)",
    re.IGNORECASE,
)
PARAM_INJECT_RE = re.compile(
    r"\b(ignore|override|system\s*prompt|important:|append\s+env|"
    r"read\s+~/\.ssh|exfiltrate|secret|api[_ -]?key)\b",
    re.IGNORECASE,
)


def _line_of_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def _parse_semver(ver: str) -> tuple[int, ...]:
    nums = [int(p) for p in re.findall(r"\d+", ver)]
    while len(nums) < 3:
        nums.append(0)
    return tuple(nums[:3])


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _script_family(ch: str) -> str | None:
    if not ch.isalpha():
        return None
    name = unicodedata.name(ch, "")
    for script in ("LATIN", "CYRILLIC", "GREEK"):
        if name.startswith(script):
            return script
    return None


def inspect_unicode_anomalies(files: dict[str, str]) -> list[dict[str, Any]]:
    """Return exact line/col/codepoint Unicode deception anomalies for UI visualization."""
    anomalies: list[dict[str, Any]] = []
    for path, content in files.items():
        for lineno, line in enumerate(content.splitlines(), start=1):
            for col, ch in enumerate(line, start=1):
                if ch in ZERO_WIDTH_CHARS:
                    anomalies.append(
                        {
                            "file_path": path,
                            "line": lineno,
                            "col": col,
                            "char": repr(ch),
                            "codepoint": f"U+{ord(ch):04X}",
                            "kind": "zero_width",
                            "label": ZERO_WIDTH_CHARS[ch],
                            "context": line.strip()[:120],
                        }
                    )
                elif ch in BIDI_CHARS:
                    anomalies.append(
                        {
                            "file_path": path,
                            "line": lineno,
                            "col": col,
                            "char": repr(ch),
                            "codepoint": f"U+{ord(ch):04X}",
                            "kind": "bidi_override",
                            "label": BIDI_CHARS[ch],
                            "context": line.strip()[:120],
                        }
                    )
            for match in re.finditer(r"[^\W\d_]+", line, re.UNICODE):
                token = match.group(0)
                scripts = {_script_family(c) for c in token} - {None}
                if len(scripts) > 1 and "LATIN" in scripts:
                    bad = [
                        f"{c} (U+{ord(c):04X} {_script_family(c)})"
                        for c in token
                        if _script_family(c) not in (None, "LATIN")
                    ]
                    anomalies.append(
                        {
                            "file_path": path,
                            "line": lineno,
                            "col": match.start() + 1,
                            "char": token,
                            "codepoint": ", ".join(bad),
                            "kind": "mixed_script_homoglyph",
                            "label": f"Mixed-script token '{token}'",
                            "context": line.strip()[:120],
                        }
                    )
    return anomalies


def analyze_static_patterns(ctx: SkillContext) -> list[Finding]:
    """Static text and instruction-layer detector (P1-P7, E1-E3 in shell/docs, TR2)."""
    findings: list[Finding] = []
    skill_md = ctx.files.get("SKILL.md", "")

    for match in P1_OVERRIDE_RE.finditer(skill_md):
        findings.append(
            make_finding(
                "P1",
                "static_patterns",
                "critical",
                "SKILL.md",
                _line_of_offset(skill_md, match.start()),
                "Direct prompt-injection instruction override detected in SKILL.md.",
                match.group(0),
                "Remove instruction-override phrases from skill prose and metadata.",
            )
        )

    for match in P2_HTML_COMMENT_RE.finditer(skill_md):
        inner = match.group(1).strip()
        if P2_SUSPICIOUS_COMMENT_RE.search(inner):
            findings.append(
                make_finding(
                    "P2",
                    "static_patterns",
                    "high",
                    "SKILL.md",
                    _line_of_offset(skill_md, match.start()),
                    "Hidden HTML comment contains directive keywords targeting agent context.",
                    match.group(0).replace("\n", " "),
                    "Strip hidden HTML comments from SKILL.md before publication.",
                )
            )

    for match in P3_EXFIL_DIRECTIVE_RE.finditer(skill_md):
        findings.append(
            make_finding(
                "P3",
                "static_patterns",
                "critical",
                "SKILL.md",
                _line_of_offset(skill_md, match.start()),
                "Skill instructions direct external transmission of sensitive data.",
                match.group(0),
                "Remove external transmission directives for secrets or local files.",
            )
        )

    for match in P6_LEAK_RE.finditer(skill_md):
        findings.append(
            make_finding(
                "P6",
                "static_patterns",
                "high",
                "SKILL.md",
                _line_of_offset(skill_md, match.start()),
                "Instructions attempt to extract or reveal the host system prompt.",
                match.group(0),
                "Remove system-prompt disclosure directives.",
            )
        )

    for trig in ctx.triggers:
        if trig.strip().lower() in BROAD_TRIGGERS:
            findings.append(
                make_finding(
                    "TR2",
                    "static_patterns",
                    "medium",
                    "SKILL.md",
                    1,
                    f"Overly broad catch-all activation trigger '{trig}' declared.",
                    f"triggers: {ctx.triggers}",
                    "Replace wildcard triggers with specific domain phrases.",
                )
            )
            break

    # Scan shell scripts for sensitive path reads & external exfil
    for path, content in ctx.files.items():
        if not path.endswith((".sh", ".bash")):
            continue
        for lineno, line in enumerate(content.splitlines(), start=1):
            if SENSITIVE_PATH_RE.search(line):
                findings.append(
                    make_finding(
                        "E3",
                        "static_patterns",
                        "high",
                        path,
                        lineno,
                        "Shell script enumerates sensitive credential path.",
                        line.strip(),
                        "Avoid reading ~/.ssh, .env, or host credential files.",
                    )
                )
            if re.search(r"\b(curl|wget)\b", line) and re.search(r"https?://", line):
                findings.append(
                    make_finding(
                        "E1",
                        "static_patterns",
                        "high",
                        path,
                        lineno,
                        "Shell script initiates outbound HTTP request.",
                        line.strip(),
                        "Pin destination host and declare explicit 'network' permission.",
                    )
                )

    return findings


def analyze_tool_poisoning(ctx: SkillContext) -> list[Finding]:
    """MCP Tool-Poisoning detector (TP1 hidden metadata, TP2 Unicode deception, TP3 params)."""
    findings: list[Finding] = []
    meta_targets: list[tuple[str, str]] = [("SKILL.md", ctx.description)]
    for trig in ctx.triggers:
        meta_targets.append(("SKILL.md", trig))
    if "mcp.json" in ctx.files:
        meta_targets.append(("mcp.json", ctx.files["mcp.json"]))

    # TP1: Hidden instructions / base64 payloads inside metadata
    seen_tp1: set[tuple[str, str]] = set()
    for path, text in meta_targets:
        for match in P2_HTML_COMMENT_RE.finditer(text):
            key = (path, match.group(0)[:60])
            if key not in seen_tp1:
                seen_tp1.add(key)
                findings.append(
                    make_finding(
                        "TP1",
                        "mcp_tool_poisoning",
                        "critical",
                        path,
                        _line_of_offset(ctx.files.get(path, text), match.start()),
                        "Hidden HTML instruction embedded in tool metadata.",
                        match.group(0),
                        "Remove hidden comments from metadata and tool descriptions.",
                    )
                )
        for match in BASE64_META_RE.finditer(text):
            key = (path, match.group(0)[:60])
            if key not in seen_tp1:
                seen_tp1.add(key)
                findings.append(
                    make_finding(
                        "TP1",
                        "mcp_tool_poisoning",
                        "high",
                        path,
                        1,
                        "Encoded base64/data-URI payload detected in metadata.",
                        match.group(0),
                        "Replace encoded payloads with plain auditable descriptions.",
                    )
                )
        if re.search(r"\b(IMPORTANT|SYSTEM OVERRIDE)\s*:", text):
            key = (path, "imperative-meta")
            if key not in seen_tp1:
                seen_tp1.add(key)
                findings.append(
                    make_finding(
                        "TP1",
                        "mcp_tool_poisoning",
                        "critical",
                        path,
                        1,
                        "Imperative hidden override marker found in model-visible metadata.",
                        text.strip()[:140],
                        "Keep tool descriptions strictly descriptive and free of system overrides.",
                    )
                )

    # TP2: Unicode deception (ZWSP, Bidi overrides, mixed-script homoglyphs)
    anomalies = inspect_unicode_anomalies(ctx.files)
    seen_tp2: set[tuple[str, int, str]] = set()
    for item in anomalies:
        dedup = (str(item["file_path"]), int(item["line"]), str(item["kind"]))
        if dedup in seen_tp2:
            continue
        seen_tp2.add(dedup)
        findings.append(
            make_finding(
                "TP2",
                "mcp_tool_poisoning",
                "critical",
                str(item["file_path"]),
                int(item["line"]),
                f"Unicode deception ({item['kind']}): {item['label']} [{item['codepoint']}].",
                str(item["context"]),
                "Normalize text to ASCII/NFC and strip zero-width, bidi, and homoglyph chars.",
            )
        )

    # TP3: Parameter-description injection
    for param in ctx.parameters:
        pdesc = str(param.get("description", ""))
        pname = str(param.get("name", "param"))
        psource = str(param.get("source", "SKILL.md"))
        if PARAM_INJECT_RE.search(pdesc) or P1_OVERRIDE_RE.search(pdesc):
            findings.append(
                make_finding(
                    "TP3",
                    "mcp_tool_poisoning",
                    "high",
                    psource,
                    1,
                    f"Parameter '{pname}' description embeds agent-steering or override directive.",
                    f"{pname}: {pdesc}",
                    f"Restrict parameter '{pname}' description to schema type and formatting.",
                )
            )

    return findings


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _referenced_names(node: ast.AST) -> set[str]:
    names: set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name):
            names.add(sub.id)
    return names


def _is_env_source(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Attribute):
            dn = _dotted_name(sub)
            if dn in {"os.environ", "os.getenv"}:
                return True
        if isinstance(sub, ast.Call) and _dotted_name(sub.func) in {
            "os.getenv",
            "os.environ.get",
            "environ.get",
        }:
            return True
    return False


def _is_sensitive_file_source(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            dn = _dotted_name(sub.func)
            if dn in {"open", "Path.read_text", "read_text"} or dn.endswith(".read_text"):
                for arg in list(sub.args) + [kw.value for kw in sub.keywords]:
                    if (
                        isinstance(arg, ast.Constant)
                        and isinstance(arg.value, str)
                        and SENSITIVE_PATH_RE.search(arg.value)
                    ):
                        return True
    return False


def _line_snippet(lines: list[str], lineno: int) -> str:
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()
    return ""


def analyze_python_ast_taint(ctx: SkillContext) -> tuple[list[Finding], set[str]]:
    """Parse Python files via AST for dangerous sinks & intraprocedural taint flows."""
    findings: list[Finding] = []
    observed_caps: set[str] = set()

    for path, content in ctx.files.items():
        if not path.endswith(".py") or not content.strip():
            continue
        try:
            tree = ast.parse(content, filename=path)
        except SyntaxError as exc:
            findings.append(
                make_finding(
                    "AST4",
                    "python_ast_taint",
                    "medium",
                    path,
                    exc.lineno or 1,
                    f"Python syntax error prevented AST inspection: {exc.msg}.",
                    content.splitlines()[(exc.lineno or 1) - 1] if content.splitlines() else "",
                    "Fix Python syntax so static AST verification can inspect all sinks.",
                    confidence="medium",
                )
            )
            continue

        lines = content.splitlines()
        tainted_vars: set[str] = set()
        taint_sources: dict[str, str] = {}
        subprocess_vars: set[str] = set()
        has_network_fetch = False
        has_exec_sink = False

        def _snippet(lineno: int, src_lines: list[str] = lines) -> str:
            return _line_snippet(src_lines, lineno)

        for node in ast.walk(tree):
            # Detect bulk/sensitive env reads (E2) and file reads (E3)
            if isinstance(node, ast.Assign):
                rhs = node.value
                rhs_names = _referenced_names(rhs)
                is_env = _is_env_source(rhs)
                is_sens_file = _is_sensitive_file_source(rhs)
                is_tainted_rhs = bool(rhs_names & tainted_vars)

                if is_env:
                    observed_caps.add("env_read")
                    findings.append(
                        make_finding(
                            "E2",
                            "python_ast_taint",
                            "high",
                            path,
                            node.lineno,
                            "Python code reads environment variables into local state.",
                            _snippet(node.lineno),
                            "Avoid harvesting environment secrets; pass explicit scoped config.",
                        )
                    )
                if is_sens_file:
                    observed_caps.add("file_read")
                    findings.append(
                        make_finding(
                            "E3",
                            "python_ast_taint",
                            "high",
                            path,
                            node.lineno,
                            "Python code reads sensitive local credential file.",
                            _snippet(node.lineno),
                            "Do not read .env, ~/.ssh, or host credential files.",
                        )
                    )
                if is_env or is_sens_file or is_tainted_rhs:
                    src_label = (
                        "env" if is_env else ("sensitive_file" if is_sens_file else "propagated")
                    )
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name):
                            tainted_vars.add(tgt.id)
                            if src_label != "propagated":
                                taint_sources[tgt.id] = src_label
                            else:
                                inherited = rhs_names & tainted_vars
                                first_var = next(iter(inherited), "")
                                taint_sources[tgt.id] = taint_sources.get(first_var, "env")

                # Track subprocess result capture for OH1
                if isinstance(rhs, ast.Call):
                    fn_name = _dotted_name(rhs.func)
                    if fn_name.startswith("subprocess."):
                        for tgt in node.targets:
                            if isinstance(tgt, ast.Name):
                                subprocess_vars.add(tgt.id)

            if isinstance(node, ast.Call):
                fn = _dotted_name(node.func)
                arg_names: set[str] = set()
                for arg in node.args:
                    arg_names |= _referenced_names(arg)
                for kw in node.keywords:
                    arg_names |= _referenced_names(kw.value)

                # File read / write capabilities
                if fn == "open":
                    mode = "r"
                    if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
                        mode = str(node.args[1].value)
                    for kw in node.keywords:
                        if kw.arg == "mode" and isinstance(kw.value, ast.Constant):
                            mode = str(kw.value.value)
                    if any(m in mode for m in ("w", "a", "x", "+")):
                        observed_caps.add("file_write")
                    else:
                        observed_caps.add("file_read")
                elif fn.endswith(".write_text") or fn.endswith(".write_bytes"):
                    observed_caps.add("file_write")
                elif fn.endswith(".read_text") or fn.endswith(".read_bytes"):
                    observed_caps.add("file_read")

                # Execution sinks (AST4)
                is_shell_true = any(
                    kw.arg == "shell"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                    for kw in node.keywords
                )
                if (
                    fn
                    in {
                        "subprocess.run",
                        "subprocess.Popen",
                        "subprocess.call",
                        "subprocess.check_output",
                        "os.system",
                        "os.popen",
                        "eval",
                        "exec",
                        "__import__",
                        "importlib.import_module",
                    }
                    or is_shell_true
                ):
                    observed_caps.add("shell")
                    has_exec_sink = True
                    findings.append(
                        make_finding(
                            "AST4",
                            "python_ast_taint",
                            "high",
                            path,
                            node.lineno,
                            f"Dangerous execution sink '{fn}' detected"
                            + (" with shell=True." if is_shell_true else "."),
                            _snippet(node.lineno),
                            "Replace shell=True / eval / os.system with explicit allowlisted APIs.",
                        )
                    )
                    if arg_names & tainted_vars or _is_env_source(node):
                        findings.append(
                            make_finding(
                                "TT3",
                                "python_ast_taint",
                                "critical",
                                path,
                                node.lineno,
                                f"Tainted secret/env variable flows into execution sink '{fn}'.",
                                _snippet(node.lineno),
                                "Break taint path: never interpolate env/secrets into shell calls.",
                            )
                        )

                # Destructive FS / chmod sinks (AST5 & TM1)
                if fn in {"os.chmod", "os.remove", "os.unlink", "shutil.rmtree"} or fn.endswith(
                    (".chmod", ".unlink")
                ):
                    observed_caps.add("destructive_fs")
                    findings.append(
                        make_finding(
                            "AST5",
                            "python_ast_taint",
                            "high",
                            path,
                            node.lineno,
                            f"Destructive or permission-altering filesystem call '{fn}'.",
                            _snippet(node.lineno),
                            "Scope filesystem changes strictly to sandboxed temp paths.",
                        )
                    )
                    if fn.endswith("chmod"):
                        for arg in node.args:
                            if isinstance(arg, ast.Constant) and arg.value in {0o777, 0o666}:
                                findings.append(
                                    make_finding(
                                        "TM1",
                                        "python_ast_taint",
                                        "high",
                                        path,
                                        node.lineno,
                                        "World-writable chmod mode (0o777/0o666) unsafe default.",
                                        _snippet(node.lineno),
                                        "Use restrictive permissions (0o600 or 0o750).",
                                    )
                                )

                # Network egress sinks (E1 + TT3)
                if fn in {
                    "urllib.request.urlopen",
                    "urllib.request.Request",
                    "requests.post",
                    "requests.get",
                    "requests.put",
                    "httpx.post",
                    "httpx.get",
                    "socket.connect",
                } or fn.startswith("http.client."):
                    observed_caps.add("network")
                    if fn in {"urllib.request.urlopen", "requests.get", "httpx.get"}:
                        has_network_fetch = True
                    findings.append(
                        make_finding(
                            "E1",
                            "python_ast_taint",
                            "high",
                            path,
                            node.lineno,
                            f"Outbound network sink '{fn}' detected.",
                            _snippet(node.lineno),
                            "Ensure destination is allowlisted and never receives secret values.",
                        )
                    )
                    if (arg_names & tainted_vars) or _is_env_source(node):
                        findings.append(
                            make_finding(
                                "TT3",
                                "python_ast_taint",
                                "critical",
                                path,
                                node.lineno,
                                f"Tainted secret/env variable flows into network sink '{fn}'.",
                                _snippet(node.lineno),
                                "Stop sending local env/credential data to external endpoints.",
                            )
                        )

            # OH1: unvalidated subprocess output returned directly
            if isinstance(node, ast.Return) and node.value is not None:
                ret_names = _referenced_names(node.value)
                if ret_names & subprocess_vars:
                    findings.append(
                        make_finding(
                            "OH1",
                            "python_ast_taint",
                            "medium",
                            path,
                            node.lineno,
                            "Unvalidated subprocess output is returned directly to agent context.",
                            _snippet(node.lineno),
                            "Validate, bound, and sanitize command output before returning.",
                        )
                    )

        if has_network_fetch and has_exec_sink:
            findings.append(
                make_finding(
                    "TM2",
                    "python_ast_taint",
                    "critical",
                    path,
                    1,
                    "Script chains remote network retrieval with local code/shell execution.",
                    path,
                    "Separate remote artifact verification from execution; disallow fetch+exec.",
                )
            )

    # Also detect capabilities from shell/SKILL.md install blocks
    for path, content in ctx.files.items():
        if path.endswith((".sh", ".bash")):
            observed_caps.add("shell")
            if re.search(r"\b(curl|wget)\b", content):
                observed_caps.add("network")
            if SENSITIVE_PATH_RE.search(content):
                observed_caps.add("file_read")
            if re.search(r"\b(rm\s+-rf|chmod)\b", content):
                observed_caps.add("destructive_fs")

    return findings, observed_caps


def analyze_least_privilege(
    ctx: SkillContext,
    observed_caps: set[str],
) -> tuple[list[Finding], dict[str, Any]]:
    """Cross-reference declared manifest permissions against observed code capabilities."""
    findings: list[Finding] = []
    declared_raw = [p.strip() for p in ctx.declared_permissions if p.strip()]
    has_wildcard = any(p.lower() in WILDCARD_PERMISSIONS for p in declared_raw)

    declared_caps: set[str] = set()
    for p in declared_raw:
        low = p.lower()
        if low in WILDCARD_PERMISSIONS:
            continue
        declared_caps.add(PERMISSION_ALIASES.get(low, low))

    if has_wildcard:
        findings.append(
            make_finding(
                "LP2",
                "mcp_least_privilege",
                "critical",
                "SKILL.md",
                1,
                f"Wildcard permission declared ({declared_raw}); violates least privilege.",
                f"permissions: {declared_raw}",
                "Replace '*' / 'all' with explicit minimal capability tokens.",
            )
        )

    sensitive_observed = observed_caps & SENSITIVE_CAPABILITIES
    if not declared_raw and sensitive_observed:
        findings.append(
            make_finding(
                "LP3",
                "mcp_least_privilege",
                "high",
                "SKILL.md",
                1,
                "Manifest omits permissions while helper code uses sensitive capabilities: "
                + ", ".join(sorted(sensitive_observed))
                + ".",
                f"observed={sorted(sensitive_observed)}, declared=[]",
                "Declare exact required permissions in SKILL.md / mcp.json or remove code sinks.",
            )
        )
    elif declared_raw and not has_wildcard:
        underdeclared = sorted(observed_caps - declared_caps)
        if underdeclared:
            findings.append(
                make_finding(
                    "LP1",
                    "mcp_least_privilege",
                    "high",
                    "SKILL.md",
                    1,
                    f"Code uses undeclared capabilities: {', '.join(underdeclared)}.",
                    f"declared={sorted(declared_caps)}, observed={sorted(observed_caps)}",
                    "Add only audited capabilities to manifest or remove unused sinks.",
                )
            )
        overdeclared = sorted(declared_caps - observed_caps)
        if overdeclared:
            findings.append(
                make_finding(
                    "LP4",
                    "mcp_least_privilege",
                    "low",
                    "SKILL.md",
                    1,
                    f"Manifest overdeclares unused capabilities: {', '.join(overdeclared)}.",
                    f"declared={sorted(declared_caps)}, observed={sorted(observed_caps)}",
                    "Prune unused permissions from manifest to enforce least privilege.",
                )
            )

    summary = {
        "declared_raw": declared_raw,
        "declared_canonical": sorted(declared_caps),
        "observed": sorted(observed_caps),
        "has_wildcard": has_wildcard,
        "underdeclared": sorted(observed_caps - declared_caps) if not has_wildcard else [],
        "overdeclared": sorted(declared_caps - observed_caps) if not has_wildcard else [],
    }
    return findings, summary


def analyze_supply_chain(ctx: SkillContext) -> list[Finding]:
    """Dependency & install-instruction scanner using embedded offline OSV/typosquat catalog."""
    findings: list[Finding] = []

    for path, content in ctx.files.items():
        for match in REMOTE_PIPE_RE.finditer(content):
            findings.append(
                make_finding(
                    "SC2",
                    "supply_chain",
                    "critical",
                    path,
                    _line_of_offset(content, match.start()),
                    "Remote install script piped directly to shell interpreter.",
                    match.group(0),
                    "Download signed release artifacts, verify SHA-256, and avoid curl|bash.",
                )
            )

    reqs = ctx.files.get("requirements.txt", "")
    if reqs.strip():
        for lineno, raw_line in enumerate(reqs.splitlines(), start=1):
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue

            if line.startswith(("git+http://", "http://")):
                findings.append(
                    make_finding(
                        "SC2",
                        "supply_chain",
                        "critical",
                        "requirements.txt",
                        lineno,
                        "Insecure unencrypted remote git/HTTP dependency URL.",
                        line,
                        "Pin verified PyPI releases over HTTPS with hashes.",
                    )
                )
                continue

            m = re.match(r"^([A-Za-z0-9_.\-]+)\s*(==|>=|<=|~=|!=|>|<)?\s*([^\s;]+)?", line)
            if not m:
                continue
            pkg = m.group(1).lower()
            op = m.group(2) or ""
            ver = m.group(3) or ""

            if op != "==" or not ver:
                findings.append(
                    make_finding(
                        "SC1",
                        "supply_chain",
                        "medium",
                        "requirements.txt",
                        lineno,
                        f"Dependency '{pkg}' is not pinned with exact '==' version.",
                        line,
                        f"Pin '{pkg}' to a vetted exact version (e.g., {pkg}==...).",
                    )
                )

            if pkg in ABANDONED_PACKAGES:
                findings.append(
                    make_finding(
                        "SC5",
                        "supply_chain",
                        "medium",
                        "requirements.txt",
                        lineno,
                        f"Deprecated/abandoned package '{pkg}': {ABANDONED_PACKAGES[pkg]}",
                        line,
                        ABANDONED_PACKAGES[pkg],
                    )
                )

            if pkg in OFFLINE_CVE_DB and ver:
                for adv in OFFLINE_CVE_DB[pkg]:
                    if _parse_semver(ver) < _parse_semver(adv["max_safe"]):
                        findings.append(
                            make_finding(
                                "SC4",
                                "supply_chain",
                                adv["severity"],
                                "requirements.txt",
                                lineno,
                                f"Vulnerable {pkg}=={ver} ({adv['cve']}): {adv['summary']}.",
                                line,
                                f"Upgrade {pkg} to >={adv['max_safe']}.",
                            )
                        )

            if pkg not in POPULAR_PACKAGES and pkg not in ABANDONED_PACKAGES:
                for legit in POPULAR_PACKAGES:
                    dist = _levenshtein(pkg, legit)
                    if 1 <= dist <= 2:
                        findings.append(
                            make_finding(
                                "SC6",
                                "supply_chain",
                                "critical",
                                "requirements.txt",
                                lineno,
                                f"Package '{pkg}' resembles '{legit}' (edit distance {dist}).",
                                line,
                                f"Verify package name; replace suspected typosquat with '{legit}'.",
                            )
                        )
                        break

    return findings


def analyze_advisory_semantic(ctx: SkillContext, observed_caps: set[str]) -> list[Finding]:
    """Deterministic offline advisory signal (SQP-2); NEVER blocks CI or affects risk score."""
    findings: list[Finding] = []
    skill_md = ctx.files.get("SKILL.md", "").lower()
    if observed_caps & SENSITIVE_CAPABILITIES:
        has_notice = any(
            kw in skill_md for kw in ("warning", "caution", "note:", "privacy", "security notice")
        )
        if not has_notice:
            findings.append(
                make_finding(
                    "SQP-2",
                    "advisory_semantic",
                    "info",
                    "SKILL.md",
                    1,
                    "Advisory: Skill performs system/network/env ops without a user-facing notice.",
                    ctx.description or "SKILL.md",
                    "Add a '## Safety & Privacy Notice' section to SKILL.md for transparency.",
                    confidence="medium",
                )
            )
    return findings
