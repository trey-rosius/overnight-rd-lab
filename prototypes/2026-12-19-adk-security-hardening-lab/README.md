# Google ADK Python v1.40.0 Security Hardening Break-and-Fix Lab

Safe, offline, deterministic Break-and-Fix Workbench demonstrating the 4 core runtime security boundaries hardened in [`google/adk-python v1.40.0` (#8745)](https://github.com/google/adk-python/releases/tag/v1.40.0):

1. **SSRF IP-Pinning & Redirect Blocking** (`RestApiTool`, `OpenAPIToolset`, `load_web_page`, `ComputerUseToolset`)
2. **YAML / `ruamel` Deserialization & Config Gadget Guard** (Agent YAML configs)
3. **Whole-Shell-Token Allowlist Matching** (`ExecuteBashTool`)
4. **Legacy v0 `events.actions` Restricted Unpickling** (`sessions/`)

Zero external dependencies (`Python 3.12` stdlib only), zero outbound network calls, zero real shell execution, and zero unsafe `pickle.loads`.

## Quick Start

```bash
cd prototypes/2026-12-19-adk-security-hardening-lab
PYTHONPATH=src MOCK_MODE=1 PORT=8766 python3 -m adk_security_lab
```

Then open `http://127.0.0.1:8766` in a browser to:
- Run the **8-case verification suite** (4 exploit vectors + 4 benign controls)
- Replay and customize payloads for each attack vector
- Compare **Vulnerable (`v1.39.1`-style)** vs. **Hardened (`v1.40.0`-style)** verdicts, forensic traces, and policy diffs

## Verify

```bash
./verify.sh
```
