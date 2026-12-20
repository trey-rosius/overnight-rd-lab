"""SEP-3371 Extensions, typed MethodMiddleware/OutgoingMiddleware, and v2.3->v2.4 migration diff."""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any


class MCPError(Exception):
    """Explicit JSON-RPC error surfaced to the client without tearing down the session."""

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


@dataclass(frozen=True)
class Method:
    """SEP-3371 shared client/server custom JSON-RPC method definition."""

    name: str
    params_schema: dict[str, Any]
    result_schema: dict[str, Any]


@dataclass
class ServerRequestContext:
    """Request context passed through MethodMiddleware and Extension handlers."""

    request_id: int | str | None
    method: str
    params: dict[str, Any]
    caller_scopes: list[str] = field(default_factory=lambda: ["tools:read"])
    protocol_version: str = "2026-07-28"
    trace: list[dict[str, Any]] = field(default_factory=list)


class MethodMiddleware:
    """Provisional v2.4.0 typed server middleware base class."""

    def on_list_tools(
        self,
        ctx: ServerRequestContext,
        params: dict[str, Any],
        call_next: Callable[[ServerRequestContext, dict[str, Any]], dict[str, Any]],
    ) -> dict[str, Any]:
        return call_next(ctx, params)

    def on_call_tool(
        self,
        ctx: ServerRequestContext,
        params: dict[str, Any],
        call_next: Callable[[ServerRequestContext, dict[str, Any]], dict[str, Any]],
    ) -> dict[str, Any]:
        return call_next(ctx, params)


class OutgoingMiddleware:
    """Provisional v2.4.0 server response/error envelope hook."""

    def on_result(self, ctx: ServerRequestContext, result: dict[str, Any]) -> dict[str, Any]:
        return result

    def on_error(self, ctx: ServerRequestContext, error: MCPError) -> MCPError:
        return error


class ClientMiddleware:
    """Provisional v2.4.0 outbound client request middleware."""

    def wrap_request(
        self,
        method: str,
        params: dict[str, Any],
        send: Callable[[str, dict[str, Any]], dict[str, Any]],
    ) -> dict[str, Any]:
        return send(method, params)


class Extension:
    """SEP-3371 public Extension interface."""

    identifier: str = "com.example/base"

    def settings(self) -> dict[str, Any]:
        return {}

    def methods(self) -> dict[str, tuple[Method, Callable[[ServerRequestContext, dict[str, Any]], dict[str, Any]]]]:  # noqa: E501
        return {}

    def middleware_layers(self) -> list[MethodMiddleware]:
        return []

    def outgoing_layers(self) -> list[OutgoingMiddleware]:
        return []


class PolicyGuardMiddleware(MethodMiddleware):
    """Typed MethodMiddleware blocking unsafe args & tagging tool calls before dispatch."""

    DANGEROUS_PATTERN = re.compile(r"(rm\s+-rf|;\s*cat\s+/etc/passwd|\$\(|\.\./\.\./)", re.I)

    def on_list_tools(
        self,
        ctx: ServerRequestContext,
        params: dict[str, Any],
        call_next: Callable[[ServerRequestContext, dict[str, Any]], dict[str, Any]],
    ) -> dict[str, Any]:
        ctx.trace.append(
            {
                "layer": "PolicyGuardMiddleware.on_list_tools",
                "action": "OBSERVE",
                "detail": f"Listing tools for scopes={ctx.caller_scopes}",
            }
        )
        return call_next(ctx, params)

    def on_call_tool(
        self,
        ctx: ServerRequestContext,
        params: dict[str, Any],
        call_next: Callable[[ServerRequestContext, dict[str, Any]], dict[str, Any]],
    ) -> dict[str, Any]:
        tool_name = str(params.get("name", ""))
        args = params.get("arguments", {})
        serialized_args = json.dumps(args, separators=(",", ":"))

        if self.DANGEROUS_PATTERN.search(serialized_args):
            ctx.trace.append(
                {
                    "layer": "PolicyGuardMiddleware.on_call_tool",
                    "action": "REFUSE",
                    "detail": (
                        f"Blocked unsafe arguments for tool '{tool_name}' via MCPError(-32602); "
                        "session remains alive."
                    ),
                }
            )
            raise MCPError(
                -32602,
                f"PolicyGuard blocked unsafe arguments for tool '{tool_name}'",
                data={"tool": tool_name, "rule": "no_shell_metacharacters_or_traversal"},
            )

        if tool_name == "deploy_release" and "deploy:prod" not in ctx.caller_scopes:
            ctx.trace.append(
                {
                    "layer": "PolicyGuardMiddleware.on_call_tool",
                    "action": "REFUSE",
                    "detail": (
                        "Scope gate denied 'deploy_release': missing 'deploy:prod' scope "
                        "(session remains alive)."
                    ),
                }
            )
            raise MCPError(
                -32001,
                "Insufficient OAuth scope: deploy:prod required for deploy_release",
                data={"required_scope": "deploy:prod", "granted_scopes": ctx.caller_scopes},
            )

        ctx.trace.append(
            {
                "layer": "PolicyGuardMiddleware.on_call_tool",
                "action": "ALLOW",
                "detail": f"Validated tool '{tool_name}' arguments and caller scopes.",
            }
        )
        return call_next(ctx, params)


class AuditCostMethodMiddleware(MethodMiddleware):
    """Records credit cost on tool results inside _meta (SEP-3371 example pattern)."""

    COST_TABLE = {
        "get_release_status": 1,
        "deploy_release": 5,
        "rotate_signing_key": 8,
    }

    def on_call_tool(
        self,
        ctx: ServerRequestContext,
        params: dict[str, Any],
        call_next: Callable[[ServerRequestContext, dict[str, Any]], dict[str, Any]],
    ) -> dict[str, Any]:
        result = call_next(ctx, params)
        tool_name = str(params.get("name", ""))
        cost = self.COST_TABLE.get(tool_name, 1)
        meta = dict(result.get("_meta", {}))
        meta["cost_credits"] = cost
        result["_meta"] = meta
        ctx.trace.append(
            {
                "layer": "AuditCostMethodMiddleware.on_call_tool",
                "action": "STAMP_META",
                "detail": f"Annotated _meta.cost_credits={cost} on '{tool_name}' result.",
            }
        )
        return result


class CompactAuditOutgoingMiddleware(OutgoingMiddleware):
    """Stamps serverInfo + otel_span_status on outgoing responses (v2.4.0 semantics)."""

    def on_result(self, ctx: ServerRequestContext, result: dict[str, Any]) -> dict[str, Any]:
        meta = dict(result.get("_meta", {}))
        is_error = bool(result.get("isError", False))
        meta["serverInfo"] = {
            "name": "mcp-rd-lab",
            "sdk": "2.4.0",
            "protocol": ctx.protocol_version,
        }
        meta["otel_span_status"] = "ERROR" if is_error else "OK"
        result["_meta"] = meta
        ctx.trace.append(
            {
                "layer": "CompactAuditOutgoingMiddleware.on_result",
                "action": "ENVELOPE",
                "detail": f"Stamped _meta.otel_span_status={meta['otel_span_status']}.",
            }
        )
        return result

    def on_error(self, ctx: ServerRequestContext, error: MCPError) -> MCPError:
        ctx.trace.append(
            {
                "layer": "CompactAuditOutgoingMiddleware.on_error",
                "action": "ERROR_ENVELOPE",
                "detail": (
                    f"JSON-RPC error {error.code} returned on HTTP 200 "
                    f"(protocol {ctx.protocol_version})."
                ),
            }
        )
        return error


class AuditCostExtension(Extension):
    """SEP-3371 extension declaring custom audit summary Method + middleware layers."""

    identifier = "com.rdlab/audit-cost"

    SUMMARY_METHOD = Method(
        name="com.rdlab/audit-cost/summary",
        params_schema={"type": "object", "properties": {"window": {"type": "string"}}},
        result_schema={
            "type": "object",
            "properties": {
                "total_calls": {"type": "integer"},
                "total_credits": {"type": "integer"},
            },
        },
    )

    def __init__(self) -> None:
        self.total_calls = 0
        self.total_credits = 0

    def settings(self) -> dict[str, Any]:
        return {"currency": "credits", "meter_tools": True}

    def methods(self) -> dict[str, tuple[Method, Callable[[ServerRequestContext, dict[str, Any]], dict[str, Any]]]]:  # noqa: E501
        return {
            self.SUMMARY_METHOD.name: (self.SUMMARY_METHOD, self.handle_summary),
        }

    def handle_summary(self, ctx: ServerRequestContext, params: dict[str, Any]) -> dict[str, Any]:
        return {
            "window": params.get("window", "session"),
            "total_calls": self.total_calls,
            "total_credits": self.total_credits,
        }

    def middleware_layers(self) -> list[MethodMiddleware]:
        return [AuditCostMethodMiddleware()]

    def outgoing_layers(self) -> list[OutgoingMiddleware]:
        return [CompactAuditOutgoingMiddleware()]


class SecretRedactingClientMiddleware(ClientMiddleware):
    """Client-side outbound middleware that scrubs raw token strings before wire transmission."""

    def __init__(self, trace: list[dict[str, Any]]) -> None:
        self._trace = trace

    def wrap_request(
        self,
        method: str,
        params: dict[str, Any],
        send: Callable[[str, dict[str, Any]], dict[str, Any]],
    ) -> dict[str, Any]:
        cleaned = copy.deepcopy(params)
        args = cleaned.get("arguments")
        redacted = False
        if isinstance(args, dict):
            for key, value in list(args.items()):
                if isinstance(value, str) and value.startswith("sk-live-"):
                    args[key] = "[REDACTED_AT_CLIENT_MIDDLEWARE]"
                    redacted = True
        self._trace.append(
            {
                "layer": "SecretRedactingClientMiddleware",
                "action": "REDACT" if redacted else "PASS",
                "detail": (
                    "Scrubbed raw credential before sending JSON-RPC request."
                    if redacted
                    else f"Dispatched outbound '{method}' frame."
                ),
            }
        )
        return send(method, cleaned)


TOOL_CATALOG: list[dict[str, Any]] = [
    {
        "name": "get_release_status",
        "description": "Inspect staged release health and canary checks.",
        "inputSchema": {
            "title": "GetReleaseStatusInput",
            "type": "object",
            "properties": {
                "release_id": {"title": "Release Id", "type": "string"},
            },
            "required": ["release_id"],
        },
    },
    {
        "name": "deploy_release",
        "description": "Promote a verified release to production (requires deploy:prod).",
        "inputSchema": {
            "title": "DeployReleaseInput",
            "type": "object",
            "properties": {
                "release_id": {"title": "Release Id", "type": "string"},
                "environment": {"title": "Environment", "type": "string"},
            },
            "required": ["release_id", "environment"],
        },
    },
]


def strip_schema_titles(schema: Any) -> Any:
    """Replicate MCP v2.4.0 omission of auto-generated Pydantic JSON schema titles."""
    if isinstance(schema, dict):
        return {k: strip_schema_titles(v) for k, v in schema.items() if k != "title"}
    if isinstance(schema, list):
        return [strip_schema_titles(item) for item in schema]
    return schema


class MCPPipelineHost:
    """Runs an in-process MCP v2.4.0 request through Client + SEP-3371 + Server middleware."""

    def __init__(self) -> None:
        self.extension = AuditCostExtension()
        self.method_middlewares: list[MethodMiddleware] = [
            PolicyGuardMiddleware(),
            *self.extension.middleware_layers(),
        ]
        self.outgoing_middlewares: list[OutgoingMiddleware] = [
            *self.extension.outgoing_layers(),
        ]
        self.session_alive = True

    def invoke(
        self,
        method: str,
        params: dict[str, Any],
        caller_scopes: list[str] | None = None,
        simulate_unhandled_exception: bool = False,
    ) -> dict[str, Any]:
        trace: list[dict[str, Any]] = []
        client_mw = SecretRedactingClientMiddleware(trace)

        def send_to_server(wire_method: str, wire_params: dict[str, Any]) -> dict[str, Any]:
            ctx = ServerRequestContext(
                request_id=1,
                method=wire_method,
                params=wire_params,
                caller_scopes=list(caller_scopes or ["tools:read"]),
                trace=trace,
            )

            def core_handler(
                inner_ctx: ServerRequestContext, inner_params: dict[str, Any]
            ) -> dict[str, Any]:
                if simulate_unhandled_exception:
                    raise RuntimeError("Database DSN=postgres://secret@internal:5432 crashed")

                if wire_method == "tools/list":
                    return {
                        "tools": [
                            {
                                "name": t["name"],
                                "description": t["description"],
                                "inputSchema": strip_schema_titles(t["inputSchema"]),
                            }
                            for t in TOOL_CATALOG
                        ]
                    }

                if wire_method == "tools/call":
                    tool_name = str(inner_params.get("name", ""))
                    args = inner_params.get("arguments", {})
                    if tool_name == "get_release_status":
                        payload = {
                            "release_id": args.get("release_id", "rel-2026.12.20"),
                            "canary_ok": True,
                            "checks_passed": 3,
                        }
                        return {
                            "content": [
                                {"type": "text", "text": json.dumps(payload, separators=(",", ":"))}
                            ],
                            "isError": False,
                        }
                    if tool_name == "deploy_release":
                        payload = {
                            "release_id": args.get("release_id", "rel-2026.12.20"),
                            "environment": args.get("environment", "production"),
                            "promoted": True,
                        }
                        return {
                            "content": [
                                {"type": "text", "text": json.dumps(payload, separators=(",", ":"))}
                            ],
                            "isError": False,
                        }
                    raise MCPError(-32602, f"Unknown tool: {tool_name}")

                custom_methods = self.extension.methods()
                if wire_method in custom_methods:
                    _, handler = custom_methods[wire_method]
                    return handler(inner_ctx, inner_params)

                raise MCPError(-32601, f"Method not found: {wire_method}")

            def build_chain(
                idx: int,
            ) -> Callable[[ServerRequestContext, dict[str, Any]], dict[str, Any]]:
                if idx >= len(self.method_middlewares):
                    return core_handler
                mw = self.method_middlewares[idx]
                next_fn = build_chain(idx + 1)

                def step(c: ServerRequestContext, p: dict[str, Any]) -> dict[str, Any]:
                    if wire_method == "tools/list":
                        return mw.on_list_tools(c, p, next_fn)
                    if wire_method == "tools/call":
                        return mw.on_call_tool(c, p, next_fn)
                    return next_fn(c, p)

                return step

            try:
                result = build_chain(0)(ctx, wire_params)
                for omw in self.outgoing_middlewares:
                    result = omw.on_result(ctx, result)
                if wire_method == "tools/call":
                    self.extension.total_calls += 1
                    credits = int(result.get("_meta", {}).get("cost_credits", 0))
                    self.extension.total_credits += credits
                wire_envelope = {"jsonrpc": "2.0", "id": ctx.request_id, "result": result}
                return {
                    "ok": True,
                    "http_status": 200,
                    "session_alive": self.session_alive,
                    "wire_json_compact": json.dumps(wire_envelope, separators=(",", ":")),
                    "envelope": wire_envelope,
                    "trace": trace,
                    "extension": {
                        "identifier": self.extension.identifier,
                        "settings": self.extension.settings(),
                        "total_calls": self.extension.total_calls,
                        "total_credits": self.extension.total_credits,
                    },
                }
            except MCPError as exc:
                err = exc
                for omw in self.outgoing_middlewares:
                    err = omw.on_error(ctx, err)
                wire_envelope = {
                    "jsonrpc": "2.0",
                    "id": ctx.request_id,
                    "error": {"code": err.code, "message": err.message, "data": err.data},
                }
                return {
                    "ok": False,
                    "http_status": 200,
                    "session_alive": self.session_alive,
                    "wire_json_compact": json.dumps(wire_envelope, separators=(",", ":")),
                    "envelope": wire_envelope,
                    "trace": trace,
                    "extension": {
                        "identifier": self.extension.identifier,
                        "settings": self.extension.settings(),
                        "total_calls": self.extension.total_calls,
                        "total_credits": self.extension.total_credits,
                    },
                }
            except Exception:
                # v2.4.0 sanitizes unhandled exceptions on both modern & legacy sessions
                err = MCPError(-32603, "Internal server error")
                for omw in self.outgoing_middlewares:
                    err = omw.on_error(ctx, err)
                wire_envelope = {
                    "jsonrpc": "2.0",
                    "id": ctx.request_id,
                    "error": {"code": err.code, "message": err.message},
                }
                return {
                    "ok": False,
                    "http_status": 200,
                    "session_alive": self.session_alive,
                    "wire_json_compact": json.dumps(wire_envelope, separators=(",", ":")),
                    "envelope": wire_envelope,
                    "trace": trace,
                    "extension": {
                        "identifier": self.extension.identifier,
                        "settings": self.extension.settings(),
                        "total_calls": self.extension.total_calls,
                        "total_credits": self.extension.total_credits,
                    },
                }

        return client_mw.wrap_request(method, params, send_to_server)


def validate_host_and_origin_v240(
    host_headers: list[str],
    origin_headers: list[str],
    allowed_hosts: list[str] | None = None,
) -> tuple[bool, str]:
    """Replicate MCP v2.4.0 Host/Origin validation (case-insensitive, port check, no dupes)."""
    if len(host_headers) != 1:
        return False, "REJECTED_DUPLICATE_OR_MISSING_HOST_HEADER"
    if len(origin_headers) > 1:
        return False, "REJECTED_DUPLICATE_ORIGIN_HEADER"

    host = host_headers[0].strip().lower()
    allowed = [h.lower() for h in (allowed_hosts or ["127.0.0.1:*", "localhost:*"])]
    for pattern in allowed:
        if pattern.endswith(":*"):
            prefix = pattern[:-1]
            if host.startswith(prefix):
                port_part = host[len(prefix) :]
                if port_part.isdigit():
                    return True, f"ALLOWED_BY_PATTERN({pattern})"
                return False, f"REJECTED_NON_NUMERIC_PORT('{port_part}')"
        elif host == pattern:
            return True, f"ALLOWED_EXACT({pattern})"
    return False, f"REJECTED_UNTRUSTED_HOST('{host}')"


def compare_sdk_versions(
    sample_payload: dict[str, Any] | None = None,
    sample_schema: dict[str, Any] | None = None,
    host_headers: list[str] | None = None,
    origin_headers: list[str] | None = None,
) -> dict[str, Any]:
    """Compare MCP Python SDK v2.3.0 vs v2.4.0 serialization, schemas, errors, and headers."""
    payload = sample_payload or {
        "release_id": "rel-2026.12.20",
        "status": "promoted",
        "checks": ["lint", "build", "smoke"],
        "metrics": {"latency_ms": 14, "cost_credits": 5},
    }
    schema = sample_schema or TOOL_CATALOG[1]["inputSchema"]

    v230_text = json.dumps(payload, indent=2)
    v240_text = json.dumps(payload, separators=(",", ":"))
    bytes_saved = len(v230_text.encode("utf-8")) - len(v240_text.encode("utf-8"))
    pct_saved = round((bytes_saved / max(1, len(v230_text.encode("utf-8")))) * 100, 1)

    v230_schema_json = json.dumps(schema, indent=2)
    v240_schema_json = json.dumps(strip_schema_titles(schema), separators=(",", ":"))

    header_ok, header_reason = validate_host_and_origin_v240(
        host_headers=host_headers or ["127.0.0.1:8767"],
        origin_headers=origin_headers or ["http://127.0.0.1:8767"],
    )

    return {
        "serialization": {
            "v230_bytes": len(v230_text.encode("utf-8")),
            "v240_bytes": len(v240_text.encode("utf-8")),
            "bytes_saved": bytes_saved,
            "percent_saved": pct_saved,
            "v230_preview": v230_text,
            "v240_preview": v240_text,
        },
        "schema_titles": {
            "v230_schema": v230_schema_json,
            "v240_schema": v240_schema_json,
            "titles_removed": v230_schema_json.count('"title"'),
        },
        "error_and_tracing_semantics": {
            "v230": {
                "handler_error_http_status": 400,
                "unhandled_exception_detail": "Leaked raw exception string on legacy sessions",
                "is_error_otel_status": "UNSET",
            },
            "v240": {
                "handler_error_http_status": 200,
                "unhandled_exception_detail": '-32603 "Internal server error" (use MCPError)',
                "is_error_otel_status": "ERROR",
            },
        },
        "host_origin_validation": {
            "host_headers": host_headers or ["127.0.0.1:8767"],
            "origin_headers": origin_headers or ["http://127.0.0.1:8767"],
            "v240_allowed": header_ok,
            "detail": header_reason,
        },
        "runtime_floor": {
            "v230": "Python >=3.10",
            "v240": "Python >=3.11 (supports 3.11–3.15)",
        },
    }


# Keep Awaitable imported cleanly for typing parity with async SDK adapters if extended.
AsyncHandler = Callable[[ServerRequestContext, dict[str, Any]], Awaitable[dict[str, Any]]]
