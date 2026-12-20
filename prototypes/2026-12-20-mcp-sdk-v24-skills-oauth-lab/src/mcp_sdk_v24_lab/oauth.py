"""MCP Python SDK v2.4.0 mcp.client.oauth scope step-up & issuer-bound FileOAuthStore."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal


@dataclass
class OAuthTokenRecord:
    """v2.4.0 TokenStorage record including bound_issuer and bound_client_id."""

    access_token: str
    refresh_token: str
    scopes: list[str]
    bound_issuer: str
    bound_client_id: str
    auth_mode: Literal["BrowserAuth", "ClientCredentialsAuth", "BearerAuth"]
    expires_at: float

    def has_scopes(self, required: list[str]) -> bool:
        granted = set(self.scopes)
        return all(scope in granted for scope in required)

    def to_dict(self, mask_tokens: bool = True) -> dict[str, Any]:
        data = asdict(self)
        if mask_tokens:
            data["access_token"] = self._mask(self.access_token)
            data["refresh_token"] = self._mask(self.refresh_token)
        return data

    @staticmethod
    def _mask(token: str) -> str:
        if len(token) <= 12:
            return "***"
        return f"{token[:6]}...{token[-4:]}"


class FileOAuthStore:
    """Local FileOAuthStore enforcing v2.4.0 bound_issuer + bound_client_id binding."""

    def __init__(self, store_path: Path | None = None) -> None:
        self._store_path = store_path
        self._memory: dict[str, OAuthTokenRecord] = {}
        if store_path and store_path.exists():
            raw = json.loads(store_path.read_text(encoding="utf-8"))
            for key, rec in raw.items():
                self._memory[key] = OAuthTokenRecord(**rec)

    @staticmethod
    def _key(issuer: str, client_id: str) -> str:
        return f"{issuer.rstrip('/')}::{client_id}"

    def save(self, record: OAuthTokenRecord) -> None:
        key = self._key(record.bound_issuer, record.bound_client_id)
        self._memory[key] = record
        if self._store_path:
            self._store_path.parent.mkdir(parents=True, exist_ok=True)
            serialized = {k: asdict(v) for k, v in self._memory.items()}
            self._store_path.write_text(json.dumps(serialized, indent=2), encoding="utf-8")

    def load(self, expected_issuer: str, expected_client_id: str) -> OAuthTokenRecord | None:
        key = self._key(expected_issuer, expected_client_id)
        return self._memory.get(key)

    def validate_binding(
        self,
        record: OAuthTokenRecord,
        expected_issuer: str,
        expected_client_id: str,
    ) -> tuple[bool, str]:
        if record.bound_issuer.rstrip("/") != expected_issuer.rstrip("/"):
            return (
                False,
                (
                    f"TOKEN_ISSUER_MISMATCH: token bound to '{record.bound_issuer}' "
                    f"rejected by '{expected_issuer}'"
                ),
            )
        if record.bound_client_id != expected_client_id:
            return (
                False,
                (
                    f"TOKEN_CLIENT_MISMATCH: token bound to '{record.bound_client_id}' "
                    f"rejected for client '{expected_client_id}'"
                ),
            )
        if record.expires_at < time.time():
            return False, "TOKEN_EXPIRED"
        return True, "OK"


class MockOAuthAuthServer:
    """Deterministic local OAuth 2.1 + PKCE authorization server for MOCK_MODE=1."""

    def __init__(
        self,
        issuer: str = "https://auth.local.mcp.test",
        resource_id: str = "http://127.0.0.1:8767/mcp",
    ) -> None:
        self.issuer = issuer
        self.resource_id = resource_id
        self._pending_codes: dict[str, dict[str, Any]] = {}

    def metadata(self) -> dict[str, Any]:
        return {
            "issuer": self.issuer,
            "authorization_endpoint": f"{self.issuer}/oauth/authorize",
            "token_endpoint": f"{self.issuer}/oauth/token",
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": ["skills:read", "tools:read", "deploy:prod", "secrets:rotate"],
        }

    def issue_initial_token(
        self,
        client_id: str,
        scopes: list[str],
        auth_mode: Literal["BrowserAuth", "ClientCredentialsAuth", "BearerAuth"] = "BrowserAuth",
    ) -> OAuthTokenRecord:
        suffix = secrets.token_hex(4)
        return OAuthTokenRecord(
            access_token=f"mcp_tok_{suffix}",
            refresh_token=f"mcp_ref_{suffix}",
            scopes=sorted(set(scopes)),
            bound_issuer=self.issuer,
            bound_client_id=client_id,
            auth_mode=auth_mode,
            expires_at=time.time() + 3600,
        )

    def create_pkce_challenge(
        self,
        client_id: str,
        requested_scopes: list[str],
    ) -> dict[str, str]:
        verifier = secrets.token_urlsafe(24)
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
        challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
        code = f"code_{secrets.token_hex(6)}"
        self._pending_codes[code] = {
            "client_id": client_id,
            "scopes": sorted(set(requested_scopes)),
            "code_challenge": challenge,
        }
        return {
            "authorization_code": code,
            "code_verifier": verifier,
            "code_challenge": challenge,
            "authorize_url": (
                f"{self.issuer}/oauth/authorize?client_id={client_id}"
                f"&scope={'+'.join(requested_scopes)}&code_challenge={challenge}"
                "&code_challenge_method=S256"
            ),
        }

    def exchange_code(
        self,
        code: str,
        code_verifier: str,
        client_id: str,
        existing_scopes: list[str] | None = None,
    ) -> OAuthTokenRecord:
        entry = self._pending_codes.pop(code, None)
        if entry is None:
            raise PermissionError("INVALID_AUTH_CODE")
        if entry["client_id"] != client_id:
            raise PermissionError("CLIENT_ID_MISMATCH")

        digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
        computed_challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
        if computed_challenge != entry["code_challenge"]:
            raise PermissionError("PKCE_VERIFIER_MISMATCH")

        merged_scopes = sorted(set(existing_scopes or []) | set(entry["scopes"]))
        return self.issue_initial_token(client_id=client_id, scopes=merged_scopes)


TOOL_SCOPE_REQUIREMENTS: dict[str, list[str]] = {
    "get_release_status": ["tools:read"],
    "deploy_release": ["tools:read", "deploy:prod"],
    "rotate_signing_key": ["tools:read", "secrets:rotate"],
}


def run_scope_stepup_flow(
    tool_name: str,
    initial_scopes: list[str],
    approve_stepup: bool = True,
    simulate_cross_issuer_replay: bool = False,
    auth_mode: Literal["BrowserAuth", "ClientCredentialsAuth", "BearerAuth"] = "BrowserAuth",
    client_id: str = "mcp-workbench-cli",
    store: FileOAuthStore | None = None,
) -> dict[str, Any]:
    """Execute end-to-end MCP 2.4.0 OAuth scope step-up & FileOAuthStore binding trace."""
    oauth_store = store or FileOAuthStore()
    auth_server = MockOAuthAuthServer()
    required_scopes = TOOL_SCOPE_REQUIREMENTS.get(tool_name, ["tools:read"])

    token = auth_server.issue_initial_token(
        client_id=client_id,
        scopes=initial_scopes,
        auth_mode=auth_mode,
    )
    oauth_store.save(token)

    steps: list[dict[str, Any]] = [
        {
            "step": "1_discover_and_bind",
            "status": "OK",
            "detail": (
                f"{auth_mode} loaded token from FileOAuthStore bound to "
                f"issuer='{token.bound_issuer}', client_id='{token.bound_client_id}' "
                f"with scopes={token.scopes}."
            ),
        }
    ]

    if simulate_cross_issuer_replay:
        rogue_issuer = "https://rogue-auth.invalid.test"
        ok, reason = oauth_store.validate_binding(
            token, expected_issuer=rogue_issuer, expected_client_id=client_id
        )
        steps.append(
            {
                "step": "2_binding_check",
                "status": "REJECTED",
                "detail": reason,
            }
        )
        return {
            "outcome": "REJECTED_BINDING",
            "http_status": 401,
            "tool_name": tool_name,
            "required_scopes": required_scopes,
            "auth_mode": auth_mode,
            "token_record": token.to_dict(),
            "steps": steps,
            "www_authenticate": None,
        }

    # Check if initial token already satisfies required scopes
    if token.has_scopes(required_scopes):
        steps.append(
            {
                "step": "2_call_tool",
                "status": "ALLOWED",
                "detail": f"Token already holds {required_scopes}; tool '{tool_name}' executed.",
            }
        )
        return {
            "outcome": "AUTHORIZED_DIRECT",
            "http_status": 200,
            "tool_name": tool_name,
            "required_scopes": required_scopes,
            "auth_mode": auth_mode,
            "token_record": token.to_dict(),
            "steps": steps,
            "www_authenticate": None,
        }

    # Step 2: Server returns 401 insufficient_scope challenge
    scope_str = " ".join(required_scopes)
    www_auth = (
        f'Bearer error="insufficient_scope", '
        f'resource_metadata="{auth_server.resource_id}/.well-known/oauth-protected-resource", '
        f'scope="{scope_str}"'
    )
    steps.append(
        {
            "step": "2_initial_call_rejected",
            "status": "401_CHALLENGE",
            "detail": (
                f"Tool '{tool_name}' requires {required_scopes}; token only has {token.scopes}. "
                "Server returned 401 WWW-Authenticate step-up challenge."
            ),
        }
    )

    if not approve_stepup or auth_mode == "BearerAuth":
        reason = (
            "Static BearerAuth cannot perform interactive scope step-up."
            if auth_mode == "BearerAuth"
            else "User denied OAuth scope step-up consent prompt."
        )
        steps.append({"step": "3_stepup_aborted", "status": "DENIED", "detail": reason})
        return {
            "outcome": "STEP_UP_DENIED",
            "http_status": 403,
            "tool_name": tool_name,
            "required_scopes": required_scopes,
            "auth_mode": auth_mode,
            "token_record": token.to_dict(),
            "steps": steps,
            "www_authenticate": www_auth,
        }

    # Step 3: PKCE step-up exchange & FileOAuthStore persistence
    pkce = auth_server.create_pkce_challenge(client_id=client_id, requested_scopes=required_scopes)
    steps.append(
        {
            "step": "3_pkce_authorize",
            "status": "CONSENT_GRANTED",
            "detail": f"{auth_mode} opened PKCE S256 flow: {pkce['authorize_url']}",
        }
    )

    upgraded = auth_server.exchange_code(
        code=pkce["authorization_code"],
        code_verifier=pkce["code_verifier"],
        client_id=client_id,
        existing_scopes=token.scopes,
    )
    oauth_store.save(upgraded)
    steps.append(
        {
            "step": "4_token_upgraded",
            "status": "PERSISTED",
            "detail": (
                f"FileOAuthStore persisted upgraded token with scopes={upgraded.scopes}, "
                f"bound_issuer='{upgraded.bound_issuer}', "
                f"bound_client_id='{upgraded.bound_client_id}'."
            ),
        }
    )

    # Step 4: Replay tool call with upgraded token
    steps.append(
        {
            "step": "5_retry_tool",
            "status": "ALLOWED",
            "detail": f"Retried '{tool_name}' with stepped-up token -> HTTP 200 OK.",
        }
    )
    return {
        "outcome": "STEP_UP_GRANTED",
        "http_status": 200,
        "tool_name": tool_name,
        "required_scopes": required_scopes,
        "auth_mode": auth_mode,
        "token_record": upgraded.to_dict(),
        "steps": steps,
        "www_authenticate": www_auth,
    }
