"""Configuration defaults for the offline Agent Skill Supply-Chain Defense Lab."""

from __future__ import annotations

import os
from dataclasses import dataclass

ENTROPY_THRESHOLD = 4.4
MIN_ENCODED_LITERAL_LEN = 48
MAX_DEFLATE_BYTES = 16384


@dataclass(frozen=True)
class LabConfig:
    """Runtime configuration with strict offline MOCK_MODE=1 defaults."""

    mock_mode: bool = True
    host: str = "127.0.0.1"
    port: int = 18784
    quiet_http: bool = False

    @classmethod
    def from_env(cls) -> LabConfig:
        mock_raw = os.environ.get("MOCK_MODE", "1").strip().lower()
        mock_mode = mock_raw not in {"0", "false", "no"}
        host = os.environ.get("HOST", "127.0.0.1").strip() or "127.0.0.1"
        port = int(os.environ.get("PORT", "18784"))
        quiet_raw = os.environ.get("QUIET_HTTP", "0").strip().lower()
        quiet_http = quiet_raw in {"1", "true", "yes"}
        return cls(
            mock_mode=mock_mode,
            host=host,
            port=port,
            quiet_http=quiet_http,
        )
