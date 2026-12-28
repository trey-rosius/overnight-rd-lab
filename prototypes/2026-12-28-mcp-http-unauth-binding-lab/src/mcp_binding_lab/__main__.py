"""CLI and HTTP server entrypoint for the CVE-2026-81735 break-and-fix lab."""

from __future__ import annotations

import os

from .server import run_server


def main() -> None:
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8765"))
    run_server(host=host, port=port)


if __name__ == "__main__":
    main()
