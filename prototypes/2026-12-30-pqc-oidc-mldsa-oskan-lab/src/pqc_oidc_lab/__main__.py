"""CLI entrypoint for Post-Quantum OIDC & JWK-Agility Workbench."""

from __future__ import annotations

import os

from .server import serve

if __name__ == "__main__":
    os.environ.setdefault("MOCK_MODE", "1")
    serve()
