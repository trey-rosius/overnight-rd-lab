"""Module entrypoint for `python3 -m litellm_ssrf_lab`."""

from __future__ import annotations

from .server import run_server

if __name__ == "__main__":
    run_server()
