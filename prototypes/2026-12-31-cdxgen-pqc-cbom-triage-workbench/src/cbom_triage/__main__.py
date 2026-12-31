"""CLI entrypoint for launching the PQC CBOM Triage Workbench."""

from __future__ import annotations

from .server import run_server

if __name__ == "__main__":
    run_server()
