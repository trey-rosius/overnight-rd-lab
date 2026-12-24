"""CLI entry point for `python3 -m skill_supply_lab`."""

from __future__ import annotations

from skill_supply_lab.config import LabConfig
from skill_supply_lab.server import run_server


def main() -> None:
    run_server(LabConfig.from_env())


if __name__ == "__main__":
    main()
