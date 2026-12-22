"""Offline CI/CD Trust-Boundary Break-and-Fix Workbench."""

from .analyzer import analyze_and_simulate
from .parsers import (
    inspect_build_backend_py,
    parse_preview_config,
    parse_pyproject_toml,
    parse_workflow_yaml,
)
from .scenarios import SCENARIOS, get_scenario

__all__ = [
    "SCENARIOS",
    "analyze_and_simulate",
    "get_scenario",
    "inspect_build_backend_py",
    "parse_preview_config",
    "parse_pyproject_toml",
    "parse_workflow_yaml",
]
__version__ = "0.1.0"
