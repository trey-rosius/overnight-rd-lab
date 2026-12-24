"""Agent Skill Supply-Chain Defense Lab package."""

from skill_supply_lab.analyzer import analyze_bundle, compute_tree_manifest
from skill_supply_lab.config import LabConfig
from skill_supply_lab.fixtures import get_scenario, list_scenarios
from skill_supply_lab.simulator import simulate_install

__version__ = "0.1.0"

__all__ = [
    "LabConfig",
    "__version__",
    "analyze_bundle",
    "compute_tree_manifest",
    "get_scenario",
    "list_scenarios",
    "simulate_install",
]
