"""Development collect workflow.

dev mode now shares the full collection pipeline and only differs at the
orchestration layer: CLI/MCP do not trigger report generation for dev results.
"""

from __future__ import annotations

import argparse
from typing import Any

from agents.collect_agent.full.workflow_full import run_collect_pipeline


def run_dev_workflow(args: argparse.Namespace, environment_summary: dict[str, Any]) -> dict[str, Any]:
    """Run dev collection with the same pipeline shape as full mode."""
    return run_collect_pipeline(args, environment_summary, mode="dev")
