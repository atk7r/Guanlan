"""Full workflow runner."""

from __future__ import annotations

import argparse
from typing import Any

from agents.collect_agent.full.workflow_full import run_full_workflow


def run(args: argparse.Namespace, environment_summary: dict[str, Any]) -> dict[str, Any]:
    """运行正式采集模式。"""
    return run_full_workflow(args, environment_summary)

