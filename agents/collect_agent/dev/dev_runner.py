"""Dev workflow runner."""

from __future__ import annotations

import argparse
from typing import Any

from agents.collect_agent.dev.workflow_dev import run_dev_workflow


def run(args: argparse.Namespace, environment_summary: dict[str, Any]) -> dict[str, Any]:
    """运行 dev 采集模式。"""
    return run_dev_workflow(args, environment_summary)

