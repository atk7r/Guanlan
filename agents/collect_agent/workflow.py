"""collect_agent 工作流分发。"""

from __future__ import annotations

import argparse
from typing import Any

from agents.collect_agent.dev.workflow_dev import run_dev_workflow
from agents.collect_agent.full.workflow_full import run_full_workflow


def run_collect_workflow(args: argparse.Namespace, mode: str, environment_summary: dict[str, Any]) -> dict[str, Any]:
    """根据最终 mode 分发到 dev 或 full workflow。"""
    if mode == "dev":
        return run_dev_workflow(args, environment_summary)
    if mode == "full":
        return run_full_workflow(args, environment_summary)
    raise ValueError("mode must be full or dev")

