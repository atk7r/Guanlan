"""Tests for full-mode query phase ordering."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from agents.collect_agent.full import workflow_full
from osint_ai.error_log import ErrorRecorder
from osint_ai.worker_pool import ExecutionSummary


class QueryPhaseTests(unittest.IsolatedAsyncioTestCase):
    async def test_hunter_runs_after_primary_sources(self) -> None:
        calls: list[list[str]] = []

        async def fake_dispatch(tasks, settings=None, writer=None, errors=None):  # noqa: ANN001
            calls.append([task["collector"] for task in tasks])
            return ExecutionSummary(success_tasks=len(tasks), total_tasks=len(tasks))

        query_tasks = [
            {"collector": "fofa", "query": 'domain="a.com"'},
            {"collector": "quake", "query": 'domain:"a.com"'},
            {"collector": "zerozone", "query": "a.com"},
            {"collector": "hunter", "query": 'domain="a.com"'},
        ]

        with patch.object(workflow_full, "async_dispatch_tasks", side_effect=fake_dispatch):
            summary = await workflow_full._dispatch_query_phases(
                query_tasks,
                settings=object(),  # type: ignore[arg-type]
                writer=object(),  # type: ignore[arg-type]
                errors=ErrorRecorder(),
            )

        self.assertEqual(calls, [["fofa", "quake", "zerozone"], ["hunter"]])
        self.assertEqual(summary.success_tasks, 4)
        self.assertEqual(summary.total_tasks, 4)


if __name__ == "__main__":
    unittest.main()
