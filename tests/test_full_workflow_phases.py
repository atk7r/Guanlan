"""Tests for full-mode query phase ordering."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from agents.collect_agent.full import workflow_full
from osint_ai.error_log import ErrorRecorder
from osint_ai.schemas import Asset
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


class ProbeAssetPreparationTests(unittest.TestCase):
    def test_prepare_probe_assets_normalizes_merges_then_truncates(self) -> None:
        assets = [
            Asset(
                asset="https://a.edu",
                asset_type="url",
                source="fofa",
                raw={"source_record": {"host": "https://a.edu", "ip": "1.1.1.1", "port": "443", "title": "A"}},
                metadata={},
            ),
            Asset(
                asset="a.edu",
                asset_type="domain",
                source="quake",
                raw={
                    "source_record": {
                        "ip": "1.1.1.1",
                        "port": 443,
                        "service": {"name": "http/ssl", "http": {"host": "a.edu", "title": "A2"}},
                    }
                },
                metadata={},
            ),
            Asset(
                asset="https://b.edu:8080",
                asset_type="url",
                source="fofa",
                raw={"source_record": {"host": "https://b.edu:8080", "port": "8080", "title": "B"}},
                metadata={},
            ),
        ]

        prepared = workflow_full._prepare_probe_assets(assets, max_assets=1)

        self.assertEqual(len(prepared), 1)
        self.assertEqual(prepared[0].metadata["canonical_key"], "a.edu")
        self.assertEqual(sorted(prepared[0].metadata["sources"]), ["fofa", "quake"])


class RootExtractionTests(unittest.TestCase):
    def test_roots_from_tasks_extracts_domain_scope(self) -> None:
        tasks = [
            {"collector": "fofa", "query": 'domain="a.edu.cn" && title="portal"'},
            {"collector": "quake", "query": 'domain:"a.cn" AND service:"http"'},
            {"collector": "hunter", "query": 'domain = "A.EDU.CN"'},
        ]

        self.assertEqual(workflow_full._roots_from_tasks(tasks, "a.edu.cn"), ["a.edu.cn", "a.cn"])

    def test_roots_from_tasks_falls_back_to_target(self) -> None:
        tasks = [{"collector": "fofa", "query": 'title="portal"'}]

        self.assertEqual(workflow_full._roots_from_tasks(tasks, "a.edu.cn"), ["a.edu.cn"])


if __name__ == "__main__":
    unittest.main()
