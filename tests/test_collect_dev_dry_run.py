"""Offline dry-run coverage for dev collection via the shared full pipeline."""

from __future__ import annotations

import argparse
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agents.collect_agent.dev import workflow_dev
from agents.collect_agent.full import workflow_full
from agents.strategy_learning_agent.learner import learn_from_collect_result
from agents.strategy_memory_agent.canonicalizer import TermResolver
from agents.strategy_memory_agent.feature_store import empty_feature_store, update_feature_store
from agents.strategy_memory_agent.schemas import LessonRecord
from osint_ai.ai import report_writer
from osint_ai.schemas import Asset
from osint_ai.worker_pool import ExecutionSummary


def _fofa_asset(asset: str, title: str) -> Asset:
    return Asset(
        asset=asset,
        asset_type="url",
        source="fofa",
        raw={"query": 'domain="example.edu"'},
        confidence=0.68,
        metadata={
            "status_code": 200,
            "title": title,
            "server": "nginx",
            "port": 443,
            "protocol": "https",
        },
    )


class CollectDevDryRunTests(unittest.TestCase):
    def test_dev_collect_to_report_learning_and_memory_without_network(self) -> None:
        pending = _fofa_asset("https://portal.example.edu", "Campus Portal")
        confirmed_query_hit = _fofa_asset("https://sso.example.edu", "SSO Login")
        alive_confirmed = Asset(
            asset="https://sso.example.edu",
            asset_type="url",
            source="alive_probe",
            raw={},
            confidence=0.9,
            metadata={
                "status_code": 200,
                "title": "SSO Login",
                "server": "nginx",
                "final_url": "https://sso.example.edu",
                "probe_origin": "https://sso.example.edu",
                "tls": {"https": True},
                "tls_error": None,
            },
        )
        verification_summary = {
            "input_assets": 2,
            "dns_targets": 0,
            "real_ip_targets": 0,
            "alive_probe_targets": 2,
            "dns_assets": 0,
            "real_ip_assets": 0,
            "alive_probe_assets": 1,
            "alive_probe_failures": 1,
            "unreachable_reasons": {"timeout": 1},
        }

        async def fake_dispatch(query_tasks, settings=None, writer=None, errors=None):  # noqa: ANN001
            await writer.write_assets([pending, confirmed_query_hit])
            return ExecutionSummary(success_tasks=len(query_tasks), total_tasks=len(query_tasks))

        async def fake_verify(probe_assets, settings):  # noqa: ANN001
            return [alive_confirmed], verification_summary

        args = argparse.Namespace(target="Example.edu", target_type="education", strategy=None, size=1, progress=None)
        tasks = [{"collector": "fofa", "query": 'domain="example.edu"', "size": 2, "priority": "high"}]
        with tempfile.TemporaryDirectory() as tmp:
            project_root = Path(tmp)
            with (
                patch.object(workflow_full, "PROJECT_ROOT", project_root),
                patch.object(workflow_full, "_load_tasks", return_value=tasks),
                patch.object(workflow_full, "async_dispatch_tasks", side_effect=fake_dispatch),
                patch.object(workflow_full, "verify_assets_async", side_effect=fake_verify),
                patch.object(workflow_full, "dnsx_available", return_value=False),
            ):
                payload = workflow_dev.run_dev_workflow(args, {"network": "mocked"})

        self.assertEqual(payload["mode"], "dev")
        self.assertEqual(payload["summary"]["asset_count"], 2)
        self.assertEqual(payload["summary"]["query_task_count"], 1)
        self.assertTrue(Path(payload["paths"]["dev_result"]).is_absolute())
        self.assertNotIn("collect_result", payload["paths"])
        self.assertEqual(payload["verification_summary"]["alive_probe_assets"], 1)
        self.assertIn("strategy_summary", payload)
        self.assertIn("wildcard_clusters", payload)
        for removed in ("queries_tested", "cache_used", "skipped_modules", "tls_summary"):
            self.assertNotIn(removed, payload)
            self.assertNotIn(removed, payload["summary"])

        assets = [Asset.from_dict(item) for item in payload["assets"]]
        layers = report_writer._layer_assets(assets)
        self.assertEqual([item.asset for item in layers["confirmed"]], ["https://sso.example.edu"])
        self.assertIn("https://portal.example.edu", [item.asset for item in layers["pending"]])

        lessons = learn_from_collect_result(
            "example.edu",
            "education",
            payload,
            config={
                "keyword_candidates": ["sso", "portal"],
                "high_value_keywords": [],
                "max_learned_keywords": 10,
            },
        )
        self.assertTrue(lessons)
        self.assertTrue(any(lesson.metrics.confirmed == 1 for lesson in lessons))
        self.assertTrue(any(lesson.metrics.learned_query_terms for lesson in lessons))

        memory_lessons = [LessonRecord.from_dict(lesson.to_dict()) for lesson in lessons]
        store = empty_feature_store("education")
        updated_once = update_feature_store(store, memory_lessons, term_resolver=TermResolver(store))
        updated_twice = update_feature_store(updated_once, memory_lessons, term_resolver=TermResolver(updated_once))
        title_features = updated_twice["features"]["title"]
        self.assertIn("sso", {key.lower() for key in title_features})
        self.assertEqual(next(record["hits"] for key, record in title_features.items() if key.lower() == "sso"), 2)

    def test_dev_and_full_payload_shapes_match_except_mode_and_path(self) -> None:
        async def fake_dispatch(query_tasks, settings=None, writer=None, errors=None):  # noqa: ANN001
            await writer.write_assets([_fofa_asset("https://portal.example.edu", "Campus Portal")])
            return ExecutionSummary(success_tasks=len(query_tasks), total_tasks=len(query_tasks))

        async def fake_verify(probe_assets, settings):  # noqa: ANN001
            return [], {
                "input_assets": len(probe_assets),
                "dns_targets": 0,
                "real_ip_targets": 0,
                "alive_probe_targets": len(probe_assets),
                "dns_assets": 0,
                "real_ip_assets": 0,
                "alive_probe_assets": 0,
            }

        args = argparse.Namespace(target="Example.edu", target_type="education", strategy=None, size=1, progress=None)
        tasks = [{"collector": "fofa", "query": 'domain="example.edu"', "size": 1}]
        with tempfile.TemporaryDirectory() as tmp:
            project_root = Path(tmp)
            with (
                patch.object(workflow_full, "PROJECT_ROOT", project_root),
                patch.object(workflow_full, "_load_tasks", return_value=tasks),
                patch.object(workflow_full, "async_dispatch_tasks", side_effect=fake_dispatch),
                patch.object(workflow_full, "verify_assets_async", side_effect=fake_verify),
                patch.object(workflow_full, "dnsx_available", return_value=False),
            ):
                dev_payload = workflow_full.run_collect_pipeline(args, {"network": "mocked"}, mode="dev")
                full_payload = workflow_full.run_collect_pipeline(args, {"network": "mocked"}, mode="full")

        ignored = {"created_at", "updated_at", "mode", "paths"}
        self.assertEqual(set(dev_payload) - ignored, set(full_payload) - ignored)
        self.assertEqual(set(dev_payload["summary"]), set(full_payload["summary"]))
        self.assertEqual(set(dev_payload["paths"]), {"dev_result"})
        self.assertEqual(set(full_payload["paths"]), {"collect_result"})
        self.assertNotIn("queries_tested", dev_payload)


if __name__ == "__main__":
    unittest.main()
