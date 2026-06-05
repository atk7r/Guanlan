"""Offline dry-run coverage for the dev collection pipeline."""

from __future__ import annotations

import argparse
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agents.strategy_learning_agent.learner import learn_from_collect_result
from agents.strategy_memory_agent.canonicalizer import TermResolver
from agents.strategy_memory_agent.feature_store import empty_feature_store, update_feature_store
from agents.strategy_memory_agent.schemas import LessonRecord
from osint_ai.ai import report_writer
from osint_ai.schemas import Asset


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
        from agents.collect_agent.dev import workflow_dev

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

        args = argparse.Namespace(target="Example.edu", target_type="education", strategy=None, size=1, progress=None)
        with tempfile.TemporaryDirectory() as tmp:
            project_root = Path(tmp)
            with (
                patch.object(workflow_dev, "PROJECT_ROOT", project_root),
                patch.object(workflow_dev, "_load_tasks", return_value=([{"collector": "fofa", "query": 'domain="example.edu"', "size": 2, "priority": "high"}], False)),
                patch.object(workflow_dev, "dispatch_task", return_value=[pending, confirmed_query_hit]),
                patch.object(workflow_dev, "_confirm_assets_concurrently", return_value=[]),
                patch.object(workflow_dev, "verify_assets_sync", return_value=([alive_confirmed], verification_summary)),
            ):
                payload = workflow_dev.run_dev_workflow(args, {"network": "mocked"})

        self.assertEqual(payload["mode"], "dev")
        self.assertEqual(payload["summary"]["asset_count"], 2)
        self.assertTrue(Path(payload["paths"]["dev_result"]).is_absolute())
        self.assertEqual(payload["verification_summary"]["alive_probe_assets"], 1)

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


if __name__ == "__main__":
    unittest.main()
