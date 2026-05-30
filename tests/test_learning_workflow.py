"""Coverage for the standalone learning + memory workflow and show_collect."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agents.strategy_learning_agent import workflow as learning_workflow
from scripts import show_collect


def _collect_payload() -> dict:
    return {
        "target": "example.edu",
        "mode": "full",
        "summary": {"task_count": 2, "success_tasks": 1, "skipped_tasks": 1, "error_count": 0, "asset_count": 2},
        "verification_summary": {"alive_probe_assets": 1, "alive_probe_failures": 0, "real_ip_assets": 0, "unreachable_reasons": {}},
        "assets": [
            {
                "asset": "https://sso.example.edu",
                "asset_type": "url",
                "source": "alive_probe",
                "raw": {"query": 'domain="example.edu"', "merged_sources": [{"source": "quake", "raw": {"query": 'domain="example.edu"'}}]},
                "tags": [],
                "confidence": 0.9,
                "metadata": {"status_code": 200, "title": "统一身份认证", "server": "nginx", "port": 443, "protocol": "https"},
            },
            {
                "asset": "https://noise.example.edu",
                "asset_type": "url",
                "source": "quake",
                "raw": {"query": 'domain="example.edu"'},
                "tags": ["待验证"],
                "confidence": 0.5,
                "metadata": {"status_code": 404, "title": "404 Not Found"},
            },
        ],
    }


class LearningWorkflowTests(unittest.TestCase):
    def test_write_memory_creates_feature_store_and_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            collect_path = root / "output" / "collect_agent" / "full_results" / "example.edu.json"
            collect_path.parent.mkdir(parents=True, exist_ok=True)
            collect_path.write_text(json.dumps(_collect_payload(), ensure_ascii=False), encoding="utf-8")

            feature_dir = root / "features"
            summary_dir = root / "summaries"
            with (
                patch.object(learning_workflow, "READABLE_ROOTS", (collect_path.parent.parent,)),
                patch.object(learning_workflow, "SUMMARY_DIR", summary_dir),
                patch("osint_mcp.memory_server.tools.FEATURE_DIR", feature_dir),
            ):
                result = learning_workflow.run_learning_workflow(
                    target="example.edu",
                    target_type="education",
                    collect_result_path=str(collect_path),
                    learning_config={"keyword_candidates": ["统一身份认证"], "high_value_keywords": []},
                    write_memory=True,
                )

            self.assertEqual(result["lesson_count"], 1)
            self.assertEqual(result["memory"]["updated_categories"], 1)
            store_path = feature_dir / "education-lessons.json"
            self.assertTrue(store_path.exists())
            store = json.loads(store_path.read_text(encoding="utf-8"))
            self.assertIn("统一身份认证", store["features"]["title"])
            self.assertTrue(Path(result["summary_path"]).exists())

    def test_no_write_returns_proposal_and_writes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            collect_path = root / "output" / "collect_agent" / "dev_results" / "example.edu.json"
            collect_path.parent.mkdir(parents=True, exist_ok=True)
            collect_path.write_text(json.dumps(_collect_payload(), ensure_ascii=False), encoding="utf-8")

            feature_dir = root / "features"
            with (
                patch.object(learning_workflow, "READABLE_ROOTS", (collect_path.parent.parent,)),
                patch.object(learning_workflow, "SUMMARY_DIR", root / "summaries"),
                patch("osint_mcp.memory_server.tools.FEATURE_DIR", feature_dir),
            ):
                result = learning_workflow.run_learning_workflow(
                    target="example.edu",
                    target_type="education",
                    collect_result_path=str(collect_path),
                    learning_config={"keyword_candidates": ["统一身份认证"]},
                    write_memory=False,
                )

            self.assertNotIn("memory", result)
            self.assertIn("canonicalization", result)
            self.assertFalse((feature_dir / "education-lessons.json").exists())

    def test_rejects_path_outside_readable_roots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            outside = Path(tmp) / "evil.json"
            outside.write_text("{}", encoding="utf-8")
            with self.assertRaises(ValueError):
                learning_workflow.run_learning_workflow(
                    target="x", target_type="generic", collect_result_path=str(outside)
                )


class ShowCollectTests(unittest.TestCase):
    def test_summarize_layers_and_high_value(self) -> None:
        view = show_collect.summarize(_collect_payload())
        self.assertEqual(view["asset_count"], 2)
        self.assertEqual([a["asset"] for a in view["confirmed"]], ["https://sso.example.edu"])
        self.assertEqual(view["pending_count"], 1)
        self.assertEqual([a["asset"] for a in view["high_value"]], ["https://sso.example.edu"])

    def test_render_is_utf8_text(self) -> None:
        text = show_collect.render(show_collect.summarize(_collect_payload()))
        self.assertIn("统一身份认证", text)
        self.assertIn("confirmed", text)


if __name__ == "__main__":
    unittest.main()
