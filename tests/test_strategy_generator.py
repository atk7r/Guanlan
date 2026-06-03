"""Tests for the deterministic strategy generator fallback."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from agents.strategy_agent.strategy_generator import generate_strategy, generate_tasks


class StrategyGeneratorTests(unittest.TestCase):
    @patch.dict("os.environ", {"ZEROZONE_KEY_ID": "", "QIANXIN_HUNTER_API_KEY": ""})
    def test_generate_tasks_defaults_to_two_sources_without_zerozone_key(self) -> None:
        tasks = generate_tasks("Example.COM.", size=25)

        self.assertEqual([task["collector"] for task in tasks], ["fofa", "quake"])
        self.assertEqual([task["query"] for task in tasks], ['domain="example.com"', 'domain:"example.com"'])
        self.assertTrue(all(task["size"] == 25 for task in tasks))
        self.assertTrue(all(task["priority"] == "high" for task in tasks))

    @patch.dict("os.environ", {"ZEROZONE_KEY_ID": "demo-key", "QIANXIN_HUNTER_API_KEY": ""})
    def test_generate_tasks_includes_zerozone_org_queries_when_key_configured(self) -> None:
        tasks = generate_tasks("example.com")

        self.assertEqual([task["collector"] for task in tasks[:3]], ["fofa", "quake", "zerozone"])
        self.assertEqual(tasks[0]["query"], 'domain="example.com"')
        self.assertEqual(tasks[1]["query"], 'domain:"example.com"')
        self.assertIn("example.com", [task["query"] for task in tasks if task["collector"] == "zerozone"])
        self.assertTrue(all(task.get("source_role") == "organization_attack_surface" for task in tasks if task["collector"] == "zerozone"))

    @patch.dict("os.environ", {"ZEROZONE_KEY_ID": "demo-key", "QIANXIN_HUNTER_API_KEY": ""})
    def test_generate_strategy_query_intents_follow_generated_tasks(self) -> None:
        strategy = generate_strategy("example.com")

        task_collectors = [task["collector"] for task in strategy["tasks"]]
        mapping_collectors = [
            intent["platform_mapping"][0]["collector"]
            for intent in strategy["query_intents"]
        ]
        self.assertEqual(task_collectors[:3], ["fofa", "quake", "zerozone"])
        self.assertEqual(mapping_collectors, task_collectors)

    @patch.dict("os.environ", {"ZEROZONE_KEY_ID": "", "QIANXIN_HUNTER_API_KEY": "demo-key"})
    def test_generate_tasks_includes_hunter_when_key_configured(self) -> None:
        tasks = generate_tasks("example.com")

        self.assertEqual([task["collector"] for task in tasks], ["fofa", "quake", "hunter"])


if __name__ == "__main__":
    unittest.main()
