"""Tests for intent-based strategy rendering in strategy_library."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from agents.strategy_agent import strategy_library as sl


@patch.dict("os.environ", {"ZEROZONE_KEY_ID": "", "QIANXIN_HUNTER_API_KEY": ""})
class RenderIntentsTests(unittest.TestCase):
    def test_intents_expand_to_fofa_and_quake_tasks(self) -> None:
        strategy = {
            "target": "{{root_domain}}",
            "intents": [
                {"purpose": "domain discovery", "filters": {"domain": "{{root_domain}}"}}
            ],
        }
        rendered = sl.render_strategy_variables(strategy, {"root_domain": "a.edu.cn"})

        self.assertNotIn("intents", rendered)
        collectors = sorted(t["collector"] for t in rendered["tasks"])
        self.assertEqual(collectors, ["fofa", "quake"])
        queries = {t["collector"]: t["query"] for t in rendered["tasks"]}
        self.assertEqual(queries["fofa"], 'domain="a.edu.cn"')
        self.assertEqual(queries["quake"], 'domain:"a.edu.cn"')

    def test_variables_render_inside_filter_lists(self) -> None:
        strategy = {
            "intents": [
                {
                    "filters": {
                        "domain": "{{root_domain}}",
                        "title_any": ["Login", "{{target_name}}"],
                    }
                }
            ]
        }
        rendered = sl.render_strategy_variables(
            strategy, {"root_domain": "a.edu.cn", "target_name": "Example University"}
        )
        fofa = next(t for t in rendered["tasks"] if t["collector"] == "fofa")
        self.assertIn('domain="a.edu.cn"', fofa["query"])
        self.assertIn('title="Example University"', fofa["query"])

    def test_root_domain_falls_back_to_root_domains_list(self) -> None:
        strategy = {"intents": [{"filters": {"domain": "{{root_domain}}"}}]}
        rendered = sl.render_strategy_variables(
            strategy, {"root_domains": ["first.com", "second.com"]}
        )
        fofa = next(t for t in rendered["tasks"] if t["collector"] == "fofa")
        self.assertEqual(fofa["query"], 'domain="first.com"')

    def test_expanded_tasks_pass_validation(self) -> None:
        strategy = {
            "intents": [
                {"priority": "high", "size": 100, "filters": {"domain": "{{root_domain}}"}},
                {
                    "priority": "high",
                    "size": 50,
                    "filters": {
                        "domain": "{{root_domain}}",
                        "title_any": ["SSO", "Login"],
                    },
                },
            ]
        }
        rendered = sl.render_strategy_variables(strategy, {"root_domain": "a.edu.cn"})
        self.assertEqual(len(rendered["tasks"]), 4)
        for task in rendered["tasks"]:
            self.assertIn(task["collector"], {"fofa", "quake"})
            self.assertTrue(task["query"])


@patch.dict("os.environ", {"ZEROZONE_KEY_ID": "", "QIANXIN_HUNTER_API_KEY": ""})
class BackwardCompatTests(unittest.TestCase):
    def test_legacy_tasks_only_format_unchanged(self) -> None:
        strategy = {
            "target": "{{root_domain}}",
            "tasks": [
                {"collector": "fofa", "query": 'domain="{{root_domain}}"', "priority": "high"}
            ],
        }
        rendered = sl.render_strategy_variables(strategy, {"root_domain": "a.com"})
        self.assertEqual(len(rendered["tasks"]), 1)
        self.assertEqual(rendered["tasks"][0]["query"], 'domain="a.com"')

    def test_intents_and_explicit_tasks_merge(self) -> None:
        strategy = {
            "intents": [{"filters": {"domain": "{{root_domain}}"}}],
            "tasks": [
                {"collector": "fofa", "query": 'cert="{{root_domain}}"', "priority": "low"}
            ],
        }
        rendered = sl.render_strategy_variables(strategy, {"root_domain": "a.com"})
        self.assertEqual(len(rendered["tasks"]), 3)
        queries = [t["query"] for t in rendered["tasks"]]
        self.assertIn('cert="a.com"', queries)


@patch.dict("os.environ", {"ZEROZONE_KEY_ID": "", "QIANXIN_HUNTER_API_KEY": ""})
class BaseTemplateTests(unittest.TestCase):
    CATEGORIES = ("generic", "education", "enterprise", "government", "healthcare", "research")

    def test_all_category_templates_render(self) -> None:
        for category in self.CATEGORIES:
            with self.subTest(category=category):
                base = sl.load_base_strategy(category)
                rendered = sl.render_strategy_variables(base, {"root_domain": "a.example"})
                self.assertTrue(rendered["tasks"], f"{category} template produced no tasks")
                for task in rendered["tasks"]:
                    self.assertIn(task["collector"], {"fofa", "quake"})
                    self.assertIn("a.example", task["query"])

    def test_education_template_has_three_intents(self) -> None:
        base = sl.load_base_strategy("education")
        rendered = sl.render_strategy_variables(base, {"root_domain": "a.edu.cn"})
        self.assertEqual(len(rendered["tasks"]), 6)


@patch.dict("os.environ", {"ZEROZONE_KEY_ID": "", "QIANXIN_HUNTER_API_KEY": ""})
class BuildTasksFromTemplateTests(unittest.TestCase):
    def test_resolves_category_by_target_type(self) -> None:
        tasks = sl.build_tasks_from_template("a.edu.cn", "education")
        self.assertEqual(len(tasks), 6)
        self.assertTrue(all("a.edu.cn" in t["query"] for t in tasks))

    def test_target_type_alias_maps_to_category(self) -> None:
        self.assertEqual(len(sl.build_tasks_from_template("a.edu.cn", "university")), 6)

    def test_unknown_or_none_falls_back_to_generic(self) -> None:
        self.assertEqual(len(sl.build_tasks_from_template("a.com", "no-such-type")), 2)
        self.assertEqual(len(sl.build_tasks_from_template("a.com", None)), 2)

    def test_tasks_contain_no_forbidden_collectors(self) -> None:
        tasks = sl.build_tasks_from_template("a.com", "enterprise")
        for task in tasks:
            self.assertIn(task["collector"], {"fofa", "quake"})

    @patch.dict("os.environ", {"ZEROZONE_KEY_ID": "demo-key", "QIANXIN_HUNTER_API_KEY": ""})
    def test_zerozone_included_when_key_configured(self) -> None:
        tasks = sl.build_tasks_from_template("a.edu.cn", "education")
        collectors = {task["collector"] for task in tasks}
        self.assertEqual(collectors, {"fofa", "quake", "zerozone"})

    @patch.dict("os.environ", {"ZEROZONE_KEY_ID": "", "QIANXIN_HUNTER_API_KEY": "demo-key"})
    def test_hunter_included_when_key_configured(self) -> None:
        tasks = sl.build_tasks_from_template("a.edu.cn", "education")
        collectors = {task["collector"] for task in tasks}
        self.assertEqual(collectors, {"fofa", "quake", "hunter"})


if __name__ == "__main__":
    unittest.main()
