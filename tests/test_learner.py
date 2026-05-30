"""Unit tests for learning lessons from collect results."""

from __future__ import annotations

import unittest

from agents.strategy_learning_agent.learner import learn_from_collect_result


def _asset(asset: str, *, source: str = "fofa", title: str = "Portal", merged: list[str] | None = None) -> dict:
    raw = {"query": 'domain="example.edu"'}
    if merged:
        raw["merged_sources"] = [{"source": item, "raw": {}} for item in merged]
    return {
        "asset": asset,
        "asset_type": "url",
        "source": source,
        "raw": raw,
        "tags": [],
        "confidence": 0.7,
        "metadata": {
            "status_code": 200,
            "title": title,
            "server": "nginx/1.24.0",
            "headers": {"X-Powered-By": "Zsyncanon"},
            "protocol": "https",
            "port": 443,
            "favicon_hash": "12345",
        },
    }


class LearnerTests(unittest.TestCase):
    def test_single_source_fofa_hit_is_not_confirmed_without_alive_probe(self) -> None:
        lessons = learn_from_collect_result(
            "example.edu",
            "education",
            {"assets": [_asset("https://portal.example.edu", title="Portal")]},
            config={"keyword_candidates": ["portal"]},
        )
        self.assertEqual(len(lessons), 1)
        self.assertEqual(lessons[0].metrics.confirmed, 0)
        self.assertEqual(lessons[0].metrics.probe_alive, 0)
        self.assertFalse(lessons[0].metrics.learned_query_terms)

    def test_alive_probe_confirmed_asset_yields_learned_query_terms(self) -> None:
        lessons = learn_from_collect_result(
            "example.edu",
            "education",
            {"assets": [_asset("https://sso.example.edu/admin", title="SSO Login", merged=["alive_probe"])]},
            config={"keyword_candidates": ["sso"], "max_learned_keywords": 10},
        )
        metric = lessons[0].metrics
        self.assertEqual(metric.confirmed, 1)
        self.assertEqual(metric.probe_alive, 1)
        self.assertEqual(metric.learned_query_terms["title"], {"sso": 1})
        self.assertEqual(metric.learned_query_terms["server"], {"nginx": 1})
        self.assertEqual(metric.learned_query_terms["path"], {"admin": 1})

    def test_merged_source_query_is_used_when_top_level_source_is_not_query_collector(self) -> None:
        asset = _asset("https://sso.example.edu", source="alive_probe", merged=["quake"])
        asset["raw"].pop("query", None)
        asset["raw"]["merged_sources"][0]["raw"] = {"query": 'domain:"example.edu"'}
        lessons = learn_from_collect_result("example.edu", "education", {"assets": [asset]})
        self.assertEqual(lessons[0].collector, "quake")
        self.assertEqual(lessons[0].metrics.query, 'domain:"example.edu"')


if __name__ == "__main__":
    unittest.main()
