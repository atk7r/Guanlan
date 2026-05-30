"""Tests for the memory-side canonicalization tools (propose + config gating).

Uses unique nonsense tokens so assertions never collide with a persisted
feature store under output/.
"""

from __future__ import annotations

import unittest

from osint_mcp.memory_server import tools


def _lesson(field: str, term: str) -> dict:
    return {
        "target": "a.edu.cn",
        "target_type": "education",
        "collector": "fofa",
        "pattern": "p",
        "effect": "positive",
        "score": 0.8,
        "confidence": 0.8,
        "lesson": "ok",
        "metrics": {"learned_query_terms": {field: {term: 1}}},
    }


class ProposeCanonicalizationTests(unittest.TestCase):
    def test_surface_variants_collapse_to_one_residual(self) -> None:
        # Zqxunique and zqxunique/9.9 fold by surface -> a single residual new term
        result = tools.propose_canonicalization(
            [_lesson("server", "Zqxunique"), _lesson("server", "zqxunique/9.9")]
        )
        new_terms = result["categories"]["education"]["server"]["new_terms"]
        self.assertEqual(len(new_terms), 1)

    def test_surface_distinct_terms_stay_residual(self) -> None:
        # propose does NOT run AI, so surface-distinct terms remain separate residuals
        result = tools.propose_canonicalization(
            [_lesson("title", "Zqxalpha"), _lesson("title", "Zqxbeta")]
        )
        new_terms = result["categories"]["education"]["title"]["new_terms"]
        self.assertIn("Zqxalpha", new_terms)
        self.assertIn("Zqxbeta", new_terms)

    def test_reports_config_state(self) -> None:
        result = tools.propose_canonicalization([_lesson("title", "Zqxgamma")])
        self.assertIn("semantic_dedup", result)
        self.assertIn("min_confidence", result)


class ConfigGatingTests(unittest.TestCase):
    def test_defaults(self) -> None:
        # shipped config.ini: surface on, semantic (AI) off
        self.assertTrue(tools._surface_normalize_enabled())
        self.assertFalse(tools._semantic_dedup_enabled())

    def test_alias_map_ignored_when_semantic_dedup_off(self) -> None:
        alias_map = {"title": {"ZqxvarA": {"canonical": "Zqxcanon", "confidence": 0.99}}}
        resolver = tools._build_resolver({"features": {}}, alias_map)
        canonical, _ = resolver.resolve("title", "ZqxvarA")
        # semantic_dedup off -> AI map not applied -> term stays as its own canonical
        self.assertEqual(canonical, "ZqxvarA")


if __name__ == "__main__":
    unittest.main()
