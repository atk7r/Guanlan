"""Integration tests for canonicalizing merges in update_feature_store.

Verifies that surface variants accumulate onto one canonical key (with alias
provenance), and that the legacy path (no resolver) is unchanged.
"""

from __future__ import annotations

import unittest

from agents.strategy_memory_agent.canonicalizer import TermResolver, make_alias_map_resolver
from agents.strategy_memory_agent.feature_store import empty_feature_store, update_feature_store
from agents.strategy_memory_agent.schemas import LessonRecord


def _lesson(server_term: str) -> LessonRecord:
    return _lesson_field("server", server_term)


def _lesson_field(field: str, term: str) -> LessonRecord:
    return LessonRecord.from_dict(
        {
            "target": "a.edu.cn",
            "target_type": "education",
            "collector": "fofa",
            "pattern": "general_domain_scope",
            "effect": "positive",
            "score": 0.8,
            "confidence": 0.8,
            "lesson": "ok",
            "metrics": {"learned_query_terms": {field: {term: 1}}},
        }
    )


class CanonicalMergeTests(unittest.TestCase):
    def test_surface_variants_merge_into_one_canonical(self) -> None:
        store = empty_feature_store("education")
        lessons = [_lesson("Nginx"), _lesson("nginx/1.20.1"), _lesson("NGINX")]
        result = update_feature_store(store, lessons, term_resolver=TermResolver(store))

        server = result["features"]["server"]
        self.assertEqual(len(server), 1, f"expected a single canonical key, got {list(server)}")
        canonical = next(iter(server.values()))
        self.assertEqual(canonical["hits"], 3)            # all three accumulate
        self.assertEqual(canonical["observations"], 3)
        # the two variant spellings are recorded as aliases with provenance
        self.assertIn("nginx/1.20.1", canonical["aliases"])
        self.assertIn("NGINX", canonical["aliases"])
        self.assertTrue(all(entry["by"] == "surface_norm" for entry in canonical["alias_log"]))

    def test_legacy_path_keeps_variants_separate(self) -> None:
        # no resolver -> byte-for-byte legacy behaviour: distinct strings stay distinct
        store = empty_feature_store("education")
        result = update_feature_store(store, [_lesson("Nginx"), _lesson("nginx")])
        self.assertEqual(set(result["features"]["server"]), {"Nginx", "nginx"})

    def test_ai_semantic_variants_accumulate_onto_canonical(self) -> None:
        store = empty_feature_store("education")
        alias_map = {"title": {"统一认证": {"canonical": "统一身份认证", "confidence": 0.95}}}
        resolver = TermResolver(store, ai_resolver=make_alias_map_resolver(alias_map))
        lessons = [_lesson_field("title", "统一身份认证"), _lesson_field("title", "统一认证")]
        result = update_feature_store(store, lessons, term_resolver=resolver)

        title = result["features"]["title"]
        self.assertEqual(set(title), {"统一身份认证"})  # synonym folded in
        canonical = title["统一身份认证"]
        self.assertEqual(canonical["hits"], 2)
        self.assertIn("统一认证", canonical["aliases"])
        self.assertEqual(canonical["alias_log"][0]["by"], "ai")

    def test_identity_resolver_matches_legacy(self) -> None:
        store = empty_feature_store("education")
        result = update_feature_store(
            store, [_lesson("Nginx"), _lesson("nginx")], term_resolver=TermResolver(store, surface=False)
        )
        self.assertEqual(set(result["features"]["server"]), {"Nginx", "nginx"})
        for record in result["features"]["server"].values():
            self.assertNotIn("aliases", record)  # nothing merged -> no alias noise


if __name__ == "__main__":
    unittest.main()
