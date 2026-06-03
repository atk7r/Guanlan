"""Integration tests for canonicalizing merges in update_feature_store.

Verifies that surface variants accumulate onto one canonical key (with alias
provenance), and that the legacy path (no resolver) is unchanged.
"""

from __future__ import annotations

import unittest

from agents.strategy_memory_agent.canonicalizer import TermResolver, make_alias_map_resolver
from agents.strategy_memory_agent.feature_store import (
    empty_feature_store,
    feature_store_to_hints,
    update_feature_store,
)
from agents.strategy_memory_agent.schemas import LessonRecord


def _lesson(server_term: str) -> LessonRecord:
    return _lesson_field("server", server_term)


def _lesson_field(field: str, term: str, target: str = "a.edu.cn") -> LessonRecord:
    return LessonRecord.from_dict(
        {
            "target": target,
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

    def test_term_records_drop_value_and_examples_and_lessons_move_to_store(self) -> None:
        store = empty_feature_store("education")
        lessons = [_lesson_field("title", "统一身份认证"), _lesson_field("server", "Nginx")]
        result = update_feature_store(store, lessons, term_resolver=TermResolver(store))
        for field in ("title", "server"):
            for record in result["features"][field].values():
                self.assertNotIn("value", record)     # key 即 value，不再冗存
                self.assertNotIn("examples", record)  # lesson 溯源句不再逐 term 冗存
        # lesson 文本去重后上移到 store 顶层 examples 池
        self.assertIn("ok", result["examples"])
        self.assertEqual(result["examples"].count("ok"), 1)

    def test_stopwords_are_filtered_out(self) -> None:
        store = empty_feature_store("education")
        lesson = LessonRecord.from_dict(
            {
                "target": "a.edu.cn", "target_type": "education", "collector": "fofa",
                "pattern": "general_domain_scope", "effect": "positive", "score": 0.8,
                "confidence": 0.8, "lesson": "ok",
                "metrics": {"learned_query_terms": {"title": {"the": 5, "and": 3, "统一身份认证": 2}}},
            }
        )
        result = update_feature_store(store, [lesson], term_resolver=TermResolver(store))
        self.assertEqual(set(result["features"]["title"]), {"统一身份认证"})

    def test_single_target_term_stays_candidate(self) -> None:
        store = empty_feature_store("education")
        # 同一专有 title 只在一个目标出现 -> 候选缓冲，不转正
        result = update_feature_store(store, [_lesson_field("title", "化学工程联合国家重点实验室", "a.edu.cn")])
        rec = result["features"]["title"]["化学工程联合国家重点实验室"]
        self.assertEqual(rec["status"], "candidate")

    def test_cross_target_recurrence_promotes_to_active(self) -> None:
        store = empty_feature_store("education")
        store = update_feature_store(store, [_lesson_field("title", "教务管理系统", "a.edu.cn")])
        self.assertEqual(store["features"]["title"]["教务管理系统"]["status"], "candidate")
        # 第二个不同目标复现 -> 通用 -> 转正
        store = update_feature_store(store, [_lesson_field("title", "教务管理系统", "b.edu.cn")])
        self.assertEqual(store["features"]["title"]["教务管理系统"]["status"], "active")

    def test_high_value_entry_active_even_single_target(self) -> None:
        store = empty_feature_store("education")
        result = update_feature_store(store, [_lesson_field("title", "统一身份认证", "a.edu.cn")])
        self.assertEqual(result["features"]["title"]["统一身份认证"]["status"], "active")

    def test_hints_only_include_active_terms(self) -> None:
        store = empty_feature_store("education")
        store = update_feature_store(store, [_lesson_field("title", "化学工程联合国家重点实验室", "a.edu.cn")])
        store = update_feature_store(store, [_lesson_field("title", "统一身份认证", "a.edu.cn")])
        hints = feature_store_to_hints(store, limit=10)
        keywords = hints[0]["keywords"] if hints else []
        self.assertIn("统一身份认证", keywords)
        self.assertNotIn("化学工程联合国家重点实验室", keywords)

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
