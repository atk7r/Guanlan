"""Tests for deterministic surface-level term canonicalization (Stage 1).

These cover only what code is supposed to do well: surface normalization and
the freeze/merge contract of TermResolver. Semantic synonym merging is NOT in
scope here (that is the optional AI stage).
"""

from __future__ import annotations

import unittest

from agents.strategy_memory_agent.canonicalizer import (
    TermResolver,
    make_alias_map_resolver,
    surface_normalize,
)


class SurfaceNormalizeTests(unittest.TestCase):
    def test_case_folding(self) -> None:
        self.assertEqual(surface_normalize("title", "Login"), surface_normalize("title", "login"))

    def test_fullwidth_to_halfwidth(self) -> None:
        # NFKC folds full-width letters
        self.assertEqual(surface_normalize("title", "ＳＳＯ"), surface_normalize("title", "SSO"))

    def test_whitespace_folding(self) -> None:
        self.assertEqual(surface_normalize("title", "统一认证  "), surface_normalize("title", "统一认证"))

    def test_tech_field_strips_version(self) -> None:
        self.assertEqual(surface_normalize("server", "Microsoft-IIS/10.0"), "microsoft-iis")
        self.assertEqual(surface_normalize("server", "nginx/1.20.1"), "nginx")

    def test_tech_field_separator_unify(self) -> None:
        self.assertEqual(
            surface_normalize("product", "harbor_registry"),
            surface_normalize("product", "harbor-registry"),
        )

    def test_non_tech_field_keeps_slash(self) -> None:
        # version stripping must NOT apply to non-tech fields like path
        self.assertNotEqual(surface_normalize("path", "a/b"), "a")

    def test_semantic_synonyms_are_NOT_merged(self) -> None:
        # code must not pretend to do semantics
        self.assertNotEqual(
            surface_normalize("title", "统一认证"),
            surface_normalize("title", "统一身份认证"),
        )


class TermResolverTests(unittest.TestCase):
    def _store(self, features: dict) -> dict:
        return {"features": features}

    def test_identity_mode_returns_term(self) -> None:
        resolver = TermResolver(self._store({}), surface=False)
        self.assertEqual(resolver.resolve("title", "Login"), ("Login", {"by": "identity"}))

    def test_new_term_becomes_canonical(self) -> None:
        resolver = TermResolver(self._store({}))
        canonical, decision = resolver.resolve("server", "Nginx")
        self.assertEqual(canonical, "Nginx")
        self.assertEqual(decision["by"], "new")

    def test_within_batch_surface_merge(self) -> None:
        resolver = TermResolver(self._store({}))
        first, _ = resolver.resolve("server", "Nginx")
        second, decision = resolver.resolve("server", "nginx/1.20")
        self.assertEqual(second, first)  # merged onto the first-seen canonical
        self.assertEqual(decision["by"], "surface_norm")

    def test_maps_onto_existing_canonical(self) -> None:
        store = self._store({"server": {"nginx": {"value": "nginx", "aliases": []}}})
        resolver = TermResolver(store)
        canonical, decision = resolver.resolve("server", "Nginx/1.21")
        self.assertEqual(canonical, "nginx")
        self.assertEqual(decision["by"], "surface_norm")

    def test_existing_alias_resolves(self) -> None:
        store = self._store({"title": {"登录": {"value": "登录", "aliases": ["登錄"]}}})
        resolver = TermResolver(store)
        canonical, _ = resolver.resolve("title", "登錄")
        self.assertEqual(canonical, "登录")

    def test_existing_canonical_is_frozen(self) -> None:
        # an unrelated new term must NOT hijack an existing canonical
        store = self._store({"title": {"登录": {"value": "登录"}}})
        resolver = TermResolver(store)
        canonical, decision = resolver.resolve("title", "教务系统")
        self.assertEqual(canonical, "教务系统")
        self.assertEqual(decision["by"], "new")


class AliasMapResolverTests(unittest.TestCase):
    def test_maps_above_threshold(self) -> None:
        resolver = make_alias_map_resolver(
            {"title": {"统一认证": {"canonical": "统一身份认证", "confidence": 0.95}}}, min_confidence=0.85
        )
        self.assertEqual(resolver("title", "统一认证", []), ("统一身份认证", {"source": "term_canonicalizer"}))

    def test_below_threshold_ignored(self) -> None:
        resolver = make_alias_map_resolver(
            {"title": {"单点登录": {"canonical": "统一身份认证", "confidence": 0.7}}}, min_confidence=0.85
        )
        self.assertIsNone(resolver("title", "单点登录", []))

    def test_null_canonical_ignored(self) -> None:
        resolver = make_alias_map_resolver({"title": {"教务处": {"canonical": None, "confidence": 1.0}}})
        self.assertIsNone(resolver("title", "教务处", []))


class TermResolverAiPathTests(unittest.TestCase):
    def test_ai_merges_residual_semantic_variant(self) -> None:
        store = {"features": {"title": {"统一身份认证": {"value": "统一身份认证"}}}}
        ai = make_alias_map_resolver(
            {"title": {"统一认证": {"canonical": "统一身份认证", "confidence": 0.95}}}
        )
        resolver = TermResolver(store, ai_resolver=ai)
        canonical, decision = resolver.resolve("title", "统一认证")
        self.assertEqual(canonical, "统一身份认证")
        self.assertEqual(decision["by"], "ai")

    def test_existing_canonical_frozen_even_with_ai(self) -> None:
        # an existing canonical hits the surface match first; AI is never consulted for it
        store = {"features": {"title": {"统一身份认证": {"value": "统一身份认证"}}}}
        ai = make_alias_map_resolver(
            {"title": {"统一身份认证": {"canonical": "登录", "confidence": 1.0}}}  # tries to remap an existing key
        )
        resolver = TermResolver(store, ai_resolver=ai)
        canonical, decision = resolver.resolve("title", "统一身份认证")
        self.assertEqual(canonical, "统一身份认证")
        self.assertEqual(decision["by"], "exact")

    def test_ai_can_introduce_new_canonical(self) -> None:
        # neither term exists yet; AI clusters a variant onto a new representative
        store = {"features": {}}
        ai = make_alias_map_resolver({"title": {"登陆": {"canonical": "登录", "confidence": 0.9}}})
        resolver = TermResolver(store, ai_resolver=ai)
        canonical, decision = resolver.resolve("title", "登陆")
        self.assertEqual(canonical, "登录")
        self.assertEqual(decision["by"], "ai")


if __name__ == "__main__":
    unittest.main()
