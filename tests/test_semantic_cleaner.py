"""Tests for semantic_cleaner scoring + tagging contracts.

asset_quality_score starts from asset.confidence (default 0.5) and applies
source/status/title/TLS/WAF/cross-validation deltas. We test it directly with
`domain` assets carrying no status/title so only the multi-source delta moves
the score. clean_assets is tested for the WAF / noise tagging rules.
"""

from __future__ import annotations

import unittest

from osint_ai.ai.semantic_cleaner import asset_quality_score, clean_assets
from osint_ai.schemas import Asset


def _asset(asset_type: str = "domain", source: str = "fofa", merged: list[str] | None = None,
           tls_error=None, **metadata) -> Asset:
    return Asset.from_dict(
        {
            "asset": "h.x.edu.cn",
            "asset_type": asset_type,
            "source": source,
            "metadata": metadata,
            "tls_error": tls_error,
            "raw": {"merged_sources": [{"source": s} for s in (merged or [])]},
        }
    )


def _clean_one(asset: Asset) -> Asset:
    return clean_assets([asset])[0]


class MultiSourceScoreTests(unittest.TestCase):
    # base 0.5; domain + no status/title isolates the cross-validation delta
    def test_single_source_penalty(self) -> None:
        self.assertAlmostEqual(asset_quality_score(_asset()), 0.35)  # 0.5 - 0.15

    def test_zerozone_single_source_is_capped_below_confirmed_threshold(self) -> None:
        score = asset_quality_score(_asset(asset_type="url", source="zerozone", status_code=200, title="Portal"))
        self.assertLess(score, 0.70)

    def test_dual_source_boost(self) -> None:
        self.assertAlmostEqual(asset_quality_score(_asset(merged=["quake"])), 0.65)  # 0.5 + 0.15

    def test_alive_probe_multi_source_boost(self) -> None:
        # {fofa,quake} (+0.15) and third-party+alive_probe (+0.20) both apply
        self.assertAlmostEqual(asset_quality_score(_asset(merged=["alive_probe", "quake"])), 0.85)

    def test_ordering(self) -> None:
        single = asset_quality_score(_asset())
        dual = asset_quality_score(_asset(merged=["quake"]))
        probe = asset_quality_score(_asset(merged=["alive_probe", "quake"]))
        self.assertLess(single, dual)
        self.assertLess(dual, probe)


class WafTaggingTests(unittest.TestCase):
    def test_waf_403_is_not_noise(self) -> None:
        a = _clean_one(_asset(asset_type="url", status_code=403, title="blocked", headers={"cf-ray": "abc"}))
        self.assertIn("WAF", a.tags)
        self.assertIn("待验证", a.tags)
        self.assertIn("CloudflareWAF", a.tags)  # clean_assets tags as "<vendor>WAF"
        self.assertNotIn("噪音资产", a.tags)

    def test_waf_detected_by_body_fingerprint(self) -> None:
        a = _clean_one(_asset(asset_type="url", status_code=200, title="x", body="当前访问已被云防护拦截"))
        self.assertIn("WAF", a.tags)
        self.assertNotIn("噪音资产", a.tags)


class NoiseTaggingTests(unittest.TestCase):
    def test_non_waf_404_is_noise(self) -> None:
        self.assertIn("噪音资产", _clean_one(_asset(asset_type="url", status_code=404, title="x")).tags)

    def test_non_waf_403_is_noise(self) -> None:
        self.assertIn("噪音资产", _clean_one(_asset(asset_type="url", status_code=403, title="x")).tags)


class TlsCapTests(unittest.TestCase):
    def test_san_mismatch_caps_confidence(self) -> None:
        # strong positives would push >0.5, but san_mismatch caps the score at 0.50
        score = asset_quality_score(
            _asset(asset_type="url", merged=["alive_probe", "quake"], status_code=200, title="门户", tls_error="san_mismatch")
        )
        self.assertLessEqual(score, 0.50)

    def test_expired_lower_than_clean(self) -> None:
        clean = asset_quality_score(_asset(merged=["quake"]))
        expired = asset_quality_score(_asset(merged=["quake"], tls_error="expired"))
        self.assertLess(expired, clean)


if __name__ == "__main__":
    unittest.main()
