"""Tests for semantic_cleaner deterministic tagging.

权重设计已取消：不再有主观评分（asset_quality_score）。clean_assets 的低质量/待验证
打标改由确定性信号决定——404 / 非 WAF 403 / san_mismatch / 明显错误页 → 噪音；
WAF 拦截 → 待验证（不算噪音）；测绘源单源 → 待验证。
"""

from __future__ import annotations

import unittest

from osint_ai.ai.semantic_cleaner import clean_assets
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


class WafTaggingTests(unittest.TestCase):
    def test_waf_403_is_not_noise(self) -> None:
        a = _clean_one(_asset(asset_type="url", status_code=403, title="blocked", headers={"cf-ray": "abc"}))
        self.assertIn("WAF", a.tags)
        self.assertIn("待验证", a.tags)
        self.assertIn("CloudflareWAF", a.tags)
        self.assertNotIn("噪音资产", a.tags)

    def test_waf_detected_by_body_fingerprint(self) -> None:
        a = _clean_one(_asset(asset_type="url", status_code=200, title="x", body="当前访问已被云防护拦截"))
        self.assertIn("WAF", a.tags)
        self.assertNotIn("噪音资产", a.tags)

    def test_waf_metadata_set(self) -> None:
        a = _clean_one(_asset(asset_type="url", status_code=403, title="blocked", headers={"cf-ray": "abc"}))
        self.assertTrue(a.metadata.get("waf_detected"))
        self.assertEqual(a.metadata.get("waf_vendor"), "Cloudflare")


class NoiseTaggingTests(unittest.TestCase):
    def test_non_waf_404_is_noise(self) -> None:
        self.assertIn("噪音资产", _clean_one(_asset(asset_type="url", status_code=404, title="x")).tags)

    def test_non_waf_403_is_noise(self) -> None:
        self.assertIn("噪音资产", _clean_one(_asset(asset_type="url", status_code=403, title="x")).tags)

    def test_san_mismatch_is_noise(self) -> None:
        self.assertIn("噪音资产", _clean_one(_asset(asset_type="url", status_code=200, title="门户", tls_error="san_mismatch")).tags)

    def test_invalid_error_page_is_noise(self) -> None:
        self.assertIn("噪音资产", _clean_one(_asset(asset_type="url", status_code=500, title="")).tags)

    def test_401_auth_wall_is_not_noise(self) -> None:
        # 401 是鉴权墙（资源存在、需认证），即便无标题也不能当错误页打噪音；应留待验证
        a = _clean_one(_asset(asset_type="url", source="fofa", status_code=401, title=""))
        self.assertNotIn("噪音资产", a.tags)
        self.assertIn("待验证", a.tags)


class VerificationTaggingTests(unittest.TestCase):
    def test_single_source_mapping_is_pending(self) -> None:
        # 测绘源单源、非低质量 → 待验证（不噪音）
        a = _clean_one(_asset(asset_type="url", source="fofa", status_code=200, title="门户"))
        self.assertIn("待验证", a.tags)
        self.assertNotIn("噪音资产", a.tags)

    def test_healthy_asset_not_noise(self) -> None:
        a = _clean_one(_asset(asset_type="url", status_code=200, title="统一身份认证", merged=["quake"]))
        self.assertNotIn("噪音资产", a.tags)


if __name__ == "__main__":
    unittest.main()
