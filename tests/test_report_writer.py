"""Tests for the confidence-tiered markdown report writer.

Locks the layering contract (confirmed / pending / low) and the high-value
gate: only alive_probe-confirmed assets feed the high-value section; single
-source keyword hits must stay in pending and never enter confirmed.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from osint_ai.ai import report_writer as rw
from osint_ai.schemas import Asset


def _asset(**kw) -> Asset:
    base = dict(asset="https://x.edu.cn", asset_type="url", source="fofa", tags=[], metadata={}, raw={})
    base.update(kw)
    return Asset.from_dict(base)


def _confirmed_sso() -> Asset:
    return _asset(
        asset="https://sso.x.edu.cn",
        tags=["SSO"],
        metadata={"status_code": 200, "title": "统一身份认证"},
        raw={"merged_sources": [{"source": "alive_probe"}]},
    )


def _pending_portal() -> Asset:
    return _asset(
        asset="https://portal.x.edu.cn",
        metadata={"status_code": 200, "title": "门户"},
    )


class AssetLayerTests(unittest.TestCase):
    def test_alive_probe_200_meaningful_title_is_confirmed(self) -> None:
        self.assertEqual(rw._asset_layer(_confirmed_sso()), "confirmed")

    def test_single_source_no_probe_is_pending(self) -> None:
        self.assertEqual(rw._asset_layer(_asset(metadata={"status_code": 200, "title": "门户"})), "pending")

    def test_zerozone_single_source_high_confidence_is_pending(self) -> None:
        asset = _asset(
            source="zerozone",
            confidence=0.95,
            metadata={"status_code": 200, "title": "Portal"},
        )
        self.assertEqual(rw._asset_layer(asset), "pending")

    def test_san_mismatch_is_low(self) -> None:
        self.assertEqual(rw._asset_layer(_asset(metadata={"status_code": 200, "title": "ok"}, tls_error="san_mismatch")), "low")

    def test_404_without_waf_is_low(self) -> None:
        self.assertEqual(rw._asset_layer(_asset(metadata={"status_code": 404, "title": "x"})), "low")

    def test_waf_403_is_pending_not_low(self) -> None:
        self.assertEqual(rw._asset_layer(_asset(tags=["WAF"], metadata={"status_code": 403, "title": "blocked"})), "pending")

    def test_probe_200_but_junk_title_not_confirmed(self) -> None:
        a = _asset(metadata={"status_code": 200, "title": "404 Not Found"},
                   raw={"merged_sources": [{"source": "alive_probe"}]})
        self.assertNotEqual(rw._asset_layer(a), "confirmed")


class HelperTests(unittest.TestCase):
    def test_linkage_note_formats_domain_and_ip_refs(self) -> None:
        domain = _asset(metadata={"real_ips": ["1.1.1.1", "2.2.2.2"]})
        ip = _asset(asset="1.1.1.1", asset_type="ip", metadata={"resolved_domains": ["sso.x.edu.cn"]})
        both = _asset(metadata={"real_ips": ["1.1.1.1"], "resolved_domains": ["sso.x.edu.cn"]})

        self.assertEqual(rw._linkage_note(domain), "真实IP: 1.1.1.1, 2.2.2.2")
        self.assertEqual(rw._linkage_note(ip), "归属: sso.x.edu.cn")
        self.assertEqual(rw._linkage_note(both), "真实IP: 1.1.1.1 ; 归属: sso.x.edu.cn")
        self.assertEqual(rw._linkage_note(_asset()), "")

    def test_asset_table_can_show_linkage_column(self) -> None:
        asset = _asset(asset="https://sso.x.edu.cn", metadata={"real_ips": ["1.1.1.1"]})
        lines = rw._asset_table("## table", [asset], show_linkage=True)

        self.assertIn("| 资产 | 状态码 | 标题 | 来源 | tls_status | 标签 | 关联 |", lines)
        self.assertTrue(any("真实IP: 1.1.1.1" in line for line in lines))

    def test_high_value_section_includes_linkage(self) -> None:
        asset = _asset(asset="https://sso.x.edu.cn", metadata={"real_ips": ["1.1.1.1"]})
        lines = rw._high_value_section([asset], {"sso.x.edu.cn": True})

        self.assertIn("| 资产 | 状态码 | 标题 | 来源 | tls_status | 关联 |", lines)
        self.assertTrue(any("真实IP: 1.1.1.1" in line for line in lines))

    def test_meaningful_title_rejects_error_pages(self) -> None:
        self.assertFalse(rw._meaningful_title("403 Forbidden"))
        self.assertFalse(rw._meaningful_title(""))
        self.assertTrue(rw._meaningful_title("统一身份认证"))

    def test_high_value_lookup_respects_ownership(self) -> None:
        payload = {
            "assets": [
                {"asset": "sso.x.edu", "is_high_value": True, "ownership": "core"},
                {"asset": "cnki.x.edu", "is_high_value": True, "ownership": "third_party"},
                {"asset": "www.x.edu", "is_high_value": False, "ownership": "core"},
            ]
        }
        lookup = rw._high_value_lookup(payload)
        # AI 标高价值且归属本单位 -> 高价值
        self.assertTrue(lookup[rw._asset_hostport("sso.x.edu")])
        # 第三方即使 AI 标高价值也被 ownership 否决
        self.assertFalse(lookup[rw._asset_hostport("cnki.x.edu")])
        # AI 未标高价值 -> 非高价值
        self.assertFalse(lookup[rw._asset_hostport("www.x.edu")])


class FallbackCategoryTests(unittest.TestCase):
    def test_probable_cdn_ip_is_third_party(self) -> None:
        asset = _asset(asset="1.1.1.1", asset_type="ip", source="dns", metadata={"probable_cdn": True})
        self.assertEqual(rw._fallback_category(asset, "x.edu.cn"), ("third_party", "third_party"))

    def test_ip_resolved_to_target_domain_is_core(self) -> None:
        asset = _asset(
            asset="2.2.2.2",
            asset_type="ip",
            source="real_ip",
            metadata={"resolved_domains": ["oa.x.edu.cn"]},
        )
        self.assertEqual(rw._fallback_category(asset, "x.edu.cn"), ("core_assets", "core"))

    def test_orphan_ip_is_third_party(self) -> None:
        asset = _asset(asset="3.3.3.3", asset_type="ip", source="zerozone", metadata={})
        self.assertEqual(rw._fallback_category(asset, "x.edu.cn"), ("third_party", "third_party"))


class LayerAssetsTests(unittest.TestCase):
    def test_membership_and_high_value_gate(self) -> None:
        confirmed = _confirmed_sso()
        # single-source SSO keyword hit, NOT probe-confirmed -> must stay pending
        pending_sso = _asset(asset="https://sso2.x.edu.cn", tags=["SSO"],
                             metadata={"status_code": 200, "title": "登录"})
        low = _asset(metadata={"status_code": 404, "title": "x"})
        layers = rw._layer_assets([confirmed, pending_sso, low])

        self.assertEqual([a.asset for a in layers["confirmed"]], ["https://sso.x.edu.cn"])
        self.assertIn("https://sso2.x.edu.cn", [a.asset for a in layers["pending"]])
        self.assertEqual(len(layers["low"]), 1)
        # high-value section is built only from the confirmed layer
        self.assertNotIn("https://sso2.x.edu.cn", [a.asset for a in layers["confirmed"]])


class ClassificationReportTests(unittest.TestCase):
    def _render(self, assets: list[Asset], classification=None) -> str:  # noqa: ANN001
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.md"
            rw.write_markdown_report(assets, path.as_posix(), target="x.edu.cn", classification=classification)
            return path.read_text(encoding="utf-8")

    def test_report_without_classification_keeps_old_shape(self) -> None:
        text = self._render([_confirmed_sso()])
        self.assertNotIn("资产语义分类(AI)", text)
        self.assertNotIn("asset_map.html", text)

    def test_report_with_classification_links_asset_map_html(self) -> None:
        classification = {
            "target": "x.edu.cn",
            "organization": "X University",
            "categories": [
                {"id": "auth", "name": "统一身份认证与登录", "is_high_value": True, "members": ["https://sso.x.edu.cn"], "rationale": "标题命中认证关键词"}
            ],
            "assets": [
                {"asset": "https://sso.x.edu.cn", "category_id": "auth", "ownership": "core", "is_high_value": True, "confidence": 0.9, "reason": "认证入口"}
            ],
            "architecture": {
                "nodes": [
                    {"id": "org", "label": "X University", "type": "org"},
                    {"id": "auth", "label": "统一身份认证与登录", "type": "domain_group"},
                ],
                "edges": [
                    {"from": "org", "to": "auth"},
                    {"from": "auth", "to": "asset:https://sso.x.edu.cn"},
                ],
            },
            "sidestations": [],
        }
        text = self._render([_confirmed_sso(), _pending_portal()], classification=classification)
        self.assertIn("资产语义分类(AI)", text)
        self.assertIn("资产架构图", text)
        self.assertIn("[打开资产架构图 asset_map.html](asset_map.html)", text)
        self.assertIn("Markdown 报告不再重复渲染图形", text)
        self.assertNotIn("asset-arch-card", text)
        self.assertNotIn("```mermaid", text)
        self.assertNotIn("flowchart TD", text)
        self.assertNotIn("高价值资产（优先级：高）", text)
        self.assertNotIn("subgraph side", text)

    def test_pending_assets_include_ai_semantic_reason(self) -> None:
        classification = {
            "target": "x.edu.cn",
            "organization": "X University",
            "categories": [
                {"id": "portal", "name": "对外门户与官网", "is_high_value": False, "members": ["https://portal.x.edu.cn"], "rationale": "门户类标题"}
            ],
            "assets": [
                {"asset": "https://portal.x.edu.cn", "category_id": "portal", "ownership": "core", "is_high_value": False, "confidence": 0.8, "reason": "标题为门户，属于对外入口"}
            ],
            "architecture": {
                "nodes": [
                    {"id": "org", "label": "X University", "type": "org"},
                    {"id": "portal", "label": "对外门户与官网", "type": "domain_group"},
                ],
                "edges": [
                    {"from": "org", "to": "portal"},
                    {"from": "portal", "to": "asset:https://portal.x.edu.cn"},
                ],
            },
            "sidestations": [],
        }
        text = self._render([_pending_portal()], classification=classification)
        self.assertIn("业务类目", text)
        self.assertIn("原因", text)
        self.assertIn("对外门户与官网", text)
        self.assertIn("为情报源（FOFA/Quake/zerozone/hunter）数据且探测未确认存活", text)
        self.assertNotIn("归属=", text)
        self.assertNotIn("置信度=", text)

    def test_invalid_classification_uses_fallback(self) -> None:
        text = self._render([_confirmed_sso()], classification={"categories": []})
        self.assertIn("资产语义分类(AI)", text)
        self.assertIn("AI 分类校验未通过", text)
        self.assertIn("[打开资产架构图 asset_map.html](asset_map.html)", text)

    def test_empty_assets_do_not_crash_with_fallback(self) -> None:
        text = self._render([], classification={"categories": []})
        self.assertIn("资产语义分类(AI)", text)
        self.assertIn("资产架构图", text)
        self.assertIn("[打开资产架构图 asset_map.html](asset_map.html)", text)


class ClassificationMergeTests(unittest.TestCase):
    """AI 分类只覆盖部分采集资产时，未覆盖入口必须被确定性兜底补齐，资产不丢失。"""

    def _classification(self) -> dict:
        return {
            "target": "x.edu.cn",
            "organization": "X University",
            "categories": [
                {"id": "auth", "name": "统一身份认证", "is_high_value": True, "members": ["https://sso.x.edu.cn"], "rationale": "认证"}
            ],
            "assets": [
                {"asset": "https://sso.x.edu.cn", "category_id": "auth", "ownership": "core", "is_high_value": True, "confidence": 0.9, "reason": "认证入口"}
            ],
            "architecture": {"nodes": [], "edges": []},
            "sidestations": [],
        }

    def test_uncovered_assets_are_backfilled(self) -> None:
        items = [_confirmed_sso(), _pending_portal(), _asset(asset="https://oa.x.edu.cn")]
        payload, note = rw._load_classification_or_fallback(items, "x.edu.cn", self._classification(), None)
        covered = {a["asset"] for a in payload["assets"]}
        # AI 只分类了 sso，portal 与 oa 必须被兜底补进来。
        self.assertEqual(covered, {"https://sso.x.edu.cn", "https://portal.x.edu.cn", "https://oa.x.edu.cn"})
        self.assertIsNotNone(note)
        self.assertIn("兜底补齐", note)
        # AI 原条目保持原样，兜底条目带兜底 reason。
        sso = next(a for a in payload["assets"] if a["asset"] == "https://sso.x.edu.cn")
        self.assertEqual(sso["reason"], "认证入口")
        oa = next(a for a in payload["assets"] if a["asset"] == "https://oa.x.edu.cn")
        self.assertIn("兜底", oa["reason"])

    def test_full_coverage_returns_payload_unchanged(self) -> None:
        items = [_confirmed_sso()]
        original = self._classification()
        payload, note = rw._load_classification_or_fallback(items, "x.edu.cn", original, None)
        self.assertIsNone(note)
        self.assertIs(payload, original)

    def test_hostport_dedup_merges_scheme_variants(self) -> None:
        # 裸域名 dns 记录与 http:// 同名（默认端口）视为同一入口，不重复补。
        classification = {
            "target": "x.edu.cn",
            "organization": "X",
            "categories": [{"id": "portal", "name": "门户", "is_high_value": False, "members": ["http://a.x.edu.cn"], "rationale": "门户"}],
            "assets": [{"asset": "http://a.x.edu.cn", "category_id": "portal", "ownership": "core", "is_high_value": False, "confidence": 0.7, "reason": "门户"}],
            "architecture": {"nodes": [], "edges": []},
            "sidestations": [],
        }
        items = [_asset(asset="a.x.edu.cn", asset_type="domain", source="dns")]
        payload, note = rw._load_classification_or_fallback(items, "x.edu.cn", classification, None)
        self.assertIsNone(note)
        self.assertEqual(len(payload["assets"]), 1)


if __name__ == "__main__":
    unittest.main()
