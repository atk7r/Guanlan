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

    def test_ascii_architecture_groups_by_ip_with_protection(self) -> None:
        a = _asset(asset="https://aao.x.edu.cn",
                   metadata={"status_code": 412, "title": "教务处", "real_ips": ["1.1.1.1"], "reachability": "pending"})
        b = _asset(asset="https://mail.x.edu.cn",
                   metadata={"status_code": 200, "title": "邮件", "real_ips": ["2.2.2.2"], "reachability": "confirmed"},
                   raw={"merged_sources": [{"source": "alive_probe"}]})
        text = "\n".join(rw._ascii_architecture([a, b], None, "x.edu.cn"))
        self.assertIn("[IP] 1.1.1.1", text)
        self.assertIn("[IP] 2.2.2.2", text)
        self.assertIn("aao.x.edu.cn", text)
        self.assertIn("412拦截", text)   # 保护状态标注
        self.assertIn("✅", text)         # confirmed 图标
        self.assertIn("🟡", text)         # pending 图标

    def test_protection_markers(self) -> None:
        waf = _asset(tags=["WAF"], metadata={"status_code": 403})
        self.assertIn("WAF", rw._protection_markers(waf))
        cdn = _asset(metadata={"probable_cdn": True})
        self.assertIn("CDN", rw._protection_markers(cdn))
        bypassed = _asset(metadata={"cdn_bypass": {"result": "matched"}})
        self.assertIn("源站已绕过", rw._protection_markers(bypassed))

    def test_meaningful_title_rejects_error_pages(self) -> None:
        self.assertFalse(rw._meaningful_title("403 Forbidden"))
        self.assertFalse(rw._meaningful_title(""))
        self.assertTrue(rw._meaningful_title("统一身份认证"))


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


class DisplayCollapseTests(unittest.TestCase):
    def _probe_confirmed(self, asset: str, tags: list[str]) -> Asset:
        return _asset(
            asset=asset,
            asset_type="url" if asset.startswith("http") else "domain",
            source="quake",
            tags=tags,
            metadata={"status_code": 302, "title": "aTrust 2.0"},
            raw={"merged_sources": [{"source": "alive_probe"}]},
        )

    def test_writestyle_variants_collapse_to_one_row(self) -> None:
        # http:// 、https:// 与裸域名是同一入口的纯写法差异，应折叠为一行，标签并集保留
        variants = [
            self._probe_confirmed("https://cnki.x.edu.cn", ["HTTPS"]),
            self._probe_confirmed("http://cnki.x.edu.cn", ["待验证"]),
            self._probe_confirmed("cnki.x.edu.cn", ["OA"]),
        ]
        layers = rw._layer_assets(variants)
        confirmed = layers["confirmed"]
        self.assertEqual(len(confirmed), 1)
        # 合并后标签是三个变体的并集
        self.assertEqual(set(confirmed[0].tags), {"HTTPS", "待验证", "OA"})

    def test_distinct_ports_are_not_collapsed(self) -> None:
        a = self._probe_confirmed("https://x.edu.cn:8443", ["HTTPS"])
        b = self._probe_confirmed("https://x.edu.cn:9443", ["HTTPS"])
        layers = rw._layer_assets([a, b])
        self.assertEqual(len(layers["confirmed"]), 2)

    def test_port_sweep_collapses_in_low_layer(self) -> None:
        ports = [3050, 4022, 7004, 8899, 49154]
        sweep = [
            _asset(asset=f"http://imap.x.edu.cn:{port}", tags=["噪音资产"], metadata={})
            for port in ports
        ]
        # 带状态码的端口不算无响应噪音，应逐条保留
        responsive = _asset(
            asset="http://imap.x.edu.cn:9000",
            tags=["噪音资产"],
            metadata={"status_code": 200, "title": "Admin Console"},
        )
        layers = rw._layer_assets([*sweep, responsive])
        low = layers["low"]
        summary_rows = [a for a in low if "无响应端口" in a.asset]
        self.assertEqual(len(summary_rows), 1)
        self.assertEqual(summary_rows[0].metadata.get("port_sweep_count"), 5)
        # 带状态码的端口未被折叠
        self.assertIn("http://imap.x.edu.cn:9000", [a.asset for a in low])
        # 5 个噪音端口已折叠：低质量层只剩 汇总行 + 响应端口 = 2 行
        self.assertEqual(len(low), 2)

    def test_port_sweep_below_threshold_kept(self) -> None:
        sweep = [
            _asset(asset=f"http://imap.x.edu.cn:{port}", tags=["噪音资产"], metadata={})
            for port in (3050, 4022)
        ]
        layers = rw._layer_assets(sweep)
        self.assertFalse(any("无响应端口" in a.asset for a in layers["low"]))
        self.assertEqual(len(layers["low"]), 2)

    def test_port_sweep_exempts_ai_verdict_port(self) -> None:
        # AI 对某个端口给过研判 -> 必须豁免、逐条保留，代码绝不吞掉 AI 判定
        sweep = [
            _asset(asset=f"http://imap.x.edu.cn:{port}", tags=["噪音资产"], metadata={})
            for port in (3050, 4022, 7004, 8899, 49154)
        ]
        verdicts = {"imap.x.edu.cn:7004": ("needs_human", "疑似真实服务")}
        layers = rw._layer_assets(sweep, verdicts)
        low_assets = [a.asset for a in layers["low"]]
        self.assertIn("http://imap.x.edu.cn:7004", low_assets)
        # 其余 4 个 AI 沉默端口仍折叠为一条汇总行（恰好达阈值 4）
        summary = [a for a in layers["low"] if "无响应端口" in a.asset]
        self.assertEqual(len(summary), 1)
        self.assertEqual(summary[0].metadata.get("port_sweep_count"), 4)

    def test_distinct_ipv6_not_folded_as_ports(self) -> None:
        # IPv6 感知：多个不同 IPv6 地址不能被当成同主机 "2001" 的端口而错折叠
        ipv6 = [
            _asset(asset=h, asset_type="ip", tags=["噪音资产"], metadata={})
            for h in ("2001:db8::1", "2001:db8::2", "2001:db8::3", "2001:db8::4", "2001:db8::5")
        ]
        layers = rw._layer_assets(ipv6)
        self.assertFalse(any("无响应端口" in a.asset for a in layers["low"]))
        self.assertEqual(len(layers["low"]), 5)

    def test_host_port_is_ipv6_aware(self) -> None:
        # 纯 IPv6 整体作 host、无端口，不被冒号误切
        self.assertEqual(rw._host_port("2001:db8::1"), ("2001:db8::1", None))
        # "2001:db8::1:8443" 本身即合法 IPv6（无括号无法区分端口）-> 整体作 host，安全不误切
        self.assertEqual(rw._host_port("2001:db8::1:8443"), ("2001:db8::1:8443", None))
        # 域名/IPv4 的 host:port 正常切分
        self.assertEqual(rw._host_port("imap.x.edu.cn:3050"), ("imap.x.edu.cn", "3050"))
        self.assertEqual(rw._host_port("1.2.3.4:8080"), ("1.2.3.4", "8080"))
        self.assertEqual(rw._host_port("1.2.3.4"), ("1.2.3.4", None))

    def test_port_sweep_skipped_when_verdicts_drop_below_threshold(self) -> None:
        sweep = [
            _asset(asset=f"http://imap.x.edu.cn:{port}", tags=["噪音资产"], metadata={})
            for port in (3050, 4022, 7004, 8899)  # 恰好 4 个
        ]
        # AI 对一个端口发声 -> 可折叠端口降到 3 < 阈值 -> 全部逐条保留
        verdicts = {"imap.x.edu.cn:8899": ("likely_real", "")}
        layers = rw._layer_assets(sweep, verdicts)
        self.assertFalse(any("无响应端口" in a.asset for a in layers["low"]))
        self.assertEqual(len(layers["low"]), 4)


class AssetHostportIPv6Tests(unittest.TestCase):
    def test_recovers_bracketed_ipv6(self) -> None:
        # 括号 IPv6 URL 经 urlparse 还原为裸 IPv6，不再被冒号截断成 "2001"
        self.assertEqual(rw._asset_hostport("https://[2001:db8::1]"), "2001:db8::1")
        self.assertEqual(rw._asset_hostport("https://[2001:db8::1]:8443"), "2001:db8::1:8443")
        # 裸 IPv6（非 URL 形态）整体作为键，不被截断
        self.assertEqual(rw._asset_hostport("2001:db8::1"), "2001:db8::1")


class CodeVersionStampTests(unittest.TestCase):
    def test_code_version_is_short_hex(self) -> None:
        self.assertRegex(rw.CODE_VERSION, r"^[0-9a-f]{12}$")

    def test_report_embeds_code_version(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.md"
            rw.write_markdown_report([_confirmed_sso()], path.as_posix(), target="x.edu.cn")
            text = path.read_text(encoding="utf-8")
        self.assertIn(f"- 代码版本：{rw.CODE_VERSION}", text)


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
        # 字符架构图渲染进 md，且不是 Mermaid/HTML 图
        self.assertIn("```text", text)
        self.assertIn("sso.x.edu.cn", text)
        self.assertIn("图例：", text)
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

    def _classification_with_verdict(self, asset: str, verdict: str, reason: str) -> dict:
        return {
            "target": "x.edu.cn",
            "categories": [{"id": "portal", "name": "对外门户与官网", "is_high_value": False, "members": [asset], "rationale": "r"}],
            "assets": [{"asset": asset, "category_id": "portal", "ownership": "core", "is_high_value": False,
                        "confidence": 0.7, "reason": reason, "reachability_verdict": verdict}],
            "architecture": {
                "nodes": [{"id": "org", "label": "X", "type": "org"}, {"id": "portal", "label": "对外门户与官网", "type": "domain_group"}],
                "edges": [{"from": "org", "to": "portal"}, {"from": "portal", "to": f"asset:{asset}"}],
            },
            "sidestations": [],
        }

    def test_pending_reason_shows_reachability_verdict(self) -> None:
        cls = self._classification_with_verdict("https://portal.x.edu.cn", "likely_real", "标题为真实业务门户")
        text = self._render([_pending_portal()], classification=cls)
        self.assertIn("AI研判:疑似真实", text)
        self.assertIn("标题为真实业务门户", text)

    def test_needs_human_section_lists_assets(self) -> None:
        cls = self._classification_with_verdict("https://portal.x.edu.cn", "needs_human", "信号不足，无法判定")
        text = self._render([_pending_portal()], classification=cls)
        self.assertIn("待人工终裁", text)
        self.assertIn("https://portal.x.edu.cn", text)
        self.assertIn("信号不足，无法判定", text)

    def test_verdict_matches_across_url_and_host_forms(self) -> None:
        # 分类用裸 host 键，报告资产是 url 形态（探测过的资产常被渲染为 https://...）：
        # 必须跨形态匹配，否则 verdict/类目对探测过的资产大面积漏匹配。
        cls = self._classification_with_verdict("portal.x.edu.cn", "needs_human", "信号不足，需人工核验")
        text = self._render([_pending_portal()], classification=cls)  # _pending_portal = https://portal.x.edu.cn
        self.assertIn("AI研判:待人工终裁", text)
        self.assertIn("对外门户与官网", text)  # 业务类目同样跨形态命中
        self.assertIn("信号不足，需人工核验", text)

    def test_cdn_bypass_failure_note_in_reason(self) -> None:
        waf = _asset(asset="https://waf.x.edu.cn", tags=["WAF"],
                     metadata={"status_code": 403, "title": "blocked",
                               "cdn_bypass": {"fronted": True, "result": "no_candidates",
                                              "candidates_tried": 0, "attempted": False}})
        text = self._render([waf])
        self.assertIn("CDN/WAF 后方未验证", text)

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


class ZeroZoneCandidateSectionTests(unittest.TestCase):
    """ZeroZone 候选章节：威胁情报源宽松关联资产与主采集隔离后的报告呈现。"""

    def _render_with_candidates(self, candidates) -> str:  # noqa: ANN001
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.md"
            rw.write_markdown_report(
                [_confirmed_sso()],
                path.as_posix(),
                target="cdut.edu.cn",
                zerozone_candidates=candidates,
            )
            return path.read_text(encoding="utf-8")

    def _candidate(self, asset: str, relation: str, **extra):  # noqa: ANN001
        base = {
            "asset": asset,
            "asset_type": "domain",
            "source": "zerozone",
            "metadata": {"title": extra.get("title", "")},
            "zz_relation": relation,
            "zz_evidence": extra.get("evidence", []),
            "zz_signals": extra.get("signals", {}),
        }
        return base

    def test_no_candidates_no_section(self) -> None:
        text = self._render_with_candidates(None)
        self.assertNotIn("ZeroZone 关联情报候选", text)
        text2 = self._render_with_candidates([])
        self.assertNotIn("ZeroZone 关联情报候选", text2)

    def test_cross_org_candidate_listed_with_evidence(self) -> None:
        candidates = [
            self._candidate(
                "ems.nefu.edu.cn",
                "cross_org_candidate",
                title="校园邮箱",
                evidence=["未匹配任何核心资产的 host、组织名'东北林业大学'；疑似跨组织资产"],
                signals={"risk_score": 40},
            ),
        ]
        text = self._render_with_candidates(candidates)
        self.assertIn("ZeroZone 关联情报候选", text)
        self.assertIn("疑似误报清单", text)
        self.assertIn("ems.nefu.edu.cn", text)
        self.assertIn("东北林业大学", text)
        self.assertIn("40", text)  # 风险分

    def test_relation_group_counts(self) -> None:
        candidates = [
            self._candidate("mail.cdut.edu.cn", "supplementary"),
            self._candidate("new.cdut.edu.cn", "likely_target"),
            self._candidate("x.com", "cross_org_candidate", evidence=["未匹配"]),
            self._candidate("y.com", "cross_org_candidate", evidence=["未匹配"]),
        ]
        text = self._render_with_candidates(candidates)
        self.assertIn("| supplementary | 1 |", text)
        self.assertIn("| likely_target | 1 |", text)
        self.assertIn("| cross_org_candidate | 2 |", text)

    def test_supplementary_only_no_cross_org_list(self) -> None:
        candidates = [self._candidate("mail.cdut.edu.cn", "supplementary")]
        text = self._render_with_candidates(candidates)
        self.assertIn("ZeroZone 关联情报候选", text)
        self.assertNotIn("疑似误报清单", text)


if __name__ == "__main__":
    unittest.main()
