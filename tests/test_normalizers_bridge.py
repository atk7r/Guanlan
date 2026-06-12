"""影子接入桥单测：旧 Asset -> 归一 + 去重，验证多源合并与去重键。"""

import unittest

from osint_ai.normalizers.bridge import normalize_legacy_assets
from osint_ai.schemas import Asset


def legacy(source, asset, **meta):
    return Asset(asset=asset, asset_type="url", source=source, raw={}, metadata=meta)


class BridgeTest(unittest.TestCase):
    def test_multi_source_legacy_merge(self):
        a = legacy("fofa", "https://www.x.edu", ip="1.2.3.4", port=443, title="门户", server="nginx")
        b = legacy("quake", "https://www.x.edu", ip="1.2.3.4", port=443, title="认证", component=["shiro"])
        out = normalize_legacy_assets([a, b])
        self.assertEqual(len(out), 1)
        m = out[0].metadata
        self.assertEqual(m["canonical_key"], "www.x.edu")
        self.assertIn("title", m["conflicts"])  # 门户 vs 认证
        self.assertEqual(sorted(m["sources"]), ["fofa", "quake"])
        self.assertIn("shiro", m.get("products", []))

    def test_web_port_dedup_and_nonweb_split(self):
        a = legacy("fofa", "x.edu", port=443)
        b = legacy("fofa", "x.edu", port=80)
        c = legacy("quake", "x.edu", port=8080)
        out = normalize_legacy_assets([a, b, c])
        keys = sorted(o.metadata["canonical_key"] for o in out)
        self.assertEqual(keys, ["x.edu", "x.edu:8080"])

    def test_legacy_metadata_preserved_in_sources_raw(self):
        a = legacy("zerozone", "1.2.3.4", port=443, title="主站", beian="苏ICP备1号")
        out = normalize_legacy_assets([a])
        self.assertEqual(out[0].metadata["icp"], "苏ICP备1号")
        raw = out[0].raw["sources_raw"]["zerozone"][0]
        self.assertEqual(raw["legacy_metadata"]["beian"], "苏ICP备1号")

    def test_source_record_uses_platform_normalizer(self):
        # 带平台原始 record -> per-platform normalizer，取 record 的全字段(不是 legacy metadata)
        quake_rec = {"ip": "1.1.1.1", "port": 443,
                     "service": {"name": "http/ssl",
                                 "http": {"host": "a.edu", "title": "登录",
                                          "icp": {"main_licence": {"unit": "X大学"}}}}}
        a = Asset(asset="https://a.edu", asset_type="url", source="quake",
                  raw={"source_record": quake_rec}, metadata={"title": "旧值"})
        out = normalize_legacy_assets([a])
        m = out[0].metadata
        self.assertEqual(m["owner_unit"], "X大学")          # 来自平台 record
        self.assertEqual(m["title"], "登录")
        self.assertIn("service", out[0].raw["sources_raw"]["quake"][0])  # 平台全字段

    def test_merged_sources_records_mined(self):
        fofa_rec = {"host": "https://a.edu", "ip": "1.1.1.1", "port": "443", "title": "门户"}
        quake_rec = {"ip": "1.1.1.1", "port": 443,
                     "service": {"name": "http/ssl", "http": {"host": "a.edu", "title": "认证"}}}
        a = Asset(asset="https://a.edu", asset_type="url", source="quake",
                  raw={"source_record": quake_rec,
                       "merged_sources": [{"source": "fofa", "raw": {"source_record": fofa_rec}}]},
                  metadata={})
        out = normalize_legacy_assets([a])
        self.assertEqual(len(out), 1)
        m = out[0].metadata
        self.assertEqual(sorted(m["sources"]), ["fofa", "quake"])
        self.assertIn("title", m["conflicts"])

    def test_sources_raw_records_mined(self):
        a = Asset(
            asset="https://a.edu",
            asset_type="url",
            source="fofa",
            raw={
                "sources_raw": {
                    "fofa": [{"host": "https://a.edu", "ip": "1.1.1.1", "port": "443", "title": "门户"}],
                    "quake": [
                        {
                            "ip": "1.1.1.1",
                            "port": 443,
                            "service": {"name": "http/ssl", "http": {"host": "a.edu", "title": "认证"}},
                        }
                    ],
                }
            },
            metadata={"canonical_key": "a.edu"},
        )
        out = normalize_legacy_assets([a])
        self.assertEqual(len(out), 1)
        self.assertEqual(sorted(out[0].metadata["sources"]), ["fofa", "quake"])
        self.assertIn("title", out[0].metadata["conflicts"])

    def test_reachability_confirmed_from_alive_probe(self):
        fofa = Asset(asset="https://a.edu", asset_type="url", source="fofa",
                     raw={"source_record": {"host": "https://a.edu", "title": "门户"}}, metadata={})
        ap = Asset(asset="https://a.edu", asset_type="url", source="alive_probe", raw={},
                   metadata={"status_code": 200, "title": "统一认证"})
        out = normalize_legacy_assets([fofa, ap])
        c = next(o for o in out if o.metadata["canonical_key"] == "a.edu")
        self.assertEqual(c.metadata["reachability"], "confirmed")
        self.assertIn("alive_probe", c.metadata["sources"])

    def test_reachability_confirmed_from_metadata_sources(self):
        asset = Asset(
            asset="https://a.edu",
            asset_type="url",
            source="fofa",
            raw={},
            metadata={
                "canonical_key": "a.edu",
                "host": "a.edu",
                "status_code": 200,
                "title": "统一认证",
                "sources": ["fofa", "alive_probe"],
            },
        )
        out = normalize_legacy_assets([asset])
        self.assertEqual(out[0].metadata["reachability"], "confirmed")

    def test_reachability_not_confirmed_on_gateway_error_title(self):
        # 探测返回 200 但页面是网关错误页（标题 502 Bad Gateway）：以探测内容为准，不算已确认可达
        ap = Asset(asset="https://err.edu", asset_type="url", source="alive_probe", raw={},
                   metadata={"status_code": 200, "title": "502 Bad Gateway"})
        out = normalize_legacy_assets([ap])
        self.assertNotEqual(out[0].metadata["reachability"], "confirmed")

    def test_reachability_low_on_404(self):
        ap = Asset(asset="https://b.edu", asset_type="url", source="alive_probe", raw={},
                   metadata={"status_code": 404})
        out = normalize_legacy_assets([ap])
        self.assertEqual(out[0].metadata["reachability"], "low")

    def test_reachability_pending_single_source(self):
        fofa = Asset(asset="https://c.edu", asset_type="url", source="fofa",
                     raw={"source_record": {"host": "https://c.edu"}}, metadata={})
        out = normalize_legacy_assets([fofa])
        self.assertEqual(out[0].metadata["reachability"], "pending")  # 无 alive_probe

    def test_verification_tags_survive_rebuild(self):
        # WAF/cdn 等 verification 标签不在平台 record 里，重建分支必须并回，否则 WAF 403 被误降级
        asset = Asset(
            asset="https://waf.edu", asset_type="url", source="zerozone",
            raw={"source_record": {"host": "https://waf.edu", "ip": "1.1.1.1",
                                   "port": "443", "title": "Cloudflare", "status_code": 403}},
            tags=["WAF", "cdn"], metadata={"status_code": 403},
        )
        out = normalize_legacy_assets([asset])
        self.assertEqual(len(out), 1)
        self.assertEqual(set(out[0].tags) & {"WAF", "cdn"}, {"WAF", "cdn"})

    def test_verification_process_metadata_survives_rebuild(self):
        # _mark_attempted 写到原始资产上的探活过程元数据不在平台 record 里，重建分支必须随
        # reachability 一起按 canonical_key 回填，否则 report 原因分析 / MCP 计数 / learning 探活计数全失效。
        asset = Asset(
            asset="https://svc.edu", asset_type="url", source="fofa",
            raw={"source_record": {"host": "https://svc.edu", "ip": "1.1.1.1",
                                   "port": "443", "title": "门户"}},
            metadata={
                "status_code": 200,
                "alive_probe_attempted": True,
                "alive_probe_reachable": False,
                "alive_probe_targets": ["https://svc.edu", "http://svc.edu"],
                "dns_lookup_attempted": True,
                "real_ip_attempted": True,
                "unreachable_reason": "timeout",
                "unreachable_detail": "connect timeout",
                "cdn_bypass": {"fronted": True, "result": "no_candidates", "candidates_tried": 0, "attempted": False},
            },
        )
        out = normalize_legacy_assets([asset])
        self.assertEqual(len(out), 1)
        m = out[0].metadata
        self.assertIs(m.get("alive_probe_attempted"), True)
        self.assertIs(m.get("alive_probe_reachable"), False)  # False 是有效值，不能当缺失丢弃
        self.assertEqual(m.get("alive_probe_targets"), ["https://svc.edu", "http://svc.edu"])
        self.assertEqual(m.get("unreachable_reason"), "timeout")
        self.assertEqual(m.get("cdn_bypass", {}).get("result"), "no_candidates")  # dict 型过程证据也随重建存活
        # 幂等：saved -> report 再归一仍保留（report 走 assets_for_report 二次归一）
        twice = normalize_legacy_assets(out)
        self.assertIs(twice[0].metadata.get("alive_probe_attempted"), True)
        self.assertEqual(twice[0].metadata.get("unreachable_reason"), "timeout")

    def test_reachable_asset_has_no_stale_unreachable_reason(self):
        # 可达资产（_mark_attempted 已 pop unreachable_reason）回填后不得凭空出现 unreachable_reason
        asset = Asset(
            asset="https://ok.edu", asset_type="url", source="fofa",
            raw={"source_record": {"host": "https://ok.edu", "title": "门户"}},
            metadata={"alive_probe_attempted": True, "alive_probe_reachable": True},
        )
        out = normalize_legacy_assets([asset])
        self.assertIs(out[0].metadata.get("alive_probe_reachable"), True)
        self.assertNotIn("unreachable_reason", out[0].metadata)

    def test_normalize_is_idempotent(self):
        # 关键红线：归一必须幂等，再归一一次不得丢 WAF 标签或改变可达性分层
        asset = Asset(
            asset="https://waf.edu", asset_type="url", source="zerozone",
            raw={"source_record": {"host": "https://waf.edu", "ip": "1.1.1.1",
                                   "port": "443", "title": "Cloudflare", "status_code": 403}},
            tags=["CloudflareWAF", "WAF", "cdn"], metadata={"status_code": 403},
        )
        once = normalize_legacy_assets([asset])
        twice = normalize_legacy_assets(once)
        self.assertEqual(len(once), len(twice))
        self.assertEqual(sorted(once[0].tags), sorted(twice[0].tags))
        self.assertIn("WAF", twice[0].tags)
        # 403 + WAF 始终是待验证，不能因二次归一降级为 low
        self.assertEqual(once[0].metadata["reachability"], "pending")
        self.assertEqual(twice[0].metadata["reachability"], "pending")

    def test_domain_ip_reference_fields_survive_rebuild_twice(self):
        asset = Asset(
            asset="https://a.example.edu",
            asset_type="url",
            source="dns",
            raw={},
            metadata={
                "real_ips": ["1.1.1.1"],
                "resolved_domains": ["a.example.edu"],
                "probable_cdn": True,
            },
        )
        once = normalize_legacy_assets([asset])
        twice = normalize_legacy_assets(once)

        self.assertEqual(once[0].metadata["real_ips"], ["1.1.1.1"])
        self.assertEqual(once[0].metadata["resolved_domains"], ["a.example.edu"])
        self.assertIs(once[0].metadata["probable_cdn"], True)
        self.assertEqual(twice[0].metadata["real_ips"], ["1.1.1.1"])
        self.assertEqual(twice[0].metadata["resolved_domains"], ["a.example.edu"])
        self.assertIs(twice[0].metadata["probable_cdn"], True)

    def test_empty(self):
        self.assertEqual(normalize_legacy_assets([]), [])


if __name__ == "__main__":
    unittest.main()
