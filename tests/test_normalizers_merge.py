"""去重(merge)阶段单测：相同去重、不同保留、sources_raw 全保全。"""

import unittest

from osint_ai.normalizers.base import build_normalized_asset
from osint_ai.normalizers.merge import merge_normalized_assets


def mk(source, host, port, raw=None, **derived):
    derived["host"] = host
    derived["port"] = port
    return build_normalized_asset(source, derived, raw or {"_src": source, "_port": port})


class MergeTest(unittest.TestCase):
    def test_multi_source_union_and_conflict(self):
        a = mk("fofa", "example.com", 443, title="门户", products=["nginx"], server="nginx")
        b = mk("quake", "example.com", 443, title="统一认证", products=["shiro"], server="nginx")
        c = mk("zerozone", "example.com", 80, title="统一认证", products=["nginx"])
        out = merge_normalized_assets([a, b, c])
        self.assertEqual(len(out), 1)
        m = out[0].metadata
        self.assertEqual(m["canonical_key"], "example.com")
        # 集合并集
        self.assertEqual(sorted(m["products"]), ["nginx", "shiro"])
        # 标量一致 -> 单值
        self.assertEqual(m["server"], "nginx")
        # 标量冲突 -> 被消费字段是单一代表标量（源数最多者：统一认证 = quake+zerozone）
        self.assertIn("title", m["conflicts"])
        self.assertEqual(m["title"], "统一认证")
        self.assertNotIsInstance(m["title"], dict)
        # 完整冲突映射另存 field_conflicts，不丢源信息
        self.assertEqual(set(m["field_conflicts"]["title"].keys()), {"门户", "统一认证"})
        self.assertEqual(sorted(m["field_conflicts"]["title"]["统一认证"]), ["quake", "zerozone"])
        # 源并集
        self.assertEqual(sorted(m["sources"]), ["fofa", "quake", "zerozone"])

    def test_drops_identityless_empty_assets(self):
        # 无 ip/host/url 的畸形记录 -> 空 asset；合并须丢弃，不得塌缩成一条空白资产
        good = mk("fofa", "example.com", 443, title="门户")
        empty1 = mk("quake", "", None, raw={"junk": 1})
        empty2 = mk("zerozone", "", None, raw={"junk": 2})
        self.assertEqual(empty1.asset, "")  # 前置确认确实是空资产
        out = merge_normalized_assets([good, empty1, empty2])
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].asset, "example.com")
        self.assertFalse(any(not str(a.asset).strip() for a in out))

    def test_same_source_multiport_keeps_all_raw(self):
        a = mk("zerozone", "219.219.169.172", 443, raw={"id": "443"})
        b = mk("zerozone", "219.219.169.172", 80, raw={"id": "80"})
        out = merge_normalized_assets([a, b])
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].metadata["canonical_key"], "219.219.169.172")
        # 同源两端口记录都保全
        raws = out[0].raw["sources_raw"]["zerozone"]
        self.assertEqual(len(raws), 2)
        self.assertEqual(sorted(r["id"] for r in raws), ["443", "80"])

    def test_non_web_port_stays_separate(self):
        a = mk("quake", "example.com", 443, title="主页")
        b = mk("quake", "example.com", 8080, title="后台")
        out = merge_normalized_assets([a, b])
        self.assertEqual(len(out), 2)
        keys = sorted(o.metadata["canonical_key"] for o in out)
        self.assertEqual(keys, ["example.com", "example.com:8080"])

    def test_no_conflict_single_value(self):
        a = mk("fofa", "x.com", 443, owner_unit="苏州职业大学")
        b = mk("quake", "x.com", 443, owner_unit="苏州职业大学")
        out = merge_normalized_assets([a, b])
        self.assertEqual(out[0].metadata["owner_unit"], "苏州职业大学")
        self.assertNotIn("conflicts", out[0].metadata)

    def test_unhashable_scalar_values_are_skipped(self):
        a = mk("fofa", "list.example.com", 443, custom_list=["a"], custom_dict={"k": "v"})
        b = mk("quake", "list.example.com", 443, custom_list=["b"], custom_dict={"k": "w"})
        out = merge_normalized_assets([a, b])
        self.assertEqual(len(out), 1)
        self.assertNotIn("custom_list", out[0].metadata)
        self.assertNotIn("custom_dict", out[0].metadata)

    def test_domain_ip_reference_fields_are_union_merged(self):
        a = mk("dns", "a.example.edu", 443, real_ips=["1.1.1.1"], resolved_domains=["a.example.edu"])
        b = mk("real_ip", "a.example.edu", 443, real_ips=["2.2.2.2", "1.1.1.1"], resolved_domains=["b.example.edu"])
        out = merge_normalized_assets([a, b])
        m = out[0].metadata
        self.assertEqual(sorted(m["real_ips"]), ["1.1.1.1", "2.2.2.2"])
        self.assertEqual(sorted(m["resolved_domains"]), ["a.example.edu", "b.example.edu"])

    def test_probable_cdn_scalar_is_preserved(self):
        a = mk("dns", "edge.example.edu", 443, probable_cdn=True)
        b = mk("fofa", "edge.example.edu", 443)
        out = merge_normalized_assets([a, b])
        self.assertIs(out[0].metadata["probable_cdn"], True)


if __name__ == "__main__":
    unittest.main()
