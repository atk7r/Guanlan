"""normalizer base 纯函数单测。"""

import unittest

from osint_ai.normalizers import base


class CleanHostTest(unittest.TestCase):
    def test_strips_scheme_path_port(self):
        self.assertEqual(base.clean_host("https://www.A.com/login"), "www.a.com")
        self.assertEqual(base.clean_host("example.com:443"), "example.com")
        self.assertEqual(base.clean_host("example.com"), "example.com")
        self.assertEqual(base.clean_host("http://1.2.3.4:8080/x"), "1.2.3.4")

    def test_empty(self):
        self.assertEqual(base.clean_host(None), "")
        self.assertEqual(base.clean_host(""), "")


class PortTest(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(base.normalize_port("443"), 443)
        self.assertEqual(base.normalize_port(80), 80)
        self.assertIsNone(base.normalize_port(""))
        self.assertIsNone(base.normalize_port(None))
        self.assertIsNone(base.normalize_port("abc"))


class CanonicalKeyTest(unittest.TestCase):
    def test_web_ports_and_none_collapse_to_host(self):
        self.assertEqual(base.canonical_key("example.com", 443), "example.com")
        self.assertEqual(base.canonical_key("example.com", 80), "example.com")
        self.assertEqual(base.canonical_key("example.com", None), "example.com")

    def test_non_web_ports_keep_port(self):
        self.assertEqual(base.canonical_key("example.com", 8080), "example.com:8080")
        self.assertEqual(base.canonical_key("example.com", 3306), "example.com:3306")


class ProductsTest(unittest.TestCase):
    def test_union_lowercase_dedupe(self):
        out = base.normalize_products(["nginx", "NGINX"], "Shiro", None, [{"name": "jQuery"}])
        self.assertEqual(out, ["nginx", "shiro", "jquery"])

    def test_quake_component_dict(self):
        comps = [{"product_name_cn": "超星学习通"}, {"product_name_cn": "JSP"}]
        self.assertEqual(base.normalize_products(comps), ["超星学习通", "jsp"])


class TruncateTest(unittest.TestCase):
    def test_truncates_long_strings_recursively(self):
        rec = {"body": "x" * 5000, "nested": {"cert": "y" * 100}, "list": ["z" * 5000]}
        out = base.truncate_record(rec, max_len=2048)
        self.assertTrue(out["body"].startswith("x" * 2048))
        self.assertIn("truncated", out["body"])
        self.assertEqual(out["nested"]["cert"], "y" * 100)  # 未超长，原样
        self.assertIn("truncated", out["list"][0])


class BuildAssetTest(unittest.TestCase):
    def test_assembles_metadata_and_sources_raw(self):
        derived = {
            "host": "https://passport2.jssvc.edu.cn",
            "ip": "45.113.20.48",
            "port": 443,
            "url": "https://passport2.jssvc.edu.cn",
            "title": "用户登录",
            "component": [{"product_name_cn": "超星学习通"}],
            "owner_unit": "苏州职业技术大学",
            "cname": ["dzpassport.chaoxing.com"],
            "last_seen": "2026-06-04T12:11:35Z",
        }
        raw = {"service": {"http": {"body": "h" * 5000}}, "ip": "45.113.20.48"}
        asset = base.build_normalized_asset("quake", derived, raw)

        self.assertEqual(asset.asset, "https://passport2.jssvc.edu.cn")
        self.assertEqual(asset.asset_type, "url")
        self.assertEqual(asset.source, "quake")
        self.assertEqual(asset.metadata["canonical_key"], "passport2.jssvc.edu.cn")
        self.assertEqual(asset.metadata["host"], "passport2.jssvc.edu.cn")
        self.assertIsNone(asset.metadata.get("port"))  # 443 归一 -> compact 去掉 None
        self.assertEqual(asset.metadata["products"], ["超星学习通"])
        self.assertEqual(asset.metadata["owner_unit"], "苏州职业技术大学")
        self.assertEqual(asset.metadata["sources"], ["quake"])
        self.assertEqual(asset.last_seen, "2026-06-04T12:11:35Z")
        # 原始全字段保存 + body 截断
        self.assertIn("quake", asset.raw["sources_raw"])
        self.assertIn("truncated", asset.raw["sources_raw"]["quake"][0]["service"]["http"]["body"])

    def test_ip_asset_form(self):
        derived = {"host": "219.219.169.172", "ip": "219.219.169.172", "port": 8080}
        asset = base.build_normalized_asset("zerozone", derived, {"ip": "219.219.169.172"})
        self.assertEqual(asset.asset, "219.219.169.172")
        self.assertEqual(asset.asset_type, "ip")
        self.assertEqual(asset.metadata["canonical_key"], "219.219.169.172:8080")


if __name__ == "__main__":
    unittest.main()
