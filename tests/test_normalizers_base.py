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

    def test_bare_ipv6_preserved(self):
        # 裸 IPv6 不能被首个冒号切断（回归：曾被切成 "2001"）
        self.assertEqual(base.clean_host("2001:250:4816:83::46"), "2001:250:4816:83::46")
        self.assertEqual(base.clean_host("FE80::1"), "fe80::1")
        # 带方括号的 IPv6 仍剥括号
        self.assertEqual(base.clean_host("[2001:db8::1]:8443"), "2001:db8::1")
        # IPv4 host:port 仍正常剥端口
        self.assertEqual(base.clean_host("1.2.3.4:8080"), "1.2.3.4")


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

    def test_ipv6_asset_form(self):
        # 回归：IPv6 记录（host 为空、仅 ip）应归为 ip 资产，而非 "2001"/unknown
        derived = {"host": None, "ip": "2001:250:4816:83::46", "port": 443}
        asset = base.build_normalized_asset("quake", derived, {"ip": "2001:250:4816:83::46"})
        self.assertEqual(asset.asset, "2001:250:4816:83::46")
        self.assertEqual(asset.asset_type, "ip")

    def test_passthrough_ipv6_url_is_bracketed(self):
        # 模拟 fofa/hunter/zerozone 透传裸 IPv6 url -> build 集中收口统一加方括号
        derived = {"host": None, "ip": "2001:db8::1", "url": "https://2001:db8::1", "port": 443}
        asset = base.build_normalized_asset("zerozone", derived, {"ip": "2001:db8::1"})
        self.assertEqual(asset.asset, "https://[2001:db8::1]")
        self.assertEqual(asset.asset_type, "ip")


class HostForUrlTest(unittest.TestCase):
    def test_brackets_only_ipv6(self):
        self.assertEqual(base.host_for_url("2001:db8::1"), "[2001:db8::1]")
        self.assertEqual(base.host_for_url("1.2.3.4"), "1.2.3.4")
        self.assertEqual(base.host_for_url("example.com"), "example.com")
        # 已有方括号不重复包裹
        self.assertEqual(base.host_for_url("[2001:db8::1]"), "[2001:db8::1]")


class BracketIpv6UrlTest(unittest.TestCase):
    def test_brackets_bare_ipv6_authority(self):
        self.assertEqual(base.bracket_ipv6_url("https://2001:db8::1"), "https://[2001:db8::1]")
        self.assertEqual(base.bracket_ipv6_url("http://2001:db8::1/x"), "http://[2001:db8::1]/x")

    def test_leaves_others_unchanged(self):
        self.assertEqual(base.bracket_ipv6_url("https://[2001:db8::1]"), "https://[2001:db8::1]")
        self.assertEqual(base.bracket_ipv6_url("https://example.com"), "https://example.com")
        self.assertEqual(base.bracket_ipv6_url("https://1.2.3.4:8080"), "https://1.2.3.4:8080")
        self.assertEqual(base.bracket_ipv6_url("2001:db8::1"), "2001:db8::1")  # 非 url 原样


class QuakeIPv6UrlTest(unittest.TestCase):
    def test_ipv6_http_host_builds_bracketed_url(self):
        # 回归：quake http.host 为 IPv6 时，经 build 集中守卫产出合法括号 url
        from osint_ai.normalizers.quake import normalize_quake

        rec = {"ip": "2001:db8::1", "port": 443,
               "service": {"name": "http/ssl", "http": {"host": "2001:db8::1"}}}
        asset = normalize_quake(rec)
        self.assertEqual(asset.asset, "https://[2001:db8::1]")
        self.assertEqual(asset.asset_type, "ip")


if __name__ == "__main__":
    unittest.main()
