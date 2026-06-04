"""hunter normalizer 单测；fixture 取自 jssvc.edu.cn 真实 *.vpn 反代记录。"""

import unittest

from osint_ai.normalizers.hunter import normalize_hunter, normalize_hunter_results


JWXT = {
    "domain": "jwxt-jssvc-edu-cn-s.vpn.jssvc.edu.cn",
    "url": "https://jwxt-jssvc-edu-cn-s.vpn.jssvc.edu.cn",
    "ip": "219.219.169.6", "port": 443, "protocol": "https", "base_protocol": "tcp",
    "web_title": "Welcome", "status_code": 200, "header_server": "Server",
    "component": [{"name": "RequireJS", "version": ""},
                  {"name": "SANGFOR 深信服 SSL VPN", "version": ""}],
    "company": "苏州市职业大学（苏州开放大学）", "number": "苏ICP备06022957号",
    "as_org": "China Education and Research Network Center",
    "isp": "中国教育网", "country": "中国", "province": "江苏省", "city": "苏州市",
    "os": "", "is_web": "是", "updated_at": "2026-06-05",
    "ssl_certificate": ("Extension: Subject Alternative Name\n"
                        "  - DNS: *.vpn.jssvc.edu.cn\n  - DNS: vpn.jssvc.edu.cn\n"),
    "banner": "B" * 5000,
}


class HunterNormalizerTest(unittest.TestCase):
    def setUp(self):
        self.asset = normalize_hunter(JWXT)
        self.m = self.asset.metadata

    def test_identity(self):
        self.assertEqual(self.asset.asset, "https://jwxt-jssvc-edu-cn-s.vpn.jssvc.edu.cn")
        self.assertEqual(self.asset.asset_type, "url")
        self.assertEqual(self.m["canonical_key"], "jwxt-jssvc-edu-cn-s.vpn.jssvc.edu.cn")
        self.assertIsNone(self.m.get("port"))

    def test_fields(self):
        self.assertEqual(self.m["title"], "Welcome")
        self.assertEqual(self.m["server"], "Server")
        self.assertEqual(self.asset.source, "hunter")

    def test_products_include_sangfor_vpn(self):
        self.assertIn("sangfor 深信服 ssl vpn", self.m["products"])
        self.assertIn("requirejs", self.m["products"])

    def test_ownership(self):
        self.assertEqual(self.m["owner_unit"], "苏州市职业大学（苏州开放大学）")
        self.assertEqual(self.m["icp"], "苏ICP备06022957号")
        self.assertEqual(self.m["org"], "China Education and Research Network Center")

    def test_cert_sans_parsed_from_text(self):
        self.assertEqual(self.m["cert_sans"], ["*.vpn.jssvc.edu.cn", "vpn.jssvc.edu.cn"])

    def test_banner_truncated(self):
        self.assertIn("truncated", self.asset.raw["sources_raw"]["hunter"][0]["banner"])

    def test_results_wrapper(self):
        assets = normalize_hunter_results({"data": {"arr": [JWXT, JWXT]}})
        self.assertEqual(len(assets), 2)


if __name__ == "__main__":
    unittest.main()
