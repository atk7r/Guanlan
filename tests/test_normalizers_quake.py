"""Quake normalizer 单测；fixture 取自 jssvc.edu.cn 真实 payload 精简版。"""

import unittest

from osint_ai.normalizers.quake import normalize_quake, normalize_quake_results


PASSPORT2 = {
    "ip": "45.113.20.48",
    "port": 443,
    "hostname": "ptr48.20.idc-isp.com",
    "domain": "passport2.jssvc.edu.cn",
    "org": "China Telecom",
    "asn": 58539,
    "transport": "tcp",
    "time": "2026-06-04T12:11:35.646Z",
    "components": [
        {"product_name_cn": "JSP", "product_type": ["编程语言"], "product_catalog": ["开发与运维"], "product_vendor": "Oracle"},
        {"product_name_cn": "超星学习通", "product_type": ["内容管理系统(CMS)"], "product_catalog": ["Web系统与应用"], "product_vendor": "超星"},
    ],
    "images": [{"tags": ["web_login"], "md5": "x"}],
    "location": {"country_cn": "中国", "province_cn": "河北省", "city_cn": "廊坊市",
                 "isp": "中国电信", "asname": "CHINATELECOM-Hebei", "scene_cn": "数据中心"},
    "service": {
        "name": "http/ssl",
        "dns": {"a": ["45.113.20.48", "45.113.20.50"],
                "cname": ["dzpassport.chaoxing.com", "passport2.aichaoxing.com"],
                "is_wildcard": True},
        "http": {
            "host": "passport2.jssvc.edu.cn", "title": "用户登录", "status_code": 200,
            "server": "", "body": "B" * 5000,
            "page_type": ["登录页"],
            "favicon": {"hash": "e31ca4639427a9d5248aad160a1177b3"},
            "icp": {"licence": "苏ICP备06022957号-1",
                    "main_licence": {"unit": "苏州职业技术大学（苏州开放大学）", "nature": "事业单位"}},
        },
        "tls": {"handshake_log": {"server_certificates": {"certificate": {"parsed": {
            "extensions": {"subject_alt_name": {"dns_names": ["*.jssvc.edu.cn", "jssvc.edu.cn"]}}}}}}},
    },
}


class QuakeNormalizerTest(unittest.TestCase):
    def setUp(self):
        self.asset = normalize_quake(PASSPORT2)
        self.m = self.asset.metadata

    def test_identity(self):
        self.assertEqual(self.asset.asset, "https://passport2.jssvc.edu.cn")
        self.assertEqual(self.asset.asset_type, "url")
        self.assertEqual(self.m["canonical_key"], "passport2.jssvc.edu.cn")
        self.assertIsNone(self.m.get("port"))  # 443 归一

    def test_products(self):
        self.assertIn("超星学习通", self.m["products"])
        self.assertIn("jsp", self.m["products"])  # 小写归一
        self.assertIn("内容管理系统(CMS)", self.m["product_types"])

    def test_ownership_and_cdn_signals(self):
        self.assertEqual(self.m["owner_unit"], "苏州职业技术大学（苏州开放大学）")
        self.assertEqual(self.m["icp"], "苏ICP备06022957号-1")
        self.assertEqual(self.m["cname"], ["dzpassport.chaoxing.com", "passport2.aichaoxing.com"])
        self.assertTrue(self.m["dns_is_wildcard"])
        self.assertEqual(self.m["scene"], "数据中心")
        self.assertEqual(self.m["rdns"], "ptr48.20.idc-isp.com")

    def test_cert_sans_and_favicon(self):
        self.assertEqual(self.m["cert_sans"], ["*.jssvc.edu.cn", "jssvc.edu.cn"])
        self.assertEqual(self.m["favicon_hash"], ["e31ca4639427a9d5248aad160a1177b3"])

    def test_geo_and_business(self):
        self.assertEqual(self.m["province"], "河北省")
        self.assertEqual(self.m["page_types"], ["登录页"])
        self.assertEqual(self.m["image_tags"], ["web_login"])
        self.assertEqual(self.asset.last_seen, "2026-06-04T12:11:35.646Z")

    def test_sources_raw_body_truncated(self):
        body = self.asset.raw["sources_raw"]["quake"][0]["service"]["http"]["body"]
        self.assertIn("truncated", body)

    def test_results_wrapper(self):
        assets = normalize_quake_results({"data": [PASSPORT2, PASSPORT2]})
        self.assertEqual(len(assets), 2)


if __name__ == "__main__":
    unittest.main()
