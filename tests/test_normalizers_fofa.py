"""FOFA normalizer 单测；fixture 取自 jssvc.edu.cn 真实 aTrust 反代行。"""

import unittest

from osint_ai.normalizers.fofa import normalize_fofa, normalize_fofa_results


# 真实样例 fields 顺序：host, ip, port, title, server, protocol
ATRUST_FIELDS = ["host", "ip", "port", "title", "server", "protocol"]
ATRUST_ROW = [
    "https://djphjvipcard-cnki-net.vpnstaff.jssvc.edu.cn",
    "121.236.219.34", "443", "aTrust", "Sangine", "https",
]


class FofaNormalizerTest(unittest.TestCase):
    def setUp(self):
        self.asset = normalize_fofa(ATRUST_ROW, ATRUST_FIELDS)
        self.m = self.asset.metadata

    def test_identity(self):
        self.assertEqual(self.asset.asset, "https://djphjvipcard-cnki-net.vpnstaff.jssvc.edu.cn")
        self.assertEqual(self.asset.asset_type, "url")
        self.assertEqual(self.m["canonical_key"], "djphjvipcard-cnki-net.vpnstaff.jssvc.edu.cn")
        self.assertIsNone(self.m.get("port"))  # 443 归一
        self.assertEqual(self.m["ip"], "121.236.219.34")

    def test_fields(self):
        self.assertEqual(self.m["title"], "aTrust")
        self.assertEqual(self.m["server"], "Sangine")  # 深信服 aTrust 网关标志
        self.assertEqual(self.m["protocol"], "https")
        self.assertEqual(self.asset.source, "fofa")

    def test_sources_raw_has_named_fields(self):
        raw = self.asset.raw["sources_raw"]["fofa"][0]
        self.assertEqual(raw["title"], "aTrust")
        self.assertEqual(raw["server"], "Sangine")

    def test_full_fields_row(self):
        fields = ["host", "ip", "port", "protocol", "title", "server",
                  "product", "product_category", "icp", "as_organization", "cname", "icon_hash"]
        row = ["www.jssvc.edu.cn", "1.2.3.4", "443", "https", "主页", "nginx",
               "Nginx", "Web服务器", "苏ICP备06022957号", "China Telecom", "x.cdn.com", "116323821"]
        asset = normalize_fofa(row, fields)
        m = asset.metadata
        self.assertEqual(asset.asset_type, "domain")
        self.assertEqual(m["products"], ["nginx"])  # 小写归一
        self.assertEqual(m["product_catalogs"], ["Web服务器"])
        self.assertEqual(m["icp"], "苏ICP备06022957号")
        self.assertEqual(m["owner_unit"], "China Telecom")
        self.assertEqual(m["cname"], ["x.cdn.com"])
        self.assertEqual(m["favicon_hash"], ["116323821"])

    def test_results_wrapper(self):
        data = {"results": [ATRUST_ROW, ATRUST_ROW]}
        assets = normalize_fofa_results(data, ATRUST_FIELDS)
        self.assertEqual(len(assets), 2)


if __name__ == "__main__":
    unittest.main()
