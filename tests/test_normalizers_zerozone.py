"""0.zone normalizer 单测；fixture 取自 jssvc.edu.cn 真实 www IP 记录。"""

import unittest

from osint_ai.normalizers.zerozone import normalize_zerozone, normalize_zerozone_results


WWW_443 = {
    "_id": "219.219.169.172:443",
    "ip": "219.219.169.172", "ip_addr": "219.219.169.172", "port": "443",
    "url": "https://219.219.169.172", "service": "https", "protocol": "TCP",
    "title": "苏州职业技术大学", "status_code": "200",
    "server_name": "https",  # ⚠ 协议，不是中间件
    "component": "unknown", "cms": "unknown", "app_name": "", "framework_name": "",
    "os": "unknown",
    "company": "", "beian": "苏ICP备06022957号-1",
    "operator": "教育网", "country": "中国", "province": "江苏", "city": "苏州",
    "asn": "", "asn_org": "", "cname": "", "ssl_hostname": "*.jssvc.edu.cn", "is_cdn": 0,
    "icon_md5_base64": [{"md5": "a8dc0ba9e363f0f61ae923c9f4236cc0", "base64": "..."}],
    "banner": "HTTP/1.1 405 Not Allowed\r\nServer:      \r\nContent-Type: text/html\r\n",
    "html_banner": "H" * 5000,
    "ssl_info": {"subject_org": "苏州市职业大学（苏州开放大学）", "subject_cn": "*.jssvc.edu.cn",
                 "detail": "X509v3 Subject Alternative Name:\n  DNS:*.jssvc.edu.cn, DNS:jssvc.edu.cn\n"},
    "timestamp": "2026-05-08 20:31:34",
}


class ZerozoneNormalizerTest(unittest.TestCase):
    def setUp(self):
        self.asset = normalize_zerozone(WWW_443)
        self.m = self.asset.metadata

    def test_identity_ip_type(self):
        self.assertEqual(self.asset.asset_type, "ip")
        self.assertEqual(self.m["canonical_key"], "219.219.169.172")  # 443 归一
        self.assertEqual(self.asset.asset, "https://219.219.169.172")

    def test_server_from_banner_not_server_name(self):
        # banner 的 Server 头为空 -> server 解析为 None（不会误用 server_name=https）
        self.assertIsNone(self.m.get("server"))

    def test_server_name_trap_avoided_with_real_value(self):
        rec = dict(WWW_443, banner="HTTP/1.1 200 OK\r\nServer: nginx\r\n")
        asset = normalize_zerozone(rec)
        self.assertEqual(asset.metadata["server"], "nginx")

    def test_products_filter_unknown(self):
        # component/cms 都是 unknown -> 过滤；空列表被 compact 去掉，键不存在
        self.assertEqual(self.m.get("products", []), [])

    def test_ownership_falls_back_to_ssl_subject_org(self):
        self.assertEqual(self.m["owner_unit"], "苏州市职业大学（苏州开放大学）")
        self.assertEqual(self.m["icp"], "苏ICP备06022957号-1")

    def test_cert_sans_and_favicon_and_cdn(self):
        self.assertEqual(self.m["cert_sans"], ["*.jssvc.edu.cn", "jssvc.edu.cn"])
        self.assertEqual(self.m["favicon_hash"], ["a8dc0ba9e363f0f61ae923c9f4236cc0"])
        self.assertEqual(self.m["is_cdn"], 0)

    def test_html_banner_truncated(self):
        raw = self.asset.raw["sources_raw"]["zerozone"][0]
        self.assertIn("truncated", raw["html_banner"])

    def test_results_wrapper(self):
        assets = normalize_zerozone_results({"data": [WWW_443, WWW_443]})
        self.assertEqual(len(assets), 2)


if __name__ == "__main__":
    unittest.main()
