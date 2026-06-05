"""同源关联聚类单测；fixture 取自 jssvc.edu.cn 真实簇形态。"""

import unittest

from osint_ai.normalizers.cluster import cluster_assets, etld1
from osint_ai.schemas import Asset


def NA(ck, cname=None, fav=None, ip=None, products=None, proto=None):
    return Asset(asset=ck, asset_type="url", source="quake", raw={}, metadata={
        "canonical_key": ck, "cname": cname or [], "favicon_hash": fav or [],
        "ip": ip, "products": products or [], "protocol": proto,
    })


def cluster_with(clusters, member):
    return next(c for c in clusters if member in c["members"])


class Etld1Test(unittest.TestCase):
    def test_etld1(self):
        self.assertEqual(etld1("dz.chaoxing.com"), "chaoxing.com")
        self.assertEqual(etld1("a005v6.cache.dbappwaf.cn"), "dbappwaf.cn")
        self.assertEqual(etld1("passport2.jssvc.edu.cn"), "jssvc.edu.cn")  # 多级后缀 edu.cn
        self.assertEqual(etld1("passport2.aichaoxing.com"), "aichaoxing.com")


class ClusterTest(unittest.TestCase):
    def setUp(self):
        self.assets = [
            NA("passport2.jssvc.edu.cn",
               cname=["dzpassport.chaoxing.com", "passport2.aichaoxing.com"], fav=["e31ca"]),
            NA("px-passport2.jssvc.edu.cn", cname=["passport2.aichaoxing.com"], fav=["e31ca"]),
            NA("px-imooc.jssvc.edu.cn", cname=["passport2.aichaoxing.com"]),
            NA("dafw.jssvc.edu.cn",
               cname=["a005v6.cache.dbappwaf.cn", "jssvc.cache.saaswaf.com"]),
            NA("wxt.jssvc.edu.cn", cname=["a005v6.cache.saaswaf.com"]),
            NA("xxgk.jssvc.edu.cn", cname=["a005v6.cache.dbappwaf.cn"]),
            NA("mail.jssvc.edu.cn", ip="219.219.169.10", proto="smtp"),
            NA("pop3.jssvc.edu.cn", ip="219.219.169.11", proto="pop3"),
            NA("smtp.jssvc.edu.cn", ip="219.219.169.12", proto="smtp"),
            NA("www.jssvc.edu.cn", ip="61.132.123.5"),
        ]
        self.clusters = cluster_assets(self.assets, "jssvc.edu.cn")

    def test_chaoxing_third_party_cluster(self):
        c = cluster_with(self.clusters, "passport2.jssvc.edu.cn")
        self.assertEqual(c["cluster_type"], "third_party_hosted")
        self.assertEqual(c["provider"], "aichaoxing.com")  # 最常见外部注册域
        self.assertIn("px-passport2.jssvc.edu.cn", c["members"])  # favicon 关联
        self.assertIn("px-imooc.jssvc.edu.cn", c["members"])      # cname 关联

    def test_anheng_waf_cluster(self):
        c = cluster_with(self.clusters, "dafw.jssvc.edu.cn")
        self.assertEqual(c["cluster_type"], "third_party_hosted")
        self.assertIn(c["provider"], {"dbappwaf.cn", "saaswaf.com"})
        self.assertEqual(c["size"], 3)  # dafw/wxt/xxgk 经 dbappwaf + saaswaf 串成一簇

    def test_mail_self_hosted_cluster(self):
        c = cluster_with(self.clusters, "mail.jssvc.edu.cn")
        self.assertEqual(c["cluster_type"], "self_hosted")  # 无外部 cname
        self.assertEqual(c["evidence"]["cseg"], ["219.219.169.0/24"])
        self.assertIn("smtp", c["protocols"])
        self.assertEqual(c["size"], 3)

    def test_self_hosted_singleton(self):
        c = cluster_with(self.clusters, "www.jssvc.edu.cn")
        self.assertEqual(c["cluster_type"], "self_hosted")
        self.assertEqual(c["size"], 1)

    def test_sorted_by_size_desc(self):
        sizes = [c["size"] for c in self.clusters]
        self.assertEqual(sizes, sorted(sizes, reverse=True))

    def test_empty(self):
        self.assertEqual(cluster_assets([], "x.edu"), [])


if __name__ == "__main__":
    unittest.main()
