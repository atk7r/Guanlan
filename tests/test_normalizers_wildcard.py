"""泛解析塌缩单测(离线，构造资产，不触网络)。"""

from __future__ import annotations

import unittest

from osint_ai.normalizers.wildcard import _is_synthetic_host, collapse_wildcards, prune_wildcard_noise
from osint_ai.schemas import Asset

TARGET = "lygtc.edu.cn"


def dom(host: str, status=404, title=None, source="dns") -> Asset:
    return Asset(asset=host, asset_type="domain", source=source, raw={},
                 metadata={"status_code": status, "title": title})


NOISE = [
    "_.pass.lygtc.edu.cn",
    "acme-challenge.pass.lygtc.edu.cn",
    "a1.pass.lygtc.edu.cn",
    "b2.pass.lygtc.edu.cn",
    "c3.pass.lygtc.edu.cn",
    "d4.pass.lygtc.edu.cn",
    "e5.pass.lygtc.edu.cn",
    "f6.pass.lygtc.edu.cn",
    "g7.pass.lygtc.edu.cn",
    "bb.ccc.dddd.cas.pass.lygtc.edu.cn",  # 深层嵌套，应被最浅后缀 pass 吸收
]
REAL_CAS = "cas.pass.lygtc.edu.cn"          # 404 但有真实标题 -> 保留(问题5护栏)
REAL_ADMIN = "admin-platform.pass.lygtc.edu.cn"  # 200 -> 保留
WWW = "www.lygtc.edu.cn"                     # target 直接子域，非通配 -> 不受影响


def _scene():
    assets = [dom(h) for h in NOISE]
    assets.append(dom(REAL_CAS, status=404, title="Login - 连云港职业技术学院"))
    assets.append(dom(REAL_ADMIN, status=200, title=None))
    assets.append(dom(WWW, status=200, title="连云港职业技术学院"))
    return assets


def _wild_resolver(hosts):
    return {h: {"a": ["1.1.1.1"], "cname": []} for h in hosts}


def _hosts(assets):
    return {a.asset for a in assets}


class WildcardCollapseTests(unittest.TestCase):
    def test_synthetic_host_detector_is_conservative(self):
        zone = "pass.lygtc.edu.cn"
        self.assertTrue(_is_synthetic_host("abcdef123456.pass.lygtc.edu.cn", zone))
        self.assertTrue(_is_synthetic_host("_.pass.lygtc.edu.cn", zone))
        self.assertTrue(_is_synthetic_host("acme-challenge.pass.lygtc.edu.cn", zone))
        self.assertTrue(_is_synthetic_host("a.b.c.pass.lygtc.edu.cn", zone))
        self.assertTrue(_is_synthetic_host("localhost-test.pass.lygtc.edu.cn", zone))
        self.assertFalse(_is_synthetic_host("cas.pass.lygtc.edu.cn", zone))
        self.assertFalse(_is_synthetic_host("oa.pass.lygtc.edu.cn", zone))
        self.assertFalse(_is_synthetic_host("admin-platform.pass.lygtc.edu.cn", zone))
        self.assertFalse(_is_synthetic_host("data-screen.pass.lygtc.edu.cn", zone))

    def test_pre_probe_prune_only_synthetic_without_meaningful_title(self):
        assets = [
            dom("abcdef123456.pass.lygtc.edu.cn"),
            dom("_.pass.lygtc.edu.cn"),
            dom("acme-challenge.pass.lygtc.edu.cn"),
            dom("a.b.c.pass.lygtc.edu.cn"),
            dom("localhost-test.pass.lygtc.edu.cn"),
            dom("cas.pass.lygtc.edu.cn", title="统一身份认证"),
            dom("data-screen.pass.lygtc.edu.cn"),
        ]

        out, clusters = prune_wildcard_noise(assets, TARGET, min_members=5, resolve_fn=_wild_resolver)

        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]["zone"], "pass.lygtc.edu.cn")
        self.assertEqual(clusters[0]["phase"], "pre_probe")
        self.assertEqual(clusters[0]["count"], 5)
        hosts = _hosts(out)
        self.assertNotIn("abcdef123456.pass.lygtc.edu.cn", hosts)
        self.assertNotIn("_.pass.lygtc.edu.cn", hosts)
        self.assertIn("cas.pass.lygtc.edu.cn", hosts)
        self.assertIn("data-screen.pass.lygtc.edu.cn", hosts)

    def test_pre_probe_without_resolver_noop(self):
        assets = [dom("abcdef123456.pass.lygtc.edu.cn"), dom("_.pass.lygtc.edu.cn")]
        out, clusters = prune_wildcard_noise(assets, TARGET, min_members=1, resolve_fn=None)
        self.assertEqual(clusters, [])
        self.assertEqual(_hosts(out), _hosts(assets))

    def test_pre_and_post_clusters_merge_to_one_representative(self):
        pre_pruned = [{
            "zone": "pass.lygtc.edu.cn",
            "count": 2,
            "members": ["abcdef123456.pass.lygtc.edu.cn", "deadbeef9999.pass.lygtc.edu.cn"],
            "phase": "pre_probe",
        }]

        out, clusters = collapse_wildcards(_scene(), TARGET, min_members=8, resolve_fn=_wild_resolver, pre_pruned=pre_pruned)

        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]["zone"], "pass.lygtc.edu.cn")
        self.assertEqual(clusters[0]["count"], 12)
        self.assertIn("pre_probe", clusters[0]["phases"])
        self.assertIn("post_probe", clusters[0]["phases"])
        representatives = [asset for asset in out if asset.asset == "pass.lygtc.edu.cn" and asset.source == "wildcard"]
        self.assertEqual(len(representatives), 1)
        self.assertEqual(representatives[0].metadata["wildcard_members_count"], 12)

    def test_active_collapse_keeps_real(self):
        out, clusters = collapse_wildcards(_scene(), TARGET, min_members=8, resolve_fn=_wild_resolver)
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]["zone"], "pass.lygtc.edu.cn")
        self.assertEqual(clusters[0]["count"], 10)
        hosts = _hosts(out)
        # 真实服务保留
        self.assertIn(REAL_CAS, hosts)
        self.assertIn(REAL_ADMIN, hosts)
        self.assertIn(WWW, hosts)
        # 噪音被移除
        for n in NOISE:
            self.assertNotIn(n, hosts)
        # 代表资产存在且打泛解析标
        rep = next(a for a in out if a.asset == "pass.lygtc.edu.cn")
        self.assertIn("泛解析", rep.tags)
        self.assertEqual(rep.metadata["wildcard_members_count"], 10)

    def test_collapse_strips_collapsed_domains_from_resolved(self):
        ip = Asset(
            asset="9.9.9.9",
            asset_type="ip",
            source="dns",
            raw={},
            metadata={"resolved_domains": ["_.pass.lygtc.edu.cn", REAL_CAS]},
        )

        out, clusters = collapse_wildcards([*_scene(), ip], TARGET, min_members=8, resolve_fn=_wild_resolver)

        kept_ip = next(asset for asset in out if asset.asset == "9.9.9.9")
        self.assertNotIn("_.pass.lygtc.edu.cn", kept_ip.metadata["resolved_domains"])
        self.assertIn(REAL_CAS, kept_ip.metadata["resolved_domains"])
        self.assertTrue(any("_.pass.lygtc.edu.cn" in cluster["members"] for cluster in clusters))

    def test_passive_collapse_by_ratio(self):
        # 无 resolve_fn，按噪音占比(10/12≈0.83 ≥ 0.8)被动判通配
        out, clusters = collapse_wildcards(_scene(), TARGET, min_members=8, resolve_fn=None)
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]["count"], 10)
        self.assertNotIn("_.pass.lygtc.edu.cn", _hosts(out))
        self.assertIn(REAL_CAS, _hosts(out))

    def test_min_members_gate_no_collapse(self):
        assets = [dom(h) for h in NOISE[:3]]
        assets.append(dom(REAL_CAS, title="Login - 连云港职业技术学院"))
        out, clusters = collapse_wildcards(assets, TARGET, min_members=8, resolve_fn=_wild_resolver)
        self.assertEqual(clusters, [])
        self.assertEqual(_hosts(out), _hosts(assets))

    def test_no_subdomains_noop(self):
        assets = [dom(WWW, status=200, title="官网"), dom(TARGET, status=200, title="官网")]
        out, clusters = collapse_wildcards(assets, TARGET, resolve_fn=_wild_resolver)
        self.assertEqual(clusters, [])
        self.assertEqual(out, assets)

    def test_active_negative_blocks_collapse(self):
        # resolve_fn 明确返回不解析(非通配) -> 即便噪音多也不塌
        out, clusters = collapse_wildcards(_scene(), TARGET, min_members=8,
                                           resolve_fn=lambda hosts: {})
        self.assertEqual(clusters, [])
        self.assertEqual(_hosts(out), _hosts(_scene()))


if __name__ == "__main__":
    unittest.main()
