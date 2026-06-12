"""Tests for VPN/zero-trust gateway tunnel folding (vpn_fold.py).

Covers:
- same-suffix + same-gateway-IP tunnels get folded
- gateway IP asset gets tagged with tunnel count
- IP-divergent subdomains are preserved (conservative)
- below-threshold suffixes are not folded
- non-vpn subdomains are untouched
"""

from __future__ import annotations

import unittest

from osint_ai.normalizers.vpn_fold import fold_vpn_tunnels, _vpn_suffix
from osint_ai.schemas import Asset


def _tunnel(host: str, ip: str, status: int = 302) -> Asset:
    return Asset(
        asset=host,
        asset_type="domain",
        source="dns",
        metadata={"host": host, "canonical_key": host, "real_ips": [ip], "status_code": status},
    )


def _gateway_ip(ip: str, domains: list[str]) -> Asset:
    return Asset(
        asset=ip,
        asset_type="ip",
        source="real_ip",
        tags=["疑似真实 IP"],
        metadata={"target": ip, "title": "成理VPN", "resolved_domains": list(domains)},
    )


class VpnSuffixTests(unittest.TestCase):
    def test_extracts_vpn_suffix(self) -> None:
        self.assertEqual(_vpn_suffix("login-cnki-net.vpn.x.edu.cn", "x.edu.cn"), "vpn.x.edu.cn")

    def test_apex_is_not_tunnel(self) -> None:
        self.assertIsNone(_vpn_suffix("vpn.x.edu.cn", "x.edu.cn"))

    def test_non_vpn_subdomain_returns_none(self) -> None:
        self.assertIsNone(_vpn_suffix("mail.x.edu.cn", "x.edu.cn"))

    def test_webvpn_label(self) -> None:
        self.assertEqual(_vpn_suffix("a.webvpn.x.edu.cn", "x.edu.cn"), "webvpn.x.edu.cn")


class VpnFoldTests(unittest.TestCase):
    def _vpn_assets(self, n: int, ip: str = "1.1.1.1", root: str = "x.edu.cn"):
        return [_tunnel(f"ext{i}-com-s.vpn.{root}", ip) for i in range(n)]

    def test_folds_same_ip_tunnels(self) -> None:
        gw_ip = "1.1.1.1"
        assets = self._vpn_assets(8, ip=gw_ip) + [_gateway_ip(gw_ip, [f"ext{i}-com-s.vpn.x.edu.cn" for i in range(8)])]
        kept, clusters = fold_vpn_tunnels(assets, "x.edu.cn")
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]["gateway_ip"], gw_ip)
        self.assertEqual(clusters[0]["tunnel_count"], 8)
        # 隧道子域全部移出
        remaining = [a.asset for a in kept if ".vpn.x.edu.cn" in a.asset]
        self.assertEqual(remaining, [])

    def test_gateway_ip_tagged(self) -> None:
        gw_ip = "1.1.1.1"
        assets = self._vpn_assets(8, ip=gw_ip) + [_gateway_ip(gw_ip, [])]
        kept, _ = fold_vpn_tunnels(assets, "x.edu.cn")
        gw = next(a for a in kept if a.asset == gw_ip)
        self.assertIn("VPN网关", gw.tags)
        self.assertTrue(gw.metadata.get("vpn_gateway"))
        self.assertEqual(gw.metadata.get("vpn_tunnel_count"), 8)

    def test_ip_divergent_subdomain_preserved(self) -> None:
        # 7 个解析到网关 IP + 1 个解析到别的 IP，后者必须保留
        gw_ip = "1.1.1.1"
        assets = self._vpn_assets(7, ip=gw_ip) + [_tunnel("odd.vpn.x.edu.cn", "9.9.9.9")]
        kept, clusters = fold_vpn_tunnels(assets, "x.edu.cn")
        kept_hosts = {a.asset for a in kept}
        self.assertIn("odd.vpn.x.edu.cn", kept_hosts)
        self.assertEqual(clusters[0]["tunnel_count"], 7)

    def test_unresolved_tunnels_folded_and_ratio_not_diluted(self) -> None:
        # 翻页后大量 *.vpn 隧道子域未解析到 IP(None)：ratio 只在已解析成员内算，
        # 未解析的隧道噪音也一并折叠（保留异 IP 的真实资产）。
        gw_ip = "1.1.1.1"
        resolved = self._vpn_assets(7, ip=gw_ip)                                  # 7 解析到网关
        unresolved = [Asset(asset=f"noip{i}.vpn.x.edu.cn", asset_type="domain", source="dns",
                            metadata={"host": f"noip{i}.vpn.x.edu.cn"}) for i in range(10)]  # 10 未解析
        divergent = [_tunnel("real.vpn.x.edu.cn", "9.9.9.9")]                     # 1 异 IP 真实资产
        kept, clusters = fold_vpn_tunnels(resolved + unresolved + divergent, "x.edu.cn")
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]["ip_ratio"], 0.875)                         # 7/8 已解析(含异IP)，不被 10 个 None 稀释
        self.assertEqual(clusters[0]["tunnel_count"], 17)                         # 7 网关 + 10 未解析
        kept_hosts = {a.asset for a in kept}
        self.assertIn("real.vpn.x.edu.cn", kept_hosts)                           # 异 IP 真实资产保留
        self.assertNotIn("noip0.vpn.x.edu.cn", kept_hosts)                       # 未解析隧道噪音折叠

    def test_below_threshold_not_folded(self) -> None:
        # 只有 3 个隧道，低于 min_tunnels=6，不折叠
        assets = self._vpn_assets(3, ip="1.1.1.1")
        kept, clusters = fold_vpn_tunnels(assets, "x.edu.cn")
        self.assertEqual(clusters, [])
        self.assertEqual(len(kept), 3)

    def test_non_vpn_assets_untouched(self) -> None:
        assets = [_tunnel(f"dept{i}.x.edu.cn", f"2.2.2.{i}") for i in range(8)]
        kept, clusters = fold_vpn_tunnels(assets, "x.edu.cn")
        self.assertEqual(clusters, [])
        self.assertEqual(len(kept), 8)

    def test_gateway_representative_when_ip_missing(self) -> None:
        # 网关 IP 资产不在采集结果里时，补一个后缀代表
        assets = self._vpn_assets(8, ip="1.1.1.1")
        kept, clusters = fold_vpn_tunnels(assets, "x.edu.cn")
        reps = [a for a in kept if a.source == "vpn_fold"]
        self.assertEqual(len(reps), 1)
        self.assertEqual(reps[0].asset, "vpn.x.edu.cn")
        self.assertIn("VPN网关", reps[0].tags)

    def test_resolved_domains_stripped(self) -> None:
        gw_ip = "1.1.1.1"
        tunnels = [f"ext{i}-com-s.vpn.x.edu.cn" for i in range(8)]
        assets = self._vpn_assets(8, ip=gw_ip) + [_gateway_ip(gw_ip, tunnels + ["real.x.edu.cn"])]
        kept, _ = fold_vpn_tunnels(assets, "x.edu.cn")
        gw = next(a for a in kept if a.asset == gw_ip)
        # 折叠隧道从 resolved_domains 移除，真实域名保留
        self.assertEqual(gw.metadata.get("resolved_domains"), ["real.x.edu.cn"])


if __name__ == "__main__":
    unittest.main()
