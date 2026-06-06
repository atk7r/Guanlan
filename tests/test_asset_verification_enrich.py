"""alive_probe 证据回填到原始资产的测试。"""

from __future__ import annotations

import unittest

from agents.collect_agent.asset_verification import _enrich_origins_with_probes, _link_domain_ips
from osint_ai.ai.report_writer import _asset_layer
from osint_ai.schemas import Asset


def _origin(asset: str = "http://h:9090", *, asset_type: str = "url", tags: list[str] | None = None) -> Asset:
    return Asset(
        asset=asset,
        asset_type=asset_type,
        source="quake",
        raw={},
        tags=tags or ["待验证"],
        metadata={},
    )


def _probe(origin: str, asset: str, *, status: int = 200, title: str = "登录页") -> Asset:
    return Asset(
        asset=asset,
        asset_type="url",
        source="alive_probe",
        raw={},
        confidence=0.9,
        metadata={
            "probe_origin": origin,
            "status_code": status,
            "title": title,
            "server": "nginx",
            "final_url": asset,
            "redirect_chain": [origin, asset] if origin != asset else [],
            "content_type": "text/html",
            "tls": {"https": asset.startswith("https://")},
        },
    )


class AssetVerificationEnrichTests(unittest.TestCase):
    def test_link_domain_ips_builds_bidirectional_references(self) -> None:
        domain = Asset(
            asset="A.Example.EDU.",
            asset_type="domain",
            source="dns",
            metadata={"a_records": ["1.1.1.1", "2.2.2.2"]},
        )
        real_ip = Asset(
            asset="3.3.3.3",
            asset_type="ip",
            source="real_ip",
            metadata={"target": "a.example.edu"},
        )
        bypass_ip = Asset(
            asset="4.4.4.4",
            asset_type="ip",
            source="cdn_bypass",
            metadata={"domain": "a.example.edu."},
        )

        _link_domain_ips([domain, real_ip, bypass_ip])

        self.assertEqual(domain.metadata["real_ips"], ["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"])
        self.assertEqual(real_ip.metadata["resolved_domains"], ["a.example.edu"])
        self.assertEqual(bypass_ip.metadata["resolved_domains"], ["a.example.edu"])

    def test_link_domain_ips_preserves_shared_ip_many_to_many(self) -> None:
        first = Asset(asset="a.example.edu", asset_type="domain", source="dns", metadata={"a_records": ["1.1.1.1"]})
        second = Asset(asset="b.example.edu", asset_type="domain", source="dns", metadata={"a_records": ["1.1.1.1"]})
        shared = Asset(asset="1.1.1.1", asset_type="ip", source="real_ip", metadata={"target": "c.example.edu"})

        _link_domain_ips([first, second, shared])

        self.assertEqual(first.metadata["real_ips"], ["1.1.1.1"])
        self.assertEqual(second.metadata["real_ips"], ["1.1.1.1"])
        self.assertEqual(shared.metadata["resolved_domains"], ["a.example.edu", "b.example.edu", "c.example.edu"])

    def test_link_domain_ips_skips_self_ip_target(self) -> None:
        # IP 型输入的 real_ip target 是 IP 自身：不得形成自引用 resolved_domains
        ip = Asset(asset="218.92.23.107", asset_type="ip", source="real_ip",
                   metadata={"target": "218.92.23.107"})
        _link_domain_ips([ip])
        self.assertNotIn("resolved_domains", ip.metadata)

    def test_same_host_redirect_backfills_origin_and_consumes_probe(self) -> None:
        origin = _origin("http://h:9090")
        probe = _probe("http://h:9090", "http://h:9090/login.jsp", title="统一登录")

        consumed = _enrich_origins_with_probes([origin], [probe])

        self.assertIn(id(probe), consumed)
        self.assertEqual(origin.metadata["status_code"], 200)
        self.assertEqual(origin.metadata["title"], "统一登录")
        self.assertEqual(origin.metadata["final_url"], "http://h:9090/login.jsp")
        self.assertNotIn("待验证", origin.tags)
        self.assertTrue(any(item.get("source") == "alive_probe" for item in origin.raw["merged_sources"]))

    def test_cross_host_redirect_backfills_but_keeps_probe(self) -> None:
        origin = _origin("http://h:9090")
        probe = _probe("http://h:9090", "http://other-host/")

        consumed = _enrich_origins_with_probes([origin], [probe])

        self.assertNotIn(id(probe), consumed)
        self.assertEqual(origin.metadata["status_code"], 200)
        self.assertTrue(any(item.get("source") == "alive_probe" for item in origin.raw["merged_sources"]))

    def test_bare_domain_chooses_best_https_probe(self) -> None:
        origin = _origin("h", asset_type="domain")
        http_probe = _probe("http://h", "http://h", title="")
        https_probe = _probe("https://h", "https://h", title="门户")

        consumed = _enrich_origins_with_probes([origin], [http_probe, https_probe])

        self.assertIn(id(http_probe), consumed)
        self.assertIn(id(https_probe), consumed)
        self.assertEqual(origin.metadata["final_url"], "https://h")
        self.assertEqual(origin.metadata["title"], "门户")

    def test_backfilled_origin_is_confirmed_by_report_layer(self) -> None:
        origin = _origin("http://h:9090")
        probe = _probe("http://h:9090", "http://h:9090/login.jsp", title="统一登录")

        _enrich_origins_with_probes([origin], [probe])

        self.assertEqual(_asset_layer(origin), "confirmed")

    def test_error_page_title_keeps_pending_tag(self) -> None:
        # 探测 200 但页面是网关错误页：不算有意义标题，不得摘掉“待验证”标签（与可达性口径一致）
        origin = _origin("http://h:9090")
        probe = _probe("http://h:9090", "http://h:9090", status=200, title="502 Bad Gateway")

        _enrich_origins_with_probes([origin], [probe])

        self.assertIn("待验证", origin.tags)
        self.assertNotEqual(_asset_layer(origin), "confirmed")

    def test_no_probe_results_is_noop(self) -> None:
        origin = _origin("http://h:9090")
        original_metadata = dict(origin.metadata)
        original_raw = dict(origin.raw)
        original_tags = list(origin.tags)

        consumed = _enrich_origins_with_probes([origin], [])

        self.assertEqual(consumed, set())
        self.assertEqual(origin.metadata, original_metadata)
        self.assertEqual(origin.raw, original_raw)
        self.assertEqual(origin.tags, original_tags)


if __name__ == "__main__":
    unittest.main()
