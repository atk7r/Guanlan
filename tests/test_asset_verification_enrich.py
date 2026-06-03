"""alive_probe 证据回填到原始资产的测试。"""

from __future__ import annotations

import unittest

from agents.collect_agent.asset_verification import _enrich_origins_with_probes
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
