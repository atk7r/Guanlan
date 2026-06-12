"""real_ip verifier tests without network access."""

from __future__ import annotations

import unittest

from osint_ai.collectors.real_ip import analyze_real_ip
from osint_ai.schemas import Asset, source_confidence_for


def _dns_domain_asset(a_records: list[str], cnames: list[str] | None = None) -> Asset:
    return Asset(
        asset="example.edu",
        asset_type="domain",
        source="dns",
        raw={},
        metadata={
            "a_records": a_records,
            "cname_records": cnames or [],
        },
    )


class RealIpTests(unittest.TestCase):
    def test_source_confidence_is_neutral(self) -> None:
        # 已取消按来源主观加权：所有来源返回中性 0.5
        self.assertEqual(source_confidence_for("dns"), 0.5)
        self.assertEqual(source_confidence_for("real_ip"), 0.5)

    def test_current_a_records_emit_candidate_assets(self) -> None:
        assets = analyze_real_ip(
            "example.edu",
            precomputed_dns=[_dns_domain_asset(["1.2.3.4"])],
            timeout=1.0,
        )

        self.assertEqual([asset.asset for asset in assets], ["1.2.3.4"])
        self.assertEqual(assets[0].source, "real_ip")
        self.assertEqual(assets[0].tags, ["疑似真实 IP"])
        self.assertEqual(assets[0].confidence, 0.78)
        self.assertEqual(assets[0].metadata["current_a_records"], ["1.2.3.4"])
        self.assertNotIn("cert_sans", assets[0].metadata)
        self.assertNotIn("mx_records", assets[0].metadata)

    def test_cdn_signal_marks_assets_as_weak_cdn_candidates(self) -> None:
        assets = analyze_real_ip(
            "example.edu",
            precomputed_dns=[_dns_domain_asset(["203.0.113.10"], ["edge.cloudflare.net"])],
            timeout=1.0,
        )

        self.assertEqual([asset.asset for asset in assets], ["203.0.113.10"])
        self.assertEqual(assets[0].tags, ["CDN"])
        self.assertEqual(assets[0].confidence, 0.55)
        self.assertTrue(assets[0].metadata["probable_cdn"])
        self.assertEqual(assets[0].metadata["real_ip_signal"], "weak")


if __name__ == "__main__":
    unittest.main()
