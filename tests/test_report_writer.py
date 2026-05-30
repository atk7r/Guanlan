"""Tests for the confidence-tiered markdown report writer.

Locks the layering contract (confirmed / pending / low) and the high-value
gate: only alive_probe-confirmed assets feed the high-value section; single
-source keyword hits must stay in pending and never enter confirmed.
"""

from __future__ import annotations

import unittest

from osint_ai.ai import report_writer as rw
from osint_ai.schemas import Asset


def _asset(**kw) -> Asset:
    base = dict(asset="https://x.edu.cn", asset_type="url", source="fofa", tags=[], metadata={}, raw={})
    base.update(kw)
    return Asset.from_dict(base)


def _confirmed_sso() -> Asset:
    return _asset(
        asset="https://sso.x.edu.cn",
        tags=["SSO"],
        metadata={"status_code": 200, "title": "统一身份认证"},
        raw={"merged_sources": [{"source": "alive_probe"}]},
    )


class AssetLayerTests(unittest.TestCase):
    def test_alive_probe_200_meaningful_title_is_confirmed(self) -> None:
        self.assertEqual(rw._asset_layer(_confirmed_sso()), "confirmed")

    def test_single_source_no_probe_is_pending(self) -> None:
        self.assertEqual(rw._asset_layer(_asset(metadata={"status_code": 200, "title": "门户"})), "pending")

    def test_san_mismatch_is_low(self) -> None:
        self.assertEqual(rw._asset_layer(_asset(metadata={"status_code": 200, "title": "ok"}, tls_error="san_mismatch")), "low")

    def test_404_without_waf_is_low(self) -> None:
        self.assertEqual(rw._asset_layer(_asset(metadata={"status_code": 404, "title": "x"})), "low")

    def test_waf_403_is_pending_not_low(self) -> None:
        self.assertEqual(rw._asset_layer(_asset(tags=["WAF"], metadata={"status_code": 403, "title": "blocked"})), "pending")

    def test_probe_200_but_junk_title_not_confirmed(self) -> None:
        a = _asset(metadata={"status_code": 200, "title": "404 Not Found"},
                   raw={"merged_sources": [{"source": "alive_probe"}]})
        self.assertNotEqual(rw._asset_layer(a), "confirmed")


class HelperTests(unittest.TestCase):
    def test_meaningful_title_rejects_error_pages(self) -> None:
        self.assertFalse(rw._meaningful_title("403 Forbidden"))
        self.assertFalse(rw._meaningful_title(""))
        self.assertTrue(rw._meaningful_title("统一身份认证"))

    def test_is_high_value(self) -> None:
        self.assertTrue(rw._is_high_value(_confirmed_sso()))
        plain = _asset(asset="https://www.x.edu.cn", metadata={"title": "首页"})
        self.assertFalse(rw._is_high_value(plain))


class LayerAssetsTests(unittest.TestCase):
    def test_membership_and_high_value_gate(self) -> None:
        confirmed = _confirmed_sso()
        # single-source SSO keyword hit, NOT probe-confirmed -> must stay pending
        pending_sso = _asset(asset="https://sso2.x.edu.cn", tags=["SSO"],
                             metadata={"status_code": 200, "title": "登录"})
        low = _asset(metadata={"status_code": 404, "title": "x"})
        layers = rw._layer_assets([confirmed, pending_sso, low])

        self.assertEqual([a.asset for a in layers["confirmed"]], ["https://sso.x.edu.cn"])
        self.assertIn("https://sso2.x.edu.cn", [a.asset for a in layers["pending"]])
        self.assertEqual(len(layers["low"]), 1)
        # high-value section is built only from the confirmed layer
        self.assertNotIn("https://sso2.x.edu.cn", [a.asset for a in layers["confirmed"]])


if __name__ == "__main__":
    unittest.main()
