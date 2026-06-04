"""CDN 源站绕过单测；mock host-bound 探测，不依赖真实二进制。"""

import unittest
from unittest import mock

from osint_ai.collectors import cdn_bypass
from osint_ai.config import Settings
from osint_ai.schemas import Asset


def _alive(url, cdn_type=None, favicon="", title="", status=200):
    return Asset(
        asset=url,
        asset_type="url",
        source="alive_probe",
        raw={},
        confidence=0.9,
        metadata={
            "cdn_type": cdn_type,
            "favicon_hash": favicon,
            "title": title,
            "status_code": status,
        },
    )


def _real_ip(ip, target, historical=None, current=None):
    return Asset(
        asset=ip,
        asset_type="ip",
        source="real_ip",
        raw={},
        confidence=0.6,
        metadata={
            "target": target,
            "historical_ips": historical or [],
            "current_a_records": current or [],
        },
    )


class CdnBypassTest(unittest.TestCase):
    def setUp(self):
        self.settings = Settings.from_env()

    def test_no_cdn_assets_returns_empty(self):
        alive = [_alive("https://a.edu", cdn_type=None, favicon="111")]
        out = cdn_bypass.cdn_bypass(alive, [], self.settings)
        self.assertEqual(out, [])

    def test_favicon_match_yields_origin(self):
        alive = [_alive("https://a.edu", cdn_type="cdn", favicon="111", title="登录")]
        real = [_real_ip("9.9.9.9", "a.edu", historical=["9.9.9.9"], current=["1.1.1.1"])]
        probe = Asset(
            asset="https://9.9.9.9",
            asset_type="url",
            source="alive_probe",
            raw={},
            confidence=0.9,
            metadata={"favicon_hash": "111", "title": "登录", "status_code": 200, "forced_host": "a.edu"},
        )
        with mock.patch.object(cdn_bypass, "httpx_probe_hostbound", return_value=([probe], {})) as hb:
            out = cdn_bypass.cdn_bypass(alive, real, self.settings)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].asset, "9.9.9.9")
        self.assertEqual(out[0].source, "cdn_bypass")
        self.assertEqual(out[0].metadata["match_basis"], "favicon_hash")
        # 只把历史 IP 当候选，当前 A 记录被排除
        self.assertEqual(hb.call_args.args[0], ["https://9.9.9.9"])

    def test_current_a_record_excluded_from_candidates(self):
        alive = [_alive("https://a.edu", cdn_type="waf", favicon="111")]
        real = [_real_ip("1.1.1.1", "a.edu", historical=[], current=["1.1.1.1"])]
        with mock.patch.object(cdn_bypass, "httpx_probe_hostbound", return_value=([], {})) as hb:
            out = cdn_bypass.cdn_bypass(alive, real, self.settings)
        self.assertEqual(out, [])
        hb.assert_not_called()

    def test_no_match_no_origin(self):
        alive = [_alive("https://a.edu", cdn_type="cdn", favicon="111", title="登录")]
        real = [_real_ip("9.9.9.9", "a.edu", historical=["9.9.9.9"])]
        probe = Asset(
            asset="https://9.9.9.9",
            asset_type="url",
            source="alive_probe",
            raw={},
            confidence=0.9,
            metadata={"favicon_hash": "222", "title": "其它", "status_code": 403},
        )
        with mock.patch.object(cdn_bypass, "httpx_probe_hostbound", return_value=([probe], {})):
            out = cdn_bypass.cdn_bypass(alive, real, self.settings)
        self.assertEqual(out, [])

    def test_title_status_match(self):
        alive = [_alive("https://a.edu", cdn_type="cdn", favicon="", title="统一身份认证", status=200)]
        real = [_real_ip("9.9.9.9", "a.edu", historical=["9.9.9.9"])]
        probe = Asset(
            asset="https://9.9.9.9",
            asset_type="url",
            source="alive_probe",
            raw={},
            confidence=0.9,
            metadata={"favicon_hash": "", "title": "统一身份认证", "status_code": 200},
        )
        with mock.patch.object(cdn_bypass, "httpx_probe_hostbound", return_value=([probe], {})):
            out = cdn_bypass.cdn_bypass(alive, real, self.settings)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].metadata["match_basis"], "title+status")
        self.assertEqual(out[0].confidence, 0.7)


if __name__ == "__main__":
    unittest.main()
