"""cdncheck 封装单测：mock 子进程，覆盖命中/降级/坏 JSON。"""

import unittest
from unittest.mock import MagicMock, patch

from osint_ai.collectors import cdncheck


class ClassifyCdnTests(unittest.TestCase):
    @patch("osint_ai.collectors.cdncheck.cdncheck_available", return_value=True)
    @patch("osint_ai.collectors.cdncheck.subprocess.run")
    def test_cdn_hit(self, mock_run, _avail):
        mock_run.return_value = MagicMock(stdout='{"ip":"1.1.1.1","cdn":true,"cdn_name":"google"}\n')
        out = cdncheck.classify_cdn(["1.1.1.1"])
        self.assertIsNotNone(out)
        self.assertTrue(out["1.1.1.1"]["cdn"])
        self.assertTrue(out["1.1.1.1"]["edge"])
        self.assertEqual(out["1.1.1.1"]["provider"], "google")

    @patch("osint_ai.collectors.cdncheck.cdncheck_available", return_value=True)
    @patch("osint_ai.collectors.cdncheck.subprocess.run")
    def test_waf_counts_as_edge(self, mock_run, _avail):
        # cdncheck 把 cloudflare 归 waf（非 cdn）；edge 须聚合 cdn/waf/cloud，否则漏判最常见边缘。
        mock_run.return_value = MagicMock(stdout='{"ip":"173.245.48.1","waf":true,"waf_name":"cloudflare"}\n')
        out = cdncheck.classify_cdn(["173.245.48.1"])
        self.assertFalse(out["173.245.48.1"]["cdn"])
        self.assertTrue(out["173.245.48.1"]["edge"])
        self.assertEqual(out["173.245.48.1"]["provider"], "cloudflare")

    @patch("osint_ai.collectors.cdncheck.cdncheck_available", return_value=False)
    def test_missing_binary_returns_none(self, _avail):
        # 缺失返回 None（区别于空 dict），调用方据此回退手写表。
        self.assertIsNone(cdncheck.classify_cdn(["1.1.1.1"]))

    @patch("osint_ai.collectors.cdncheck.cdncheck_available", return_value=True)
    @patch("osint_ai.collectors.cdncheck.subprocess.run")
    def test_bad_json_skipped(self, mock_run, _avail):
        mock_run.return_value = MagicMock(stdout='garbage\n{"ip":"2.2.2.2","cdn":false}\n')
        out = cdncheck.classify_cdn(["2.2.2.2"])
        self.assertFalse(out["2.2.2.2"]["cdn"])

    def test_empty_input_returns_empty(self):
        self.assertEqual(cdncheck.classify_cdn([]), {})


if __name__ == "__main__":
    unittest.main()
