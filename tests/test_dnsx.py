"""dnsx 封装与 dns_lookup_batch 单测：mock 子进程，覆盖解析/降级/合并。"""

import unittest
from unittest.mock import MagicMock, patch

from osint_ai.collectors import dns, dnsx


class ResolveDnsTests(unittest.TestCase):
    @patch("osint_ai.collectors.dnsx.dnsx_available", return_value=True)
    @patch("osint_ai.collectors.dnsx.subprocess.run")
    def test_resolve_a_cname(self, mock_run, _avail):
        mock_run.return_value = MagicMock(stdout='{"host":"a.edu","a":["1.2.3.4"],"cname":["x.cdn.com"]}\n')
        out = dnsx.resolve_dns(["a.edu"])
        self.assertIsNotNone(out)
        self.assertEqual(out["a.edu"]["a"], ["1.2.3.4"])
        self.assertEqual(out["a.edu"]["cname"], ["x.cdn.com"])

    @patch("osint_ai.collectors.dnsx.dnsx_available", return_value=False)
    def test_missing_binary_returns_none(self, _avail):
        # 缺失返回 None（区别于空 dict），调用方据此回退 socket。
        self.assertIsNone(dnsx.resolve_dns(["a.edu"]))

    @patch("osint_ai.collectors.dnsx.dnsx_available", return_value=True)
    @patch("osint_ai.collectors.dnsx.subprocess.run")
    def test_bad_json_skipped(self, mock_run, _avail):
        mock_run.return_value = MagicMock(stdout='garbage\n{"host":"b.edu","a":["5.6.7.8"]}\n')
        out = dnsx.resolve_dns(["b.edu"])
        self.assertEqual(out["b.edu"]["a"], ["5.6.7.8"])

    @patch("osint_ai.collectors.dnsx.dnsx_available", return_value=True)
    @patch("osint_ai.collectors.dnsx.subprocess.run")
    def test_multi_line_merge(self, mock_run, _avail):
        # 同 host 多行（不同记录类型）合并 A 与 CNAME。
        mock_run.return_value = MagicMock(
            stdout='{"host":"c.edu","a":["1.1.1.1"]}\n{"host":"c.edu","cname":["y.com"]}\n'
        )
        out = dnsx.resolve_dns(["c.edu"])
        self.assertEqual(out["c.edu"]["a"], ["1.1.1.1"])
        self.assertEqual(out["c.edu"]["cname"], ["y.com"])

    def test_empty_input_returns_empty(self):
        self.assertEqual(dnsx.resolve_dns([]), {})


class DnsLookupBatchTests(unittest.TestCase):
    @patch("osint_ai.collectors.dns.resolve_dns", return_value=None)
    def test_fallback_to_socket_when_dnsx_missing(self, _resolve):
        # dnsx 不可用 → 并发 socket 回退（mock dns_lookup 避免真实网络）。
        with patch("osint_ai.collectors.dns.dns_lookup", return_value=[]) as mock_lookup:
            out = dns.dns_lookup_batch(["a.edu", "b.edu"], timeout=1)
        self.assertEqual(set(out.keys()), {"a.edu", "b.edu"})
        self.assertEqual(mock_lookup.call_count, 2)

    @patch("osint_ai.collectors.dns.resolve_dns")
    def test_uses_dnsx_when_available(self, mock_resolve):
        mock_resolve.return_value = {"a.edu": {"a": ["1.2.3.4"], "cname": ["cdn.com"]}}
        out = dns.dns_lookup_batch(["a.edu"], timeout=1)
        domain = next(asset for asset in out["a.edu"] if asset.asset_type == "domain")
        self.assertEqual(domain.metadata["a_records"], ["1.2.3.4"])
        self.assertEqual(domain.metadata["cname_records"], ["cdn.com"])


if __name__ == "__main__":
    unittest.main()
