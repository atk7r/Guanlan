"""pd httpx CLI 封装单测；全部 mock 子进程，不依赖真实二进制。"""

import json
import unittest
from dataclasses import replace
from types import SimpleNamespace
from unittest import mock

from osint_ai.collectors import httpx_probe
from osint_ai.config import Settings


def _fake_completed(records):
    stdout = "\n".join(json.dumps(rec, ensure_ascii=False) for rec in records)
    return SimpleNamespace(stdout=stdout, stderr="", returncode=0)


class HttpxProbeMappingTest(unittest.TestCase):
    def setUp(self):
        self.settings = Settings.from_env()
        self.targets = ["http://a.edu", "http://b.edu", "http://c.edu", "http://d.edu"]
        self.records = [
            {
                "input": "http://a.edu",
                "url": "https://a.edu",
                "status_code": 200,
                "title": "登录",
                "webserver": "nginx",
                "cdn_type": "cdn",
                "cdn_name": "cloudflare",
                "tls": {"subject_an": ["a.edu", "www.a.edu"]},
                "favicon": "123456",
                "port": "443",
            },
            {"input": "http://b.edu", "url": "http://b.edu", "status_code": 404, "title": "Not Found"},
            {"input": "http://c.edu", "failed": True},
        ]

    def _run(self):
        with mock.patch.object(httpx_probe, "httpx_available", return_value=True), mock.patch.object(
            httpx_probe.subprocess, "run", return_value=_fake_completed(self.records)
        ) as run_mock:
            assets, failures = httpx_probe.httpx_probe(self.targets, settings=self.settings)
        return assets, failures, run_mock

    def test_maps_records_to_assets(self):
        assets, _, _ = self._run()
        self.assertEqual(len(assets), 2)
        by_origin = {a.metadata["probe_origin"]: a for a in assets}
        a = by_origin["http://a.edu"]
        self.assertEqual(a.source, "alive_probe")
        self.assertEqual(a.metadata["status_code"], 200)
        self.assertEqual(a.metadata["title"], "登录")
        self.assertEqual(a.metadata["cdn_type"], "cdn")
        self.assertEqual(a.metadata["cdn_name"], "cloudflare")
        self.assertEqual(a.metadata["tls"]["san"], ["a.edu", "www.a.edu"])
        self.assertEqual(a.confidence, 0.9)

    def test_non_2xx_lower_confidence(self):
        assets, _, _ = self._run()
        b = next(a for a in assets if a.metadata["probe_origin"] == "http://b.edu")
        self.assertEqual(b.confidence, 0.65)

    def test_failed_and_missing_targets_become_failures(self):
        _, failures, _ = self._run()
        # c 标 failed:true，d 完全没返回 → 都算不可达
        self.assertIn("http://c.edu", failures)
        self.assertIn("http://d.edu", failures)
        self.assertNotIn("http://a.edu", failures)

    def test_command_includes_cdn_and_tls_flags(self):
        _, _, run_mock = self._run()
        command = run_mock.call_args.args[0]
        for flag in ("-json", "-cdn", "-tls-grab", "-favicon"):
            self.assertIn(flag, command)

    def test_small_batch_timeout_floor_is_below_old_120_seconds(self):
        settings = replace(self.settings, probe_workers=10)
        self.assertEqual(httpx_probe._proc_timeout(["http://a.edu"], settings, 5), 65)


class HttpxProbeDegradeTest(unittest.TestCase):
    def test_missing_binary_degrades(self):
        targets = ["http://x.edu", "http://y.edu"]
        with mock.patch.object(httpx_probe, "httpx_available", return_value=False):
            assets, failures = httpx_probe.httpx_probe(targets, settings=Settings.from_env())
        self.assertEqual(assets, [])
        self.assertEqual(set(failures), set(targets))
        self.assertEqual(failures["http://x.edu"]["reason"], "unreachable")

    def test_empty_targets(self):
        assets, failures = httpx_probe.httpx_probe([], settings=Settings.from_env())
        self.assertEqual(assets, [])
        self.assertEqual(failures, {})

    def test_subprocess_error_degrades(self):
        with mock.patch.object(httpx_probe, "httpx_available", return_value=True), mock.patch.object(
            httpx_probe.subprocess, "run", side_effect=OSError("boom")
        ):
            assets, failures = httpx_probe.httpx_probe(["http://z.edu"], settings=Settings.from_env())
        self.assertEqual(assets, [])
        self.assertIn("http://z.edu", failures)


class HttpxProbeHostboundTest(unittest.TestCase):
    def setUp(self):
        self.settings = Settings.from_env()
        self.records = [
            {
                "input": "http://1.2.3.4",
                "url": "http://1.2.3.4",
                "status_code": 200,
                "title": "源站登录",
                "favicon": "999",
            }
        ]

    def _run(self):
        with mock.patch.object(httpx_probe, "httpx_available", return_value=True), mock.patch.object(
            httpx_probe.subprocess, "run", return_value=_fake_completed(self.records)
        ) as run_mock:
            assets, failures = httpx_probe.httpx_probe_hostbound(
                ["http://1.2.3.4"], host="origin.edu", settings=self.settings
            )
        return assets, failures, run_mock

    def test_command_includes_host_and_sni(self):
        _, _, run_mock = self._run()
        command = run_mock.call_args.args[0]
        self.assertIn("-sni", command)
        self.assertIn("origin.edu", command)
        self.assertIn("Host: origin.edu", command)

    def test_asset_records_forced_host(self):
        assets, _, _ = self._run()
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0].metadata["forced_host"], "origin.edu")
        self.assertEqual(assets[0].metadata["favicon_hash"], "999")

    def test_missing_host_returns_empty(self):
        with mock.patch.object(httpx_probe, "httpx_available", return_value=True):
            assets, failures = httpx_probe.httpx_probe_hostbound(["http://1.2.3.4"], host="", settings=self.settings)
        self.assertEqual(assets, [])
        self.assertEqual(failures, {})

    def test_missing_binary_degrades(self):
        with mock.patch.object(httpx_probe, "httpx_available", return_value=False):
            assets, failures = httpx_probe.httpx_probe_hostbound(
                ["http://1.2.3.4"], host="origin.edu", settings=self.settings
            )
        self.assertEqual(assets, [])
        self.assertIn("http://1.2.3.4", failures)


if __name__ == "__main__":
    unittest.main()
