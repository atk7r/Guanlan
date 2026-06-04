"""验证 asset_verification 探测分流与端口拼接修复。"""

import unittest

from agents.collect_agent.asset_verification import _probe_plan_for_asset, _split_probe_targets
from osint_ai.schemas import Asset


def _asset(value, asset_type="domain", **metadata):
    return Asset(asset=value, asset_type=asset_type, source="fofa", raw={}, confidence=0.8, metadata=metadata)


class ProbePlanTest(unittest.TestCase):
    def test_host_with_443_no_double_port(self):
        # 资产值已含 :443，不应再拼成 :443:443
        plan = _probe_plan_for_asset(_asset("host.edu:443", port=443))
        self.assertEqual(plan, [("web", "https://host.edu")])
        for _, target in plan:
            self.assertNotIn(":443:443", str(target))

    def test_smtp_port_goes_service_not_http(self):
        plan = _probe_plan_for_asset(_asset("219.219.169.180", asset_type="ip", port=465, protocol="smtp"))
        self.assertEqual(plan, [("service", ("219.219.169.180", 465))])

    def test_bare_smtp_port_25_goes_service(self):
        plan = _probe_plan_for_asset(_asset("222.92.251.171", asset_type="ip", port=25))
        self.assertEqual(plan, [("service", ("222.92.251.171", 25))])

    def test_no_port_domain_probes_both_web(self):
        plan = _probe_plan_for_asset(_asset("a.edu"))
        self.assertEqual(plan, [("web", "https://a.edu"), ("web", "http://a.edu")])

    def test_http_protocol_uses_web(self):
        plan = _probe_plan_for_asset(_asset("b.edu", port=8080, protocol="http"))
        self.assertEqual(plan, [("web", "http://b.edu:8080")])

    def test_split_dedupes_and_separates(self):
        assets = [
            _asset("a.edu"),
            _asset("a.edu"),  # 重复
            _asset("mail.edu", asset_type="ip", port=25),
        ]
        web, service = _split_probe_targets(assets)
        self.assertEqual(web, ["https://a.edu", "http://a.edu"])
        self.assertEqual(service, [("mail.edu", 25)])


if __name__ == "__main__":
    unittest.main()
