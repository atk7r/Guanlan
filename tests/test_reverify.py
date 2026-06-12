"""按需重验（reverify）单测：补探测后可达性回填，注入假探测避免触网。"""

from __future__ import annotations

import unittest

from agents.collect_agent.reverify import reverify_hosts_in_payload
from osint_ai.config import Settings
from osint_ai.schemas import Asset


def _payload() -> dict:
    return {
        "target": "x.edu",
        "mode": "full",
        "normalized_assets": [],
        "assets": [
            {"asset": "bailian.x.edu", "asset_type": "domain", "source": "dns", "tags": ["待验证"], "raw": {},
             "metadata": {"canonical_key": "bailian.x.edu", "host": "bailian.x.edu", "real_ips": ["1.2.3.4"], "reachability": "pending"}},
            {"asset": "other.x.edu", "asset_type": "domain", "source": "fofa", "tags": [], "raw": {},
             "metadata": {"canonical_key": "other.x.edu", "host": "other.x.edu", "reachability": "pending"}},
        ],
        "summary": {"asset_count": 2},
    }


def _verify_confirms_bailian(reprobe, settings):
    out = []
    for asset in reprobe:
        if asset.asset == "bailian.x.edu":
            out.append(Asset(asset="https://bailian.x.edu", asset_type="url", source="alive_probe", raw={},
                             metadata={"status_code": 200, "title": "百联业务门户", "probe_origin": "https://bailian.x.edu"}))
    return out, {"alive_probe_assets": len(out)}


def _verify_finds_nothing(reprobe, settings):
    return [], {"alive_probe_assets": 0}


class ReverifyTests(unittest.TestCase):
    def setUp(self):
        self.settings = Settings.from_env()

    def test_unprobed_host_promoted_to_confirmed(self):
        payload, summary = reverify_hosts_in_payload(
            _payload(), ["bailian.x.edu"], settings=self.settings, verify_fn=_verify_confirms_bailian
        )
        self.assertEqual(summary["reverified_hosts"], 1)
        self.assertEqual(summary["changed"], 1)
        change = summary["changes"][0]
        self.assertEqual(change["host"], "bailian.x.edu")
        self.assertEqual(change["before"], "pending")
        self.assertEqual(change["after"], "confirmed")
        self.assertEqual(change["status_code"], 200)
        # 回填进 payload：bailian 资产现为 confirmed
        reach = {a["asset"].replace("https://", ""): (a.get("metadata") or {}).get("reachability")
                 for a in payload["assets"]}
        self.assertEqual(reach.get("bailian.x.edu"), "confirmed")
        self.assertEqual(payload["summary"]["reverify"], {"hosts": 1, "changed": 1})

    def test_other_host_unchanged(self):
        payload, _ = reverify_hosts_in_payload(
            _payload(), ["bailian.x.edu"], settings=self.settings, verify_fn=_verify_confirms_bailian
        )
        other = next(a for a in payload["assets"] if a["asset"] == "other.x.edu")
        self.assertEqual((other.get("metadata") or {}).get("reachability"), "pending")  # 未重验，不变

    def test_failed_probe_keeps_pending_no_change(self):
        _, summary = reverify_hosts_in_payload(
            _payload(), ["bailian.x.edu"], settings=self.settings, verify_fn=_verify_finds_nothing
        )
        self.assertEqual(summary["reverified_hosts"], 1)
        self.assertEqual(summary["changed"], 0)
        self.assertEqual(summary["changes"], [])

    def test_url_form_host_normalized(self):
        # 传入 url 形态 host，应归一为裸 host 再探测
        _, summary = reverify_hosts_in_payload(
            _payload(), ["https://bailian.x.edu/login"], settings=self.settings, verify_fn=_verify_confirms_bailian
        )
        self.assertEqual(summary["changes"][0]["host"], "bailian.x.edu")

    def test_empty_hosts_noop(self):
        payload, summary = reverify_hosts_in_payload(_payload(), [], settings=self.settings, verify_fn=_verify_confirms_bailian)
        self.assertEqual(summary["reverified_hosts"], 0)
        self.assertEqual(summary["changes"], [])
        self.assertEqual(len(payload["assets"]), 2)


if __name__ == "__main__":
    unittest.main()
