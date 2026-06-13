"""AI 可读测绘结果（recon.json）构建 + 校验单测。"""

from __future__ import annotations

import unittest

from osint_ai.ai.recon import build_recon
from osint_ai.ai.ai_output_validation import validate_recon


def _payload() -> dict:
    return {
        "target": "x.edu",
        "mode": "full",
        "normalized_assets": [],
        "assets": [
            {"asset": "sso.x.edu", "asset_type": "domain", "source": "dns", "tags": ["SSO", "已确认可达"], "raw": {},
             "metadata": {"canonical_key": "sso.x.edu", "host": "sso.x.edu", "status_code": 200, "title": "统一身份认证",
                          "reachability": "confirmed", "real_ips": ["1.1.1.1"], "sources": ["fofa", "alive_probe"], "server": "nginx"}},
            {"asset": "weird.x.edu", "asset_type": "domain", "source": "dns", "tags": ["待验证"], "raw": {},
             "metadata": {"canonical_key": "weird.x.edu", "host": "weird.x.edu", "status_code": 488, "title": "err",
                          "reachability": "pending", "real_ips": ["1.1.1.1"]}},
            {"asset": "1.1.1.1", "asset_type": "ip", "source": "dns", "tags": ["疑似真实 IP"], "raw": {},
             "metadata": {"resolved_domains": ["sso.x.edu", "weird.x.edu"], "reachability": "pending"}},
        ],
    }


def _classification() -> dict:
    return {
        "target": "x.edu",
        "organization": "X University",
        "categories": [{"id": "auth", "name": "统一认证", "members": ["sso.x.edu"], "rationale": "认证"}],
        "assets": [
            {"asset": "sso.x.edu", "category_id": "auth", "ownership": "core", "confidence": 0.9, "reason": "SSO 入口"},
            {"asset": "weird.x.edu", "category_id": "auth", "ownership": "core", "confidence": 0.4,
             "reason": "488 错误，需人工", "reachability_verdict": "needs_human"},
        ],
        "architecture": {"nodes": [{"id": "org", "label": "X", "type": "org"}, {"id": "auth", "label": "认证", "type": "domain_group"}],
                         "edges": [{"from": "org", "to": "auth"}]},
        "sidestations": [],
    }


class ReconTests(unittest.TestCase):
    def setUp(self):
        self.recon = build_recon(_payload(), classification=_classification())

    def test_valid_structure(self):
        self.assertEqual(validate_recon(self.recon), [])
        self.assertEqual(self.recon["target"], "x.edu")
        for field in ("stats", "infrastructure", "assets", "entry_points", "needs_human", "verification_tasks"):
            self.assertIn(field, self.recon)
        self.assertNotIn("scope", self.recon)

    def test_infrastructure_groups_hosts_by_ip(self):
        ips = {n["ip"]: n for n in self.recon["infrastructure"]}
        self.assertIn("1.1.1.1", ips)
        self.assertEqual(sorted(ips["1.1.1.1"]["hosts"]), ["sso.x.edu", "weird.x.edu"])

    def test_sso_flagged_as_entry_point(self):
        eps = {e["host"]: e for e in self.recon["entry_points"]}
        self.assertIn("sso.x.edu", eps)
        self.assertIn("sso", eps["sso.x.edu"]["types"])

    def test_needs_human_surfaced(self):
        self.assertIn("weird.x.edu", self.recon["needs_human"])
        human = [t for t in self.recon["verification_tasks"] if t["priority"] == "human"]
        self.assertIn("weird.x.edu", [t["host"] for t in human])

    def test_asset_record_fields(self):
        sso = next(a for a in self.recon["assets"] if a["host"] == "sso.x.edu")
        self.assertEqual(sso["reachability"], "confirmed")
        self.assertEqual(sso["ips"], ["1.1.1.1"])
        self.assertEqual(sso["evidence"].get("status"), 200)
        self.assertIs(sso["needs_human"], False)

    def test_orphan_ip_service_included(self):
        # 裸 IP 上有服务(标题/状态)、无反解域名、未被任何域名 real_ip 覆盖 -> 须进 assets/entry_points
        payload = _payload()
        payload["assets"].append(
            {"asset": "https://10.9.9.9", "asset_type": "ip", "source": "real_ip", "tags": ["待验证"], "raw": {},
             "metadata": {"status_code": 200, "title": "管理后台 admin console", "reachability": "pending"}}
        )
        recon = build_recon(payload, classification=_classification())
        self.assertEqual(validate_recon(recon), [])
        hosts = {a["host"] for a in recon["assets"]}
        self.assertIn("10.9.9.9", hosts)
        rec = next(a for a in recon["assets"] if a["host"] == "10.9.9.9")
        self.assertEqual(rec["ips"], ["10.9.9.9"])
        self.assertIn("admin", rec["entry_type"])
        self.assertIn("10.9.9.9", [e["host"] for e in recon["entry_points"]])
        # 被域名 real_ip 覆盖的 IP 不重复作独立记录（仍只在 infrastructure）
        self.assertNotIn("1.1.1.1", hosts)

    def test_validate_recon_rejects_bad_reachability(self):
        bad = build_recon(_payload(), classification=_classification())
        bad["assets"][0]["reachability"] = "reachable"
        self.assertTrue(any("reachability" in e for e in validate_recon(bad)))

    def test_validate_recon_rejects_forbidden_field(self):
        bad = build_recon(_payload(), classification=_classification())
        bad["assets"][0]["password"] = "x"
        self.assertTrue(any("forbidden" in e for e in validate_recon(bad)))


if __name__ == "__main__":
    unittest.main()
