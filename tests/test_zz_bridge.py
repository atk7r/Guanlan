"""Tests for ZeroZone cross-reference bridge (zz_bridge.py).

Covers the 5 cross-reference outcomes:
- supplementary (host/IP already in core)
- likely_target (subnet match / domain suffix match)
- org_match (organization name overlap)
- cross_org_candidate (no strong relation)
- Empty / edge cases
"""

from __future__ import annotations

import unittest

from osint_ai.normalizers.zz_bridge import (
    cross_reference_org_scope,
    cross_reference_zerozone,
    split_org_scope_for_probe,
)
from osint_ai.schemas import Asset


def _make_asset(asset: str, asset_type: str = "domain", **meta_overrides) -> Asset:
    meta = {
        "host": asset.split("://")[-1].split("/")[0] if "://" in asset else asset,
    }
    if asset_type == "ip":
        meta["ip"] = asset
        meta["a_records"] = [asset]
    meta.update(meta_overrides)
    return Asset(
        asset=asset,
        asset_type=asset_type,
        source="zerozone" if "zz_" in str(meta_overrides.get("zz_risk_score", "")) else "fofa",
        tags=[],
        metadata=meta,
    )


class TestCrossReferenceZeroZone(unittest.TestCase):

    def test_empty_input(self):
        """空输入应该返回空列表。"""
        result = cross_reference_zerozone([], [])
        self.assertEqual(result, [])

    def test_host_in_core_is_supplementary(self):
        """ZeroZone 资产的主机名已在核心资产中 → supplementary。"""
        zz_assets = [
            _make_asset("mail.cdut.edu.cn", zz_risk_score=30),
        ]
        core_assets = [
            _make_asset("mail.cdut.edu.cn"),
        ]
        results = cross_reference_zerozone(zz_assets, core_assets, target="cdut.edu.cn")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["zz_relation"], "supplementary")
        self.assertTrue(results[0]["zz_evidence"])

    def test_ip_in_core_is_supplementary(self):
        """ZeroZone 资产的 IP 已在核心资产中 → supplementary。"""
        zz_assets = [
            _make_asset("202.115.133.139", asset_type="ip", ip="202.115.133.139"),
        ]
        core_assets = [
            _make_asset("202.115.133.139", asset_type="ip", ip="202.115.133.139"),
        ]
        results = cross_reference_zerozone(zz_assets, core_assets, target="cdut.edu.cn")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["zz_relation"], "supplementary")

    def test_subnet_match_is_likely_target(self):
        """ZeroZone IP 与核心 IP 同 /24 网段 → likely_target。"""
        zz_assets = [
            _make_asset("202.115.137.99", asset_type="ip", ip="202.115.137.99"),
        ]
        core_assets = [
            _make_asset("202.115.137.77", asset_type="ip", ip="202.115.137.77"),
        ]
        results = cross_reference_zerozone(zz_assets, core_assets, target="cdut.edu.cn")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["zz_relation"], "likely_target")

    def test_domain_suffix_match_is_likely_target(self):
        """ZeroZone 域名以目标根域结尾 → likely_target（即使 host 不在 core 中）。"""
        zz_assets = [
            _make_asset("new-service.cdut.edu.cn"),
        ]
        core_assets = [
            _make_asset("www.cdut.edu.cn"),
        ]
        results = cross_reference_zerozone(zz_assets, core_assets, target="cdut.edu.cn")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["zz_relation"], "likely_target")

    def test_org_match_returns_org_match(self):
        """ZeroZone 资产的组织名与核心组织名匹配 → org_match。"""
        zz_assets = [
            _make_asset("some-other-domain.net", owner_unit="成都理工大学"),
        ]
        core_assets = [
            _make_asset("www.cdut.edu.cn", owner_unit="成都理工大学"),
        ]
        results = cross_reference_zerozone(zz_assets, core_assets, target="cdut.edu.cn")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["zz_relation"], "org_match")

    def test_no_relation_is_cross_org_candidate(self):
        """ZeroZone 资产与核心资产无关联 → cross_org_candidate。"""
        zz_assets = [
            _make_asset("ems.nefu.edu.cn", owner_unit="东北林业大学"),
        ]
        core_assets = [
            _make_asset("www.cdut.edu.cn", owner_unit="成都理工大学"),
        ]
        results = cross_reference_zerozone(zz_assets, core_assets, target="cdut.edu.cn")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["zz_relation"], "cross_org_candidate")
        # cross_org_candidate 应携带说明性 evidence，供 AI Phase 3 判断
        self.assertTrue(results[0]["zz_evidence"])
        self.assertIn("未匹配", results[0]["zz_evidence"][0])

    def test_target_org_override(self):
        """传入 target_org 参数应辅助识别组织关联的资产。"""
        zz_assets = [
            _make_asset("library.cdut.edu.cn"),
        ]
        # core 中没有组织信息，但传了 target_org
        core_assets = [
            _make_asset("other.cdut.edu.cn"),
        ]
        results = cross_reference_zerozone(zz_assets, core_assets, target="cdut.edu.cn", target_org="成都理工大学")
        # library.cdut.edu.cn 匹配 target 后缀，所以是 likely_target
        self.assertEqual(len(results), 1)
        self.assertIn(results[0]["zz_relation"], ("likely_target", "supplementary"))

    def test_zz_signals_preserved(self):
        """ZeroZone 独有的 signals（risk_score/leak/counterfeit）应在输出中保留。"""
        zz_assets = [
            _make_asset("mail.cdut.edu.cn", zz_risk_score=50, zz_leak="credential_leak",
                         zz_counterfeit=False, zz_accuracy=0.85),
        ]
        core_assets = [
            _make_asset("mail.cdut.edu.cn"),
        ]
        results = cross_reference_zerozone(zz_assets, core_assets, target="cdut.edu.cn")
        self.assertEqual(len(results), 1)
        signals = results[0]["zz_signals"]
        self.assertEqual(signals["risk_score"], 50)
        self.assertEqual(signals["leak"], "credential_leak")
        self.assertEqual(signals["counterfeit"], False)
        self.assertEqual(signals["accuracy"], 0.85)

    def test_deduplicates_same_host(self):
        """同一 host 出现在多条 ZeroZone 记录中应只输出一次。"""
        zz_assets = [
            _make_asset("mail.cdut.edu.cn", zz_risk_score=20),
            _make_asset("mail.cdut.edu.cn", zz_risk_score=50),
        ]
        core_assets = [
            _make_asset("www.cdut.edu.cn"),
        ]
        results = cross_reference_zerozone(zz_assets, core_assets, target="cdut.edu.cn")
        self.assertLessEqual(len(results), 1)

    def test_mixed_scenarios(self):
        """多种关联类型混合输入，分别得到正确的分类。"""
        zz_assets = [
            _make_asset("mail.cdut.edu.cn"),           # supplementary
            _make_asset("202.115.137.88", asset_type="ip", ip="202.115.137.88"),  # ip in subnet
            _make_asset("some-site.com", owner_unit="成都理工"),  # org_match
            _make_asset("totally-unrelated.com", owner_unit="Some Corp"),  # cross_org
        ]
        core_assets = [
            _make_asset("mail.cdut.edu.cn"),            # explicit match
            _make_asset("202.115.137.77", asset_type="ip", ip="202.115.137.77"),  # ip for subnet
            _make_asset("www.cdut.edu.cn", owner_unit="成都理工大学"),  # org
        ]
        results = cross_reference_zerozone(zz_assets, core_assets, target="cdut.edu.cn")
        self.assertEqual(len(results), 4)

        relations = {r["zz_relation"] for r in results}
        self.assertIn("supplementary", relations)    # mail.cdut.edu.cn
        self.assertIn("likely_target", relations)    # 202.115.137.88 (same /24)
        self.assertIn("org_match", relations)        # 成都理工
        self.assertIn("cross_org_candidate", relations)  # totally-unrelated.com


class CrossReferenceOrgScopeTests(unittest.TestCase):
    """FOFA/Quake org= 查询资产的交叉验证（与 ZeroZone 共用比对核心，输出中性字段）。"""

    def test_empty_input(self):
        self.assertEqual(cross_reference_org_scope([], []), [])

    def test_cross_org_candidate_uses_neutral_fields(self):
        # FOFA org= 查询带回的别校资产，未匹配核心 → cross_org_candidate
        org_assets = [_make_asset("other-univ.edu.cn", source="fofa", owner_unit="别的大学")]
        core_assets = [_make_asset("www.cdut.edu.cn", owner_unit="成都理工大学")]
        results = cross_reference_org_scope(org_assets, core_assets, target="cdut.edu.cn")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["relation"], "cross_org_candidate")
        self.assertEqual(results[0]["source"], "fofa")
        self.assertTrue(results[0]["evidence"])
        self.assertIn("未匹配", results[0]["evidence"][0])
        # 不带 zz_ 前缀字段
        self.assertNotIn("zz_relation", results[0])

    def test_supplementary_when_in_core(self):
        org_assets = [_make_asset("mail.cdut.edu.cn", source="fofa")]
        core_assets = [_make_asset("mail.cdut.edu.cn")]
        results = cross_reference_org_scope(org_assets, core_assets, target="cdut.edu.cn")
        self.assertEqual(results[0]["relation"], "supplementary")

    def test_subnet_match_likely_target(self):
        org_assets = [_make_asset("202.115.137.99", asset_type="ip", ip="202.115.137.99", source="fofa")]
        core_assets = [_make_asset("202.115.137.77", asset_type="ip", ip="202.115.137.77")]
        results = cross_reference_org_scope(org_assets, core_assets, target="cdut.edu.cn")
        self.assertEqual(results[0]["relation"], "likely_target")


class SplitOrgScopeForProbeTests(unittest.TestCase):
    """探活前分流：likely_target/org_match/supplementary 并入探活，cross_org 隔离。"""

    def test_empty(self):
        keep, isolated = split_org_scope_for_probe([], [])
        self.assertEqual(keep, [])
        self.assertEqual(isolated, [])

    def test_likely_target_kept_for_probe(self):
        # 同根域子域，核心池没有 → likely_target → 并入探活（keep 为 Asset）
        org = [_make_asset("new-svc.cdut.edu.cn", source="fofa")]
        core = [_make_asset("www.cdut.edu.cn")]
        keep, isolated = split_org_scope_for_probe(org, core, target="cdut.edu.cn")
        self.assertEqual(len(keep), 1)
        self.assertIsInstance(keep[0], Asset)
        self.assertEqual(isolated, [])

    def test_supplementary_kept_for_probe(self):
        org = [_make_asset("mail.cdut.edu.cn", source="fofa")]
        core = [_make_asset("mail.cdut.edu.cn")]
        keep, isolated = split_org_scope_for_probe(org, core, target="cdut.edu.cn")
        self.assertEqual(len(keep), 1)
        self.assertEqual(isolated, [])

    def test_cross_org_isolated(self):
        # host/IP/组织名全不匹配 → cross_org → 隔离（isolated 为 dict）
        org = [_make_asset("other-univ.edu.cn", source="fofa", owner_unit="别的大学")]
        core = [_make_asset("www.cdut.edu.cn", owner_unit="成都理工大学")]
        keep, isolated = split_org_scope_for_probe(org, core, target="cdut.edu.cn", target_org="成都理工大学")
        self.assertEqual(keep, [])
        self.assertEqual(len(isolated), 1)
        self.assertEqual(isolated[0]["relation"], "cross_org_candidate")
        self.assertEqual(isolated[0]["source"], "fofa")

    def test_mixed_split(self):
        org = [
            _make_asset("mail.cdut.edu.cn", source="fofa"),            # supplementary → keep
            _make_asset("new-svc.cdut.edu.cn", source="fofa"),         # likely_target → keep
            _make_asset("ems.nefu.edu.cn", source="fofa", owner_unit="东北林业大学"),  # cross_org → isolate
        ]
        core = [_make_asset("mail.cdut.edu.cn", owner_unit="成都理工大学")]
        keep, isolated = split_org_scope_for_probe(org, core, target="cdut.edu.cn")
        keep_hosts = {a.asset for a in keep}
        self.assertEqual(keep_hosts, {"mail.cdut.edu.cn", "new-svc.cdut.edu.cn"})
        self.assertEqual(len(isolated), 1)
        self.assertEqual(isolated[0]["asset"], "ems.nefu.edu.cn")


class OrgScopeQueryDetectionTests(unittest.TestCase):
    """workflow 的 _is_org_scope_query 判定：纯组织 scope 才分离。"""

    def test_detection(self):
        from agents.collect_agent.full.workflow_full import _is_org_scope_query
        self.assertTrue(_is_org_scope_query('org="成都理工大学"'))
        self.assertTrue(_is_org_scope_query('icp="川ICP备"'))
        self.assertTrue(_is_org_scope_query('company==成都理工大学'))
        # 有 domain/cert 约束的组合查询不算纯组织 scope
        self.assertFalse(_is_org_scope_query('domain="cdut.edu.cn"'))
        self.assertFalse(_is_org_scope_query('domain="cdut.edu.cn" && org="x"'))
        self.assertFalse(_is_org_scope_query('cert="cdut.edu.cn"'))
        self.assertFalse(_is_org_scope_query('title="VPN"'))


if __name__ == "__main__":
    unittest.main()
