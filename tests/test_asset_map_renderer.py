"""HTML 网络资产测绘图渲染测试。"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agents.report_agent import report_writer
from agents.report_agent.asset_map_renderer import _map_asset, render_asset_map_html
from osint_ai.schemas import Asset


def _asset(asset: str, title: str = "门户") -> dict:
    return Asset(
        asset=asset,
        asset_type="url",
        source="fofa",
        tags=[],
        confidence=0.68,
        metadata={"status_code": 200, "title": title},
        raw={},
    ).to_dict()


def _classification() -> dict:
    return {
        "target": "x.edu.cn",
        "organization": "X University",
        "categories": [
            {"id": "portal", "name": "对外门户与官网", "is_high_value": False, "members": ["https://www.x.edu.cn"], "rationale": "门户"},
            {"id": "auth", "name": "统一身份认证与登录", "is_high_value": True, "members": ["https://auth.x.edu.cn"], "rationale": "认证"},
        ],
        "assets": [
            {"asset": "https://www.x.edu.cn", "category_id": "portal", "ownership": "core", "is_high_value": False, "confidence": 0.8, "reason": "门户"},
            {"asset": "https://auth.x.edu.cn", "category_id": "auth", "ownership": "core", "is_high_value": True, "confidence": 0.9, "reason": "认证入口"},
        ],
        "architecture": {"nodes": [], "edges": []},
        "sidestations": [{"asset": "https://side.example.net", "provider": "", "note": "旁站"}],
    }


class AssetMapRendererTests(unittest.TestCase):
    def test_map_asset_carries_domain_ip_linkage(self) -> None:
        asset = Asset(
            asset="https://auth.x.edu.cn",
            asset_type="url",
            source="fofa",
            metadata={
                "real_ips": ["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5", "6.6.6.6"],
                "resolved_domains": ["auth.x.edu.cn"],
            },
        )

        node = _map_asset(
            {"asset": "https://auth.x.edu.cn", "category_id": "auth", "ownership": "core", "is_high_value": True},
            "auth",
            {"https://auth.x.edu.cn": asset},
            {"https://auth.x.edu.cn": "confirmed"},
        )
        synthetic = _map_asset({"asset": "https://side.example.net"}, "third party", {}, {})

        self.assertEqual(node["realIps"], ["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5"])
        self.assertEqual(node["resolvedDomains"], ["auth.x.edu.cn"])
        self.assertEqual(synthetic["realIps"], [])
        self.assertEqual(synthetic["resolvedDomains"], [])

    def test_render_asset_map_html_is_single_file_with_data(self) -> None:
        payload = {"target": "x.edu.cn", "assets": [_asset("https://www.x.edu.cn"), _asset("https://auth.x.edu.cn", "统一认证")]}
        payload["assets"][1]["metadata"]["real_ips"] = ["1.1.1.1"]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "asset_map.html"
            render_asset_map_html(payload, path, classification=_classification())
            text = path.read_text(encoding="utf-8")

        self.assertIn("const data =", text)
        self.assertIn("X University", text)
        self.assertIn("高价值资产（优先级：高）", text)
        # 图例已改为可达性三层，与 report.md 同源；不再有 high/risk 等业务态混入状态。
        self.assertIn("高价值/需重点关注", text)
        self.assertIn("认证、VPN、管理后台、财务、邮件、管理端口、真实IP 等含敏感信息或管理功能的资产", text)
        self.assertIn("已确认可达", text)
        self.assertIn("待验证", text)
        self.assertIn("低质量", text)
        self.assertIn("本轮 alive_probe 返回 200/302/401 且标题有意义", text)
        self.assertNotIn("当前不可达", text)
        self.assertNotIn("弱口令", text)
        self.assertNotIn("高风险/需优先排查", text)
        # 业务高价值拆为独立字段，auth.x.edu.cn 经 fofa 单源应为待验证(pending)且高价值。
        self.assertIn('"highValue": true', text)
        self.assertIn('"status": "pending"', text)
        self.assertIn("第三方/旁站·非本校", text)
        self.assertIn("本校/本单位资产", text)
        self.assertIn('"desc": "SSO"', text)
        self.assertIn("https://auth.x.edu.cn", text)
        self.assertIn('"realIps": [', text)
        self.assertIn("真实IP", text)
        self.assertIn("1.1.1.1", text)

    def test_generate_report_returns_asset_map_path(self) -> None:
        payload = {
            "target": "x.edu.cn",
            "mode": "full",
            "run_id": "run1",
            "assets": [_asset("https://www.x.edu.cn")],
            "summary": {"asset_count": 1},
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            collect = root / "collect.json"
            collect.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
            with patch.object(report_writer, "REPORT_ROOT", root / "report_agent"):
                result = report_writer.generate_report_from_collect_result(collect)

                self.assertIn("asset_map", result["paths"])
                self.assertNotIn("latest_asset_map", result["paths"])
                asset_map = Path(result["paths"]["asset_map"])
                self.assertTrue(asset_map.exists())
                # 收敛到单棵 <target>/ 树：无 reports/latest/run_id 子层
                self.assertEqual(asset_map.parent, root / "report_agent" / "x.edu.cn")


if __name__ == "__main__":
    unittest.main()
