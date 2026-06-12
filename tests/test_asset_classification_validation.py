"""资产语义分类 AI 产物的确定性校验测试。"""

from __future__ import annotations

import unittest

from osint_ai.ai.ai_output_validation import validate_asset_classification


def _valid_classification() -> dict:
    return {
        "target": "x.edu.cn",
        "organization": "X University",
        "categories": [
            {"id": "auth", "name": "统一身份认证与登录", "is_high_value": True, "members": ["https://sso.x.edu.cn"], "rationale": "标题命中 SSO"}
        ],
        "assets": [
            {"asset": "https://sso.x.edu.cn", "category_id": "auth", "ownership": "core", "is_high_value": True, "confidence": 0.9, "reason": "认证入口"}
        ],
        "architecture": {
            "nodes": [
                {"id": "org", "label": "X University", "type": "org"},
                {"id": "auth", "label": "统一身份认证与登录", "type": "domain_group"},
            ],
            "edges": [
                {"from": "org", "to": "auth"},
                {"from": "auth", "to": "asset:https://sso.x.edu.cn"},
            ],
        },
        "sidestations": [],
    }


class AssetClassificationValidationTests(unittest.TestCase):
    def test_valid_classification_passes(self) -> None:
        self.assertEqual(validate_asset_classification(_valid_classification()), [])

    def test_missing_required_arrays_fails(self) -> None:
        errors = validate_asset_classification({"target": "x.edu.cn"})
        self.assertTrue(any("categories" in error for error in errors))
        self.assertTrue(any("assets" in error for error in errors))
        self.assertTrue(any("architecture" in error for error in errors))

    def test_duplicate_category_id_fails(self) -> None:
        payload = _valid_classification()
        payload["categories"].append(dict(payload["categories"][0]))
        errors = validate_asset_classification(payload)
        self.assertTrue(any("unique" in error for error in errors))

    def test_unknown_category_fails(self) -> None:
        payload = _valid_classification()
        payload["assets"][0]["category_id"] = "missing"
        errors = validate_asset_classification(payload)
        self.assertTrue(any("unknown category" in error for error in errors))

    def test_ownership_out_of_range_fails(self) -> None:
        payload = _valid_classification()
        payload["assets"][0]["ownership"] = "owned"
        errors = validate_asset_classification(payload)
        self.assertTrue(any("ownership" in error for error in errors))

    def test_confidence_out_of_range_fails(self) -> None:
        payload = _valid_classification()
        payload["assets"][0]["confidence"] = 1.5
        errors = validate_asset_classification(payload)
        self.assertTrue(any("confidence" in error for error in errors))

    def test_dangling_edge_fails(self) -> None:
        payload = _valid_classification()
        payload["architecture"]["edges"].append({"from": "auth", "to": "asset:https://missing.x.edu.cn"})
        errors = validate_asset_classification(payload)
        self.assertTrue(any("references unknown" in error for error in errors))

    def test_reachability_verdict_optional_and_enum(self) -> None:
        payload = _valid_classification()
        # 缺省合法
        self.assertEqual(validate_asset_classification(payload), [])
        # 合法枚举值通过
        for verdict in ("likely_real", "likely_noise", "needs_human"):
            payload["assets"][0]["reachability_verdict"] = verdict
            self.assertEqual(validate_asset_classification(payload), [])
        # 非法值被拦
        payload["assets"][0]["reachability_verdict"] = "reachable"
        errors = validate_asset_classification(payload)
        self.assertTrue(any("reachability_verdict" in error for error in errors))

    def test_forbidden_field_fails_recursively(self) -> None:
        payload = _valid_classification()
        payload["assets"][0]["token"] = "secret"
        errors = validate_asset_classification(payload)
        self.assertTrue(any("forbidden field" in error for error in errors))


if __name__ == "__main__":
    unittest.main()
