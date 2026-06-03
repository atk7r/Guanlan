"""Tests for the structural feature-store prune tool."""

from __future__ import annotations

import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from scripts.prune_feature_store import main, prune_feature_store


def _store() -> dict:
    return {
        "schema_version": "1.0",
        "target_category": "education",
        "features": {
            "title": {
                "统一身份认证": {
                    "value": "统一身份认证", "hits": 4, "observations": 2, "weight": 0.7,
                    "confidence": 0.8, "examples": ["fofa 命中 SSO。学到关键词：统一身份认证"],
                },
                "the": {  # 停用词，应被删除
                    "value": "the", "hits": 1, "observations": 1, "weight": 0.5,
                    "confidence": 0.5, "examples": ["fofa 命中 SSO。学到关键词：统一身份认证"],
                },
            },
        },
        "update_history": [],
    }


class PruneFeatureStoreTests(unittest.TestCase):
    def test_prune_drops_redundancy_and_hoists_examples(self) -> None:
        pruned, summary = prune_feature_store(_store())
        self.assertTrue(summary["changed"])
        # 停用词 term 被删，真实 term 保留
        self.assertEqual(set(pruned["features"]["title"]), {"统一身份认证"})
        record = pruned["features"]["title"]["统一身份认证"]
        self.assertNotIn("value", record)
        self.assertNotIn("examples", record)
        # 溯源句去重上移到 store 顶层，且只一份
        self.assertEqual(pruned["examples"], ["fofa 命中 SSO。学到关键词：统一身份认证"])

    def test_idempotent(self) -> None:
        once, _ = prune_feature_store(_store())
        twice, summary = prune_feature_store(once)
        self.assertFalse(summary["changed"])
        self.assertEqual(set(twice["features"]["title"]), {"统一身份认证"})

    def test_main_dry_run_then_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            feature_dir = Path(tmp)
            path = feature_dir / "education-lessons.json"
            path.write_text(json.dumps(_store(), ensure_ascii=False), encoding="utf-8")

            with redirect_stdout(StringIO()):
                self.assertEqual(main(["--category", "education", "--feature-dir", str(feature_dir)]), 0)
            dry = json.loads(path.read_text(encoding="utf-8"))
            self.assertIn("the", dry["features"]["title"])  # dry-run 不改盘

            with redirect_stdout(StringIO()):
                self.assertEqual(main(["--category", "education", "--feature-dir", str(feature_dir), "--write"]), 0)
            written = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(set(written["features"]["title"]), {"统一身份认证"})
            self.assertNotIn("value", written["features"]["title"]["统一身份认证"])


if __name__ == "__main__":
    unittest.main()
