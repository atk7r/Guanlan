"""Tests for the historical feature-store canonicalization backfill tool."""

from __future__ import annotations

import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from scripts.backfill_feature_store_canonical import backfill_feature_store, main


def _store() -> dict:
    return {
        "schema_version": "1.0",
        "target_category": "education",
        "features": {
            "server": {
                "Nginx": {"value": "Nginx", "hits": 2, "observations": 1, "weight": 0.6, "confidence": 0.7},
                "nginx/1.24.0": {"value": "nginx/1.24.0", "hits": 3, "observations": 2, "weight": 0.7, "confidence": 0.8},
            },
            "title": {
                "SSO": {"value": "SSO", "hits": 1, "observations": 1, "weight": 0.5, "confidence": 0.5}
            },
        },
        "update_history": [],
    }


class BackfillFeatureStoreTests(unittest.TestCase):
    def test_backfill_merges_surface_variants_and_is_idempotent(self) -> None:
        updated, summary = backfill_feature_store(_store())
        self.assertTrue(summary["changed"])
        self.assertEqual(summary["merged_terms"], 1)
        self.assertEqual(set(updated["features"]["server"]), {"Nginx"})
        self.assertEqual(updated["features"]["server"]["Nginx"]["hits"], 5)
        self.assertIn("nginx/1.24.0", updated["features"]["server"]["Nginx"]["aliases"])

        second, second_summary = backfill_feature_store(updated)
        self.assertFalse(second_summary["changed"])
        self.assertEqual(second["features"]["server"]["Nginx"]["hits"], 5)

    def test_main_defaults_to_dry_run_and_write_is_explicit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            feature_dir = Path(tmp)
            path = feature_dir / "education-lessons.json"
            path.write_text(json.dumps(_store(), ensure_ascii=False), encoding="utf-8")

            with redirect_stdout(StringIO()):
                self.assertEqual(main(["--category", "education", "--feature-dir", str(feature_dir)]), 0)
            dry_run_data = json.loads(path.read_text(encoding="utf-8"))
            self.assertIn("nginx/1.24.0", dry_run_data["features"]["server"])

            with redirect_stdout(StringIO()):
                self.assertEqual(main(["--category", "education", "--feature-dir", str(feature_dir), "--write"]), 0)
            written_data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(set(written_data["features"]["server"]), {"Nginx"})


if __name__ == "__main__":
    unittest.main()
