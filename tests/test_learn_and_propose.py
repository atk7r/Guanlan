"""Test the learn_and_propose_from_collect_json convenience tool (AI-dedup step 1).

It composes learning + the surface-only canonicalization dry run, returning
lessons plus the residual terms that need the AI term_canonicalizer skill.
"""

from __future__ import annotations

import json
import unittest

from osint_mcp.learning_server import tools as learning_tools


class LearnAndProposeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = learning_tools.PROJECT_ROOT / "output" / "collect_agent" / "dev_results"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.path = self.dir / "_canon_flow_test.json"
        asset = {
            "asset": "https://a.edu.cn",
            "asset_type": "url",
            "source": "fofa",
            "tags": [],
            "metadata": {"alive_probe_attempted": True, "status_code": 200, "title": "Zsyncanon"},
            "raw": {"query": 'domain="a.edu.cn"'},
        }
        self.path.write_text(json.dumps({"assets": [asset]}), encoding="utf-8")
        self.rel = "output/collect_agent/dev_results/_canon_flow_test.json"

    def tearDown(self) -> None:
        self.path.unlink(missing_ok=True)

    def test_returns_lessons_and_residual_terms(self) -> None:
        result = learning_tools.learn_and_propose_from_collect_json(
            target="a.edu.cn", target_type="education", collect_result_path=self.rel
        )
        self.assertIn("lessons", result)
        self.assertIn("canonicalization", result)
        self.assertGreaterEqual(result["lesson_count"], 1)
        # the unique confirmed title term shows up as a residual needing AI judgement
        title_residuals = result["canonicalization"]["categories"]["education"]["title"]["new_terms"]
        self.assertIn("Zsyncanon", title_residuals)

    def test_empty_collect_yields_empty_canonicalization(self) -> None:
        self.path.write_text(json.dumps({"assets": []}), encoding="utf-8")
        result = learning_tools.learn_and_propose_from_collect_json(
            target="a.edu.cn", target_type="education", collect_result_path=self.rel
        )
        self.assertEqual(result["lessons"], [])
        self.assertEqual(result["canonicalization"]["categories"], {})


if __name__ == "__main__":
    unittest.main()
