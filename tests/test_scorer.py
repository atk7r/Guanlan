"""Unit tests for strategy learning score classification."""

from __future__ import annotations

import unittest

from agents.strategy_learning_agent.schemas import QueryMetric
from agents.strategy_learning_agent.scorer import confidence_from_metric, effect_from_score, score_metric


class ScorerTests(unittest.TestCase):
    def test_score_rewards_confirmed_and_high_value_hits(self) -> None:
        metric = QueryMetric(
            target="example.edu",
            collector="fofa",
            query='domain="example.edu"',
            hits=10,
            probe_attempted=10,
            confirmed=8,
            high_value=4,
        )
        self.assertEqual(score_metric(metric), 0.46)
        self.assertEqual(effect_from_score(score_metric(metric)), "neutral")

    def test_score_penalizes_low_quality_tls_and_waf(self) -> None:
        metric = QueryMetric(
            target="example.edu",
            collector="quake",
            query='domain:"example.edu"',
            hits=10,
            probe_attempted=10,
            confirmed=2,
            low_quality=4,
            tls_error=2,
            waf=2,
        )
        self.assertEqual(score_metric(metric), 0.0)
        self.assertEqual(effect_from_score(score_metric(metric)), "negative")

    def test_effect_thresholds(self) -> None:
        self.assertEqual(effect_from_score(0.65), "positive")
        self.assertEqual(effect_from_score(0.40), "neutral")
        self.assertEqual(effect_from_score(0.3999), "negative")

    def test_confidence_uses_sample_size_and_distance_from_middle(self) -> None:
        small = QueryMetric(target="example.edu", collector="fofa", query="q", hits=2, probe_attempted=2)
        large = QueryMetric(target="example.edu", collector="fofa", query="q", hits=20, probe_attempted=20)
        self.assertLess(confidence_from_metric(small, 0.5), confidence_from_metric(large, 0.5))
        self.assertGreater(confidence_from_metric(large, 0.95), confidence_from_metric(large, 0.5))


if __name__ == "__main__":
    unittest.main()
