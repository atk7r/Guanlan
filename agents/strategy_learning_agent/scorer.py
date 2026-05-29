"""Score query metrics and classify strategy lessons."""

from __future__ import annotations

from agents.strategy_learning_agent.schemas import Effect, QueryMetric


def score_metric(metric: QueryMetric) -> float:
    attempts = max(metric.probe_attempted, metric.hits, 1)
    confirmed_rate = metric.confirmed / attempts
    high_value_rate = metric.high_value / attempts
    low_quality_rate = metric.low_quality / attempts
    tls_error_rate = metric.tls_error / attempts
    waf_rate = metric.waf / attempts
    score = (
        confirmed_rate * 0.45
        + high_value_rate * 0.25
        - low_quality_rate * 0.15
        - tls_error_rate * 0.10
        - waf_rate * 0.05
    )
    return round(max(0.0, min(1.0, score)), 4)


def effect_from_score(score: float) -> Effect:
    if score >= 0.65:
        return "positive"
    if score >= 0.40:
        return "neutral"
    return "negative"


def confidence_from_metric(metric: QueryMetric, score: float) -> float:
    sample_factor = min(max(metric.hits, metric.probe_attempted) / 20.0, 1.0)
    return round(max(0.2, min(0.95, 0.4 + sample_factor * 0.4 + abs(score - 0.5) * 0.3)), 4)

