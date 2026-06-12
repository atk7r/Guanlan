"""Learn strategy lessons from collect JSON payloads."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

from agents.strategy_learning_agent.schemas import LearningConfig, QueryMetric, StrategyLesson
from agents.strategy_learning_agent.scorer import confidence_from_metric, effect_from_score, score_metric


def learn_from_collect_result(
    target: str,
    target_type: str,
    collect_result: dict[str, Any],
    region: str | None = None,
    config: LearningConfig | dict[str, Any] | None = None,
) -> list[StrategyLesson]:
    learning_config = config if isinstance(config, LearningConfig) else LearningConfig.from_dict(config)
    metrics = _collect_query_metrics(target, collect_result, learning_config)
    lessons: list[StrategyLesson] = []
    for metric in metrics:
        score = score_metric(metric)
        effect = effect_from_score(score)
        confidence = confidence_from_metric(metric, score)
        lessons.append(
            StrategyLesson(
                target=target,
                target_type=target_type,
                region=region,
                collector=metric.collector,
                pattern=_pattern_from_query(metric.query, learning_config),
                effect=effect,
                score=score,
                confidence=confidence,
                metrics=metric,
                lesson=_lesson_text(metric, effect),
            )
        )
    return lessons


def _collect_query_metrics(target: str, collect_result: dict[str, Any], config: LearningConfig) -> list[QueryMetric]:
    grouped: dict[tuple[str, str], QueryMetric] = {}
    for asset in collect_result.get("assets") or []:
        if not isinstance(asset, dict):
            continue
        source = str(asset.get("source") or "")
        if source not in {"fofa", "quake"}:
            source = _source_from_merged(asset)
        if source not in {"fofa", "quake"}:
            continue
        query = _query_from_asset(asset)
        key = (source, query)
        metric = grouped.setdefault(key, QueryMetric(target=target, collector=source, query=query))
        metric.hits += 1
        metadata = asset.get("metadata") or {}
        tags = set(asset.get("tags") or [])
        if metadata.get("alive_probe_attempted") or _has_alive_probe(asset):
            metric.probe_attempted += 1
        if _has_alive_probe(asset):
            metric.probe_alive += 1
        if _is_confirmed(asset):
            metric.confirmed += 1
        if "待验证" in tags:
            metric.pending += 1
        if "噪音资产" in tags or _status(asset) == 404 or metadata.get("tls_error") == "san_mismatch":
            metric.low_quality += 1
        if "WAF" in tags or metadata.get("waf_detected"):
            metric.waf += 1
        if asset.get("tls_error") or metadata.get("tls_error"):
            metric.tls_error += 1
        if _is_high_value(asset, config):
            metric.high_value += 1
        if _should_learn_keywords(asset, config):
            learned_terms = _query_terms_from_asset(asset, config, target)
            for field_name, terms in learned_terms.items():
                bucket = metric.learned_query_terms.setdefault(field_name, {})
                for term in terms:
                    bucket[term] = bucket.get(term, 0) + 1
            for keyword in _aggregate_keywords(learned_terms):
                metric.learned_keywords[keyword] = metric.learned_keywords.get(keyword, 0) + 1
    for metric in grouped.values():
        metric.learned_keywords = dict(
            sorted(metric.learned_keywords.items(), key=lambda item: (-item[1], item[0].lower()))[: config.max_learned_keywords]
        )
        metric.learned_query_terms = {
            field_name: dict(sorted(terms.items(), key=lambda item: (-item[1], item[0].lower()))[: config.max_learned_keywords])
            for field_name, terms in sorted(metric.learned_query_terms.items())
            if terms
        }
    return sorted(grouped.values(), key=lambda item: (item.collector, item.query))


def _query_from_asset(asset: dict[str, Any]) -> str:
    raw = asset.get("raw") or {}
    if raw.get("query"):
        return str(raw["query"])
    for item in raw.get("merged_sources") or []:
        if isinstance(item, dict):
            nested = item.get("raw") or {}
            if nested.get("query"):
                return str(nested["query"])
    return "unknown_query"


def _source_from_merged(asset: dict[str, Any]) -> str:
    for item in (asset.get("raw") or {}).get("merged_sources") or []:
        if isinstance(item, dict) and item.get("source") in {"fofa", "quake"}:
            return str(item["source"])
    for source in (asset.get("metadata") or {}).get("sources") or []:
        if source in {"fofa", "quake"}:
            return str(source)
    return ""


def _has_alive_probe(asset: dict[str, Any]) -> bool:
    if asset.get("source") == "alive_probe":
        return True
    if any(
        isinstance(item, dict) and item.get("source") == "alive_probe"
        for item in (asset.get("raw") or {}).get("merged_sources") or []
    ):
        return True
    metadata = asset.get("metadata") or {}
    return bool(metadata.get("alive_probe_attempted") and _status(asset) is not None)


def _is_confirmed(asset: dict[str, Any]) -> bool:
    # 优先采用 bridge 回填的确定性可达性分层（与 report 的 _asset_layer 同口径），
    # 不依赖合并后选中的展示形态/source；缺失时回退启发式判定（旧 collect JSON 兼容）。
    reach = str((asset.get("metadata") or {}).get("reachability") or "")
    if reach in {"confirmed", "pending", "low"}:
        return reach == "confirmed"
    status = _status(asset)
    title = str((asset.get("metadata") or {}).get("title") or "").strip().lower()
    return _has_alive_probe(asset) and status in {200, 302, 401} and title not in {"", "403 forbidden", "404 not found", "error"}


def _status(asset: dict[str, Any]) -> int | None:
    value = (asset.get("metadata") or {}).get("status_code")
    try:
        return int(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


def _is_high_value(asset: dict[str, Any], config: LearningConfig) -> bool:
    if not config.high_value_keywords:
        return False
    text = " ".join(
        [
            str(asset.get("asset") or ""),
            str((asset.get("metadata") or {}).get("title") or ""),
            " ".join(str(tag) for tag in asset.get("tags") or []),
        ]
    ).lower()
    return any(keyword.lower() in text for keyword in config.high_value_keywords)


def _should_learn_keywords(asset: dict[str, Any], config: LearningConfig) -> bool:
    if _is_confirmed(asset):
        return True
    if _is_high_value(asset, config):
        return True
    status = _status(asset)
    return _has_alive_probe(asset) and status in {200, 302, 401}


def _query_terms_from_asset(asset: dict[str, Any], config: LearningConfig, target: str) -> dict[str, list[str]]:
    learned: dict[str, list[str]] = {}
    _add_terms(learned, "title", _title_terms_from_asset(asset, config))
    _add_terms(learned, "server", _server_terms_from_asset(asset))
    _add_terms(learned, "header", _header_terms_from_asset(asset))
    _add_terms(learned, "banner", _metadata_terms(asset, "banner"))
    _add_terms(learned, "organization", _metadata_terms(asset, "organization"))
    _add_terms(learned, "protocol", _metadata_terms(asset, "protocol"))
    _add_terms(learned, "port", _metadata_terms(asset, "port"))
    _add_terms(learned, "host", _host_terms_from_asset(asset, target))
    _add_terms(learned, "path", _path_terms_from_asset(asset))
    _add_terms(learned, "favicon_hash", _metadata_terms(asset, "favicon_hash"))
    return learned


def _title_terms_from_asset(asset: dict[str, Any], config: LearningConfig) -> list[str]:
    text = _asset_text(asset).lower()
    candidates = _dedupe_terms([*config.keyword_candidates, *config.high_value_keywords])
    if candidates:
        return [term for term in candidates if term.lower() in text]
    metadata = asset.get("metadata") or {}
    title = str(metadata.get("title") or "").strip()
    return _fallback_terms_from_text(title, config.max_learned_keywords)


def _server_terms_from_asset(asset: dict[str, Any]) -> list[str]:
    terms = _metadata_terms(asset, "server")
    result: list[str] = []
    for term in terms:
        product = term.split("/", 1)[0].strip()
        if _usable_keyword(product):
            result.append(product)
    return _dedupe_terms(result)


def _header_terms_from_asset(asset: dict[str, Any]) -> list[str]:
    headers = (asset.get("metadata") or {}).get("headers") or {}
    if not isinstance(headers, dict):
        return []
    terms: list[str] = []
    for key, value in headers.items():
        key_text = str(key or "").strip()
        value_text = str(value or "").strip()
        if _usable_keyword(key_text):
            terms.append(key_text)
        terms.extend(_fallback_terms_from_text(value_text, 5))
    return _dedupe_terms(terms)


def _metadata_terms(asset: dict[str, Any], key: str) -> list[str]:
    value = (asset.get("metadata") or {}).get(key)
    if value in (None, "", [], {}):
        return []
    if key in {"port", "protocol", "favicon_hash"}:
        text = str(value).strip()
        return [text] if _usable_exact_term(text) else []
    return _fallback_terms_from_text(str(value), 5)


def _host_terms_from_asset(asset: dict[str, Any], target: str) -> list[str]:
    host = _asset_host(asset)
    if not host:
        return []
    target_parts = {part.lower() for part in target.strip().lower().rstrip(".").split(".") if part}
    parts = [part for part in host.split(".") if part and not part.isdigit()]
    return _dedupe_terms(part for part in parts if part.lower() not in target_parts and _usable_keyword(part))[:5]


def _path_terms_from_asset(asset: dict[str, Any]) -> list[str]:
    value = str(asset.get("asset") or "")
    parsed = urlparse(value if value.startswith(("http://", "https://")) else f"https://{value}")
    terms = re.split(r"[/\\,;:：，。·()\[\]{}<>《》【】_-]+", parsed.path or "")
    return _dedupe_terms(term for term in terms if _usable_keyword(term))[:5]


def _asset_host(asset: dict[str, Any]) -> str:
    metadata = asset.get("metadata") or {}
    for value in (asset.get("asset"), metadata.get("host"), metadata.get("ip")):
        text = str(value or "").strip()
        if not text:
            continue
        parsed = urlparse(text if text.startswith(("http://", "https://")) else f"https://{text}")
        host = parsed.hostname or text.split("/", 1)[0].split(":", 1)[0]
        if host:
            return host.lower()
    return ""


def _add_terms(target: dict[str, list[str]], field_name: str, terms: list[str]) -> None:
    cleaned = _dedupe_terms(term for term in terms if _usable_exact_term(term))
    if cleaned:
        target[field_name] = cleaned


def _aggregate_keywords(learned_terms: dict[str, list[str]]) -> list[str]:
    result: list[str] = []
    for field_name in ("title", "server", "header", "banner", "organization", "protocol", "port", "host", "path", "favicon_hash"):
        result.extend(learned_terms.get(field_name) or [])
    return _dedupe_terms(result)


def _asset_text(asset: dict[str, Any]) -> str:
    metadata = asset.get("metadata") or {}
    return " ".join(
        [
            str(asset.get("asset") or ""),
            str(metadata.get("title") or ""),
            str(metadata.get("server") or ""),
            " ".join(str(tag) for tag in asset.get("tags") or []),
        ]
    )


def _fallback_terms_from_text(value: str, limit: int) -> list[str]:
    raw_terms: list[str] = []
    text = str(value or "").strip()
    if _usable_keyword(text):
        raw_terms.append(text)
    raw_terms.extend(re.split(r"[\s|/\\,;:：，。·()\[\]{}<>《》【】_-]+", text))
    return _dedupe_terms(term for term in raw_terms if _usable_keyword(term))[:limit]


def _usable_keyword(value: object) -> bool:
    text = " ".join(str(value or "").replace("\r", " ").replace("\n", " ").split()).strip()
    if len(text) < 2 or len(text) > 60:
        return False
    lowered = text.lower()
    if lowered in {"http", "https", "www", "com", "cn", "org", "net", "待验证", "噪音资产", "waf"}:
        return False
    return _has_letter_or_cjk(text)


def _usable_exact_term(value: object) -> bool:
    text = " ".join(str(value or "").replace("\r", " ").replace("\n", " ").split()).strip()
    if not text or len(text) > 80:
        return False
    return any(ch.isalnum() or "\u4e00" <= ch <= "\u9fff" for ch in text)


def _has_letter_or_cjk(text: str) -> bool:
    return any(ch.isalpha() or "\u4e00" <= ch <= "\u9fff" for ch in text)


def _dedupe_terms(values: Any) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        term = " ".join(str(value or "").replace("\r", " ").replace("\n", " ").split()).strip()
        if not term:
            continue
        key = term.lower()
        if key in seen:
            continue
        seen.add(key)
        result.append(term)
    return result


def _pattern_from_query(query: str, config: LearningConfig) -> str:
    lowered = query.lower()
    for marker in config.pattern_markers:
        if marker in lowered:
            return marker
    return config.default_pattern


def _lesson_text(metric: QueryMetric, effect: str) -> str:
    keywords = ", ".join(list(metric.learned_keywords)[:5])
    keyword_suffix = f" 学到关键词：{keywords}。" if keywords else ""
    if effect == "positive":
        return f"{metric.collector} query 确认率较高，下轮可提升优先级或补充相近查询。{keyword_suffix}"
    if effect == "negative":
        return f"{metric.collector} query 低质量或未确认比例较高，下轮只允许降权或缩小 size，不能删除基础采集。{keyword_suffix}"
    return f"{metric.collector} query 效果中性，下轮保留并结合本轮 alive_probe 结果继续观察。{keyword_suffix}"
