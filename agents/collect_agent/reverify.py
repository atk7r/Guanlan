"""按需重验指定 host：对 needs_human / 未探测的资产补一次确定性探测，回填可达性。

自主运营里 AI 在待验证/低质量桶给出 needs_human 后，先让 agent 调用本模块对这些 host
补一次探测（确定性，不调 LLM），把新鲜结果并回 collect JSON 的资产台账——补探后若
200/302/401 且标题有意义，可由确定性可达性层合法升为「已确认可达」，真正消解；仍判不了的
才落人工。复用 verify_assets_async + normalize_legacy_assets + reachability 回填，绝不
新写一套探测/归一逻辑。
"""

from __future__ import annotations

import asyncio
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from agents.collect_agent.asset_verification import verify_assets_async
from osint_ai.ai.semantic_cleaner import clean_assets
from osint_ai.config import Settings
from osint_ai.normalizers.bridge import normalize_legacy_assets
from osint_ai.schemas import Asset

MAX_REVERIFY_HOSTS = 100
_REACH_ORDER = {"confirmed": 0, "pending": 1, "low": 2}

# verify_fn(reprobe_assets, settings) -> (verification_assets, summary)；默认走真实 async 探测，
# 测试可注入假实现避免触网。
VerifyFn = Callable[[List[Asset], Settings], Tuple[List[Asset], Dict[str, Any]]]


def _clean_host(value: Any) -> str:
    text = str(value or "").strip().lower()
    if not text:
        return ""
    if text.startswith(("http://", "https://")):
        return (urlparse(text).hostname or "").rstrip(".")
    return text.split("/", 1)[0].split(":", 1)[0].rstrip(".")


def _dedupe_hosts(hosts: Any) -> List[str]:
    out: List[str] = []
    seen: set[str] = set()
    for raw in hosts or []:
        host = _clean_host(raw)
        if host and host not in seen:
            seen.add(host)
            out.append(host)
        if len(out) >= MAX_REVERIFY_HOSTS:
            break
    return out


def _host_reachability(assets: List[Asset]) -> Dict[str, Optional[str]]:
    """clean_host -> 最佳可达性（confirmed>pending>low），用于对比补探前后变化。"""
    best: Dict[str, Optional[str]] = {}
    for asset in assets:
        host = _clean_host(asset.asset)
        if not host:
            continue
        reach = (asset.metadata or {}).get("reachability")
        if host not in best or _REACH_ORDER.get(reach, 9) < _REACH_ORDER.get(best[host], 9):
            best[host] = reach
    return best


def _host_evidence(assets: List[Asset], host: str) -> Dict[str, Any]:
    """取该 host 补探后最具代表性的 status/title（优先 confirmed 形态）。"""
    candidates = [a for a in assets if _clean_host(a.asset) == host]
    if not candidates:
        return {"status_code": None, "title": None}
    candidates.sort(key=lambda a: _REACH_ORDER.get((a.metadata or {}).get("reachability"), 9))
    meta = candidates[0].metadata or {}
    return {"status_code": meta.get("status_code"), "title": meta.get("title")}


def _real_verify(reprobe: List[Asset], settings: Settings) -> Tuple[List[Asset], Dict[str, Any]]:
    return asyncio.run(verify_assets_async(reprobe, settings))


def reverify_hosts_in_payload(
    payload: Dict[str, Any],
    hosts: Any,
    *,
    settings: Settings,
    verify_fn: Optional[VerifyFn] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """对 hosts 补探测，把结果并回 payload；返回 (更新后的 payload, 变更摘要)。

    纯编排：原资产 + 新建重验资产 + 探测产物一起重归一，确定性可达性层据新鲜探测重算。
    未解析/探测失败的 host 保持原分层，只如实记录，不臆造结论。
    """
    targets = _dedupe_hosts(hosts)
    original = [Asset.from_dict(a) for a in payload.get("assets", []) if isinstance(a, dict)]
    if not targets:
        return payload, {"reverified_hosts": 0, "changes": [], "note": "no valid hosts"}

    before = _host_reachability(original)
    reprobe = [Asset(asset=host, asset_type="domain", source="reverify", metadata={"host": host}) for host in targets]
    verification_assets, vsummary = (verify_fn or _real_verify)(reprobe, settings)
    combined = clean_assets(normalize_legacy_assets([*original, *reprobe, *verification_assets]))
    after = _host_reachability(combined)

    changes: List[Dict[str, Any]] = []
    for host in targets:
        if after.get(host) != before.get(host):
            changes.append({"host": host, "before": before.get(host), "after": after.get(host), **_host_evidence(combined, host)})

    new_payload = dict(payload)
    new_payload["assets"] = [asset.to_dict() for asset in combined]
    if payload.get("normalized_assets") is not None:
        new_payload["normalized_assets"] = [asset.to_dict() for asset in combined]
    summary = dict(payload.get("summary") or {})
    summary["asset_count"] = len(combined)
    summary["reverify"] = {"hosts": len(targets), "changed": len(changes)}
    new_payload["summary"] = summary
    return new_payload, {
        "reverified_hosts": len(targets),
        "changed": len(changes),
        "changes": changes,
        "verification_summary": vsummary,
    }
