"""疑似真实 IP 辅助判断。

综合当前 DNS、历史 DNS 和 CDN 信号生成辅助线索。
输出始终使用“疑似”表达，不把线索写成确定结论。
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict, Iterable, List, Set

from osint_ai.collectors.dns import dns_lookup, is_probable_cdn
from osint_ai.config import Settings
from osint_ai.schemas import Asset


logger = logging.getLogger(__name__)


def import_historical_dns(path: str) -> List[Dict[str, Any]]:
    """Import historical DNS observations from JSON.

    Accepted shapes:
    - [{"domain": "...", "a_records": ["1.2.3.4"]}]
    - {"records": [...]}
    - {"example.com": ["1.2.3.4"]}
    """
    input_path = Path(path)
    if not input_path.exists():
        logger.info("历史 DNS 文件不存在：%s", input_path.name)
        return []
    try:
        data = json.loads(input_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("历史 DNS 导入失败：%s", exc.__class__.__name__)
        return []

    if isinstance(data, dict) and isinstance(data.get("records"), list):
        return [row for row in data["records"] if isinstance(row, dict)]
    if isinstance(data, dict):
        return [{"domain": domain, "a_records": ips} for domain, ips in data.items()]
    if isinstance(data, list):
        return [row for row in data if isinstance(row, dict)]
    return []


def analyze_real_ip(
    target: str,
    historical_dns: Iterable[Dict[str, Any]] | None = None,
    timeout: float | None = None,
    precomputed_dns: List[Asset] | None = None,
    cdn_override: bool | None = None,
) -> List[Asset]:
    """分析真实 IP 相关线索，并返回说明充分的 Asset。

    precomputed_dns 非空时复用调用方已完成的 DNS 解析结果，避免对同一 target
    重复 dns_lookup（同 host、同 timeout 的二次解析会在不可达目标上白白再烧一次超时）。
    传 None 时保持原行为，函数内部自行解析。

    cdn_override 非 None 时直接作为 CDN 判定（来自探活前统一的 cdncheck），与
    httpx -cdn 同源；为 None 时回退确定性手写规则 is_probable_cdn。
    """
    request_timeout = timeout if timeout is not None else Settings.from_env().timeout
    dns_assets = precomputed_dns if precomputed_dns is not None else dns_lookup(target, timeout=request_timeout)
    domain_asset = next((item for item in dns_assets if item.asset_type == "domain"), None)
    a_records = list((domain_asset.metadata or {}).get("a_records", []) if domain_asset else [])
    cnames = list((domain_asset.metadata or {}).get("cname_records", []) if domain_asset else [])
    probable_cdn = cdn_override if cdn_override is not None else is_probable_cdn(cnames, a_records)

    historical_ips: Set[str] = set()
    for row in historical_dns or []:
        row_domain = str(row.get("domain") or row.get("target") or "").lower().rstrip(".")
        if row_domain and row_domain != target.lower().rstrip("."):
            continue
        for key in ("a_records", "ips", "ip", "address"):
            value = row.get(key)
            if isinstance(value, str):
                historical_ips.add(value)
            elif isinstance(value, list):
                historical_ips.update(str(item) for item in value)

    reasons: List[str] = []
    if a_records:
        reasons.append("当前 A 记录")
    if historical_ips:
        reasons.append("历史解析")
    if cnames:
        reasons.append("CNAME 记录")
    if probable_cdn:
        reasons.append("存在 CDN 特征")

    candidate_ips = sorted(set(a_records) | historical_ips)
    tags = ["CDN"] if probable_cdn else ["疑似真实 IP"]
    if historical_ips:
        tags.append("历史 DNS")

    confidence = 0.55
    if candidate_ips and not probable_cdn:
        confidence = 0.78
    elif historical_ips:
        confidence = 0.68

    return [
        Asset(
            asset=ip,
            asset_type="ip",
            source="real_ip",
            raw={},
            tags=tags,
            confidence=confidence,
            metadata={
                "target": target,
                "current_a_records": a_records,
                "historical_ips": sorted(historical_ips),
                "cname_records": cnames,
                "probable_cdn": probable_cdn,
                "real_ip_signal": "weak" if probable_cdn else "medium",
                "reasons": reasons,
            },
        )
        for ip in candidate_ips
    ]
