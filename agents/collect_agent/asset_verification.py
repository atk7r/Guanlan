"""Post-query verification for collected assets.

Strategy templates expand passive API queries. After those mapping queries
return assets, collect workflows use this module to verify the resulting asset
set with DNS, real_ip and alive_probe.
"""

from __future__ import annotations

import asyncio
import ipaddress
from urllib.parse import urlparse

from osint_ai.collectors.cdn_bypass import cdn_bypass
from osint_ai.collectors.cdncheck import classify_cdn
from osint_ai.collectors.dns import dns_lookup_batch
from osint_ai.collectors.httpx_probe import httpx_probe
from osint_ai.collectors.real_ip import analyze_real_ip
from osint_ai.collectors.service_probe import HTTPS_PORTS, is_web_port, service_probe_targets
from osint_ai.config import Settings
from osint_ai.schemas import Asset
from osint_ai.text_utils import is_meaningful_title


VERIFY_COLLECTORS = {"dns", "real_ip", "alive_probe"}

_PROBE_EVIDENCE_FIELDS = (
    "status_code",
    "title",
    "server",
    "final_url",
    "redirect_chain",
    "favicon_hash",
    "content_type",
    "tls",
    "cdn_type",
    "cdn_name",
)


def query_tasks_only(tasks: list[dict]) -> list[dict]:
    return [task for task in tasks if str(task.get("collector") or "").lower() in {"fofa", "quake", "zerozone", "hunter"}]


def _resolve_hosts(hosts: list[str], settings: Settings) -> list[tuple]:
    """阶段1（批量）：dnsx 可用时一次解析（可靠 CNAME），否则并发 socket。

    返回 [(host, 是否为 IP, dns 资产, 该 host 的 IP 列表)]，顺序与 hosts 一致。
    real_ip 推迟到 cdncheck 之后，以便用统一 CDN 判定替代手写规则。
    """
    domain_hosts = [host for host in hosts if not _is_ip(host)]
    dns_by_host = (
        dns_lookup_batch(domain_hosts, timeout=settings.timeout, workers=settings.probe_workers)
        if domain_hosts
        else {}
    )
    resolved: list[tuple] = []
    for host in hosts:
        if _is_ip(host):
            resolved.append((host, True, [], [host]))
            continue
        dns_assets = dns_by_host.get(host, [])
        domain_asset = next((asset for asset in dns_assets if asset.asset_type == "domain"), None)
        ips = list((domain_asset.metadata or {}).get("a_records", []) if domain_asset else [])
        resolved.append((host, False, dns_assets, ips))
    return resolved


def _build_cdn_index(resolved: list[tuple], settings: Settings) -> dict[str, bool]:
    """阶段2：汇总所有 IP 一次性喂 cdncheck，得 host -> 是否 CDN（与 httpx -cdn 同源）。

    cdncheck 不可用/失败时返回空 dict，或某 host 无 IP 时不入表 —— 这两种情况下
    `_host_results_from_resolved` 取到 None，real_ip 回退确定性手写规则 is_probable_cdn。
    """
    all_ips: set[str] = set()
    for _host, _is_ip, _dns, ips in resolved:
        all_ips.update(ips)
    if not all_ips:
        return {}
    cdn_map = classify_cdn(all_ips, timeout=settings.timeout)
    if cdn_map is None:
        return {}
    return {
        host: any(cdn_map.get(ip, {}).get("edge") for ip in ips)
        for host, _is_ip, _dns, ips in resolved
        if ips
    }


def _apply_cdn_to_dns(dns_assets: list[Asset], is_cdn: bool) -> None:
    """用 cdncheck 结果校正 dns 资产的 cdn 标记，供 report / semantic_cleaner 消费。"""
    for asset in dns_assets:
        meta = dict(asset.metadata or {})
        meta["probable_cdn"] = is_cdn
        asset.metadata = meta
        tags = [tag for tag in (asset.tags or []) if tag != "cdn"]
        if is_cdn:
            tags.append("cdn")
        asset.tags = tags


def _ip_dns_carrier(ip: str) -> list[Asset]:
    """为 IP 资产构造最小 DNS 载体，让 analyze_real_ip 复用而不再对 IP 反查解析。

    IP 直接作为自己的 A 记录候选、无 CNAME，借 precomputed_dns 路径跳过 dns_lookup(ip)，
    避免 gethostbyname_ex(ip) 触发 PTR 网络反查。该载体只被 analyze_real_ip 内部读取，
    不进入输出（real_ip 资产由 analyze_real_ip 另行构造）。
    """
    return [Asset(asset=ip, asset_type="domain", source="dns", metadata={"a_records": [ip], "cname_records": []})]


def _host_results_from_resolved(
    resolved: list[tuple], cdn_index: dict[str, bool], settings: Settings
) -> list[tuple[bool, list[Asset], list[Asset]]]:
    """阶段3：real_ip（纯计算，复用 DNS 结果）+ 回填 cdn。返回 _accumulate 所需三元组。"""
    results: list[tuple[bool, list[Asset], list[Asset]]] = []
    for host, is_ip, dns_assets, _ips in resolved:
        override = cdn_index.get(host)  # bool；cdncheck 不可用或无 IP 时为 None -> 回退手写规则
        if is_ip:
            real_ip_assets = analyze_real_ip(
                host, timeout=settings.timeout, precomputed_dns=_ip_dns_carrier(host), cdn_override=override
            )
        else:
            real_ip_assets = analyze_real_ip(
                host, timeout=settings.timeout, precomputed_dns=dns_assets, cdn_override=override
            )
            if override is not None:
                _apply_cdn_to_dns(dns_assets, override)
        results.append((is_ip, dns_assets, real_ip_assets))
    return results


def _accumulate_host_results(
    host_results: list[tuple[bool, list[Asset], list[Asset]]],
    verification_assets: list[Asset],
    summary: dict[str, int],
) -> None:
    """按 hosts 原始顺序聚合并发结果，保证 summary 与资产顺序确定。"""
    for is_ip, dns_assets, real_ip_assets in host_results:
        if not is_ip:
            summary["dns_targets"] += 1
            summary["dns_assets"] += len(dns_assets)
            verification_assets.extend(dns_assets)
        summary["real_ip_targets"] += 1
        summary["real_ip_assets"] += len(real_ip_assets)
        verification_assets.extend(real_ip_assets)


def _link_domain_ips(assets: list[Asset]) -> None:
    """在域名与 real_ip/cdn_bypass/dns 的 IP 间建双向引用; IP 仍独立资产。"""
    dom2ips: dict[str, set[str]] = {}
    ip2doms: dict[str, set[str]] = {}
    for asset in assets:
        meta = asset.metadata or {}
        if asset.asset_type == "domain":
            host = str(asset.asset).strip().lower().rstrip(".")
            for ip in meta.get("a_records", []):
                ip_text = str(ip).strip()
                if ip_text:
                    dom2ips.setdefault(host, set()).add(ip_text)
                    ip2doms.setdefault(ip_text, set()).add(host)
        elif asset.asset_type == "ip":
            ip = str(asset.asset).strip()
            if not ip:
                continue
            for key in ("domain", "target"):
                domain = str(meta.get(key) or "").strip().lower().rstrip(".")
                # 跳过 IP 字面量"域名":IP 型输入的 real_ip target 是 IP 自身，自引用无意义且污染图
                if domain and not _is_ip(domain):
                    dom2ips.setdefault(domain, set()).add(ip)
                    ip2doms.setdefault(ip, set()).add(domain)

    for asset in assets:
        asset.metadata = dict(asset.metadata or {})
        if asset.asset_type == "domain":
            ips = dom2ips.get(str(asset.asset).strip().lower().rstrip("."))
            if ips:
                asset.metadata["real_ips"] = sorted(ips)
        elif asset.asset_type == "ip":
            domains = ip2doms.get(str(asset.asset).strip())
            if domains:
                asset.metadata["resolved_domains"] = sorted(domains)


def verify_assets_sync(assets: list[Asset], settings: Settings) -> tuple[list[Asset], dict[str, int]]:
    hosts = _unique_hosts(assets)
    web_targets, service_pairs = _split_probe_targets(assets)
    verification_assets: list[Asset] = []
    summary = {
        "input_assets": len(assets),
        "dns_targets": 0,
        "real_ip_targets": 0,
        "alive_probe_targets": len(web_targets) + len(service_pairs),
        "dns_assets": 0,
        "real_ip_assets": 0,
        "alive_probe_assets": 0,
    }
    if hosts:
        resolved = _resolve_hosts(hosts, settings)
        cdn_index = _build_cdn_index(resolved, settings)
        host_results = _host_results_from_resolved(resolved, cdn_index, settings)
        _accumulate_host_results(host_results, verification_assets, summary)
    alive_assets, probe_failures = _run_probes_sync(web_targets, service_pairs, settings)
    summary["alive_probe_assets"] = len(alive_assets)
    _mark_attempted(assets, hosts, probe_failures)
    consumed = _enrich_origins_with_probes(assets, alive_assets)
    verification_assets.extend(probe for probe in alive_assets if id(probe) not in consumed)
    bypass_assets, bypass_outcomes = cdn_bypass(alive_assets, _real_ip_assets(verification_assets), settings)
    summary["cdn_bypass_assets"] = len(bypass_assets)
    verification_assets.extend(bypass_assets)
    _mark_cdn_bypass(assets, bypass_outcomes)
    summary["cdn_bypass_outcomes"] = _bypass_outcome_breakdown(bypass_outcomes)
    summary["alive_probe_failures"] = len(probe_failures)
    summary["unreachable_reasons"] = _reason_breakdown(probe_failures)
    _link_domain_ips(verification_assets)
    return verification_assets, summary


async def verify_assets_async(assets: list[Asset], settings: Settings) -> tuple[list[Asset], dict[str, int]]:
    hosts = _unique_hosts(assets)
    web_targets, service_pairs = _split_probe_targets(assets)
    verification_assets: list[Asset] = []
    summary = {
        "input_assets": len(assets),
        "dns_targets": 0,
        "real_ip_targets": 0,
        "alive_probe_targets": len(web_targets) + len(service_pairs),
        "dns_assets": 0,
        "real_ip_assets": 0,
        "alive_probe_assets": 0,
    }
    if hosts:
        resolved = await asyncio.to_thread(_resolve_hosts, hosts, settings)
        cdn_index = await asyncio.to_thread(_build_cdn_index, resolved, settings)
        host_results = await asyncio.to_thread(_host_results_from_resolved, resolved, cdn_index, settings)
        _accumulate_host_results(host_results, verification_assets, summary)
    alive_assets, probe_failures = await _run_probes_async(web_targets, service_pairs, settings)
    summary["alive_probe_assets"] = len(alive_assets)
    _mark_attempted(assets, hosts, probe_failures)
    consumed = _enrich_origins_with_probes(assets, alive_assets)
    verification_assets.extend(probe for probe in alive_assets if id(probe) not in consumed)
    bypass_assets, bypass_outcomes = await asyncio.to_thread(
        cdn_bypass, alive_assets, _real_ip_assets(verification_assets), settings
    )
    summary["cdn_bypass_assets"] = len(bypass_assets)
    verification_assets.extend(bypass_assets)
    _mark_cdn_bypass(assets, bypass_outcomes)
    summary["cdn_bypass_outcomes"] = _bypass_outcome_breakdown(bypass_outcomes)
    summary["alive_probe_failures"] = len(probe_failures)
    summary["unreachable_reasons"] = _reason_breakdown(probe_failures)
    _link_domain_ips(verification_assets)
    return verification_assets, summary


def _status_int(value: object) -> int | None:
    try:
        return int(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


def _probe_host(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def _best_probe_for_origin(targets: list[str], probe_results: dict[str, Asset]) -> Asset | None:
    """从原始资产的探测目标里挑最佳成功结果：优先 2xx/3xx，其次有标题，再次 https。"""
    candidates = [(target, probe_results[target]) for target in targets if target in probe_results]
    if not candidates:
        return None

    def rank(item: tuple[str, Asset]) -> tuple[int, int, int]:
        target, asset = item
        metadata = asset.metadata or {}
        status = _status_int(metadata.get("status_code"))
        good_status = 1 if status is not None and 200 <= status < 400 else 0
        has_title = 1 if str(metadata.get("title") or "").strip() else 0
        https = 1 if target.startswith("https://") else 0
        return good_status, has_title, https

    candidates.sort(key=rank, reverse=True)
    return candidates[0][1]


def _merge_probe_evidence(asset: Asset, probe: Asset) -> None:
    """把探测证据回填到原始资产，并把 alive_probe 计入来源。"""
    asset.metadata = dict(asset.metadata or {})
    probe_meta = probe.metadata or {}
    for field in _PROBE_EVIDENCE_FIELDS:
        value = probe_meta.get(field)
        if value not in (None, "", [], {}):
            asset.metadata[field] = value
    if probe.tls_error is not None:
        asset.tls_error = probe.tls_error
        asset.metadata["tls_error"] = probe.tls_error
    asset.raw = dict(asset.raw or {})
    merged = asset.raw.setdefault("merged_sources", [])
    if not any(isinstance(item, dict) and item.get("source") == "alive_probe" for item in merged):
        merged.append({"source": "alive_probe", "raw": {"probe_asset": str(probe.asset)}})
    # 标签口径与 _reachability(bridge.py) 判 confirmed 完全对齐：状态码 ∈ {200,302,401}
    # 且标题有意义。满足则删“待验证/噪音资产”并补“已确认可达”，避免标签字段空缺（既无待验证
    # 也无已确认可达）；错误页/跳转页标题被 is_meaningful_title 判无意义，不会误补确认标签。
    status = _status_int(probe_meta.get("status_code"))
    if status in (200, 302, 401) and is_meaningful_title(probe_meta.get("title")):
        asset.tags = [tag for tag in asset.tags if tag not in {"待验证", "噪音资产"}]
        if "已确认可达" not in asset.tags:
            asset.tags = [*asset.tags, "已确认可达"]


def _enrich_origins_with_probes(assets: list[Asset], alive_assets: list[Asset]) -> set[int]:
    """把 alive_probe 证据回填触发探测的原始资产；返回应丢弃的同主机探测资产 id 集合。"""
    probe_results: dict[str, Asset] = {}
    for probe in alive_assets:
        origin = (probe.metadata or {}).get("probe_origin")
        if origin:
            probe_results[str(origin)] = probe
    if not probe_results:
        return set()

    consumed: set[int] = set()
    for asset in assets:
        targets = _probe_targets_for_asset(asset)
        matched = [probe_results[target] for target in targets if target in probe_results]
        if not matched:
            continue
        best = _best_probe_for_origin(targets, probe_results)
        if best is not None:
            _merge_probe_evidence(asset, best)
        origin_host = _host_for_asset(asset)
        for probe in matched:
            if _probe_host(str(probe.asset)) == origin_host:
                consumed.add(id(probe))
    return consumed


def _real_ip_assets(verification_assets: list[Asset]) -> list[Asset]:
    """从已聚合的验证资产中筛出 real_ip 资产，供 CDN 绕过取候选真实 IP。"""
    return [asset for asset in verification_assets if asset.source == "real_ip"]


def _unique_hosts(assets: list[Asset]) -> list[str]:
    seen: set[str] = set()
    hosts: list[str] = []
    for asset in assets:
        host = _host_for_asset(asset)
        if not host or host in seen:
            continue
        seen.add(host)
        hosts.append(host)
    return hosts


def _host_for_asset(asset: Asset) -> str:
    value = str(asset.asset or "").strip()
    if not value:
        return ""
    if value.startswith(("http://", "https://")):
        return (urlparse(value).hostname or "").lower()
    return value.split("/", 1)[0].split(":", 1)[0].lower()


def _port_in_value(value: str) -> str:
    """从 host:port 形式的资产值里提取端口；无端口返回空。"""
    tail = value.split("/", 1)[0]
    if tail.count(":") == 1:
        candidate = tail.rsplit(":", 1)[1]
        if candidate.isdigit():
            return candidate
    return ""


def _probe_plan_for_asset(asset: Asset) -> list[tuple[str, object]]:
    """生成探测计划：[("web", url)] 或 [("service", (host, port))]。

    一律用去端口的干净 host 拼接，避免对已含端口的资产值重复拼端口（如 :443:443）；
    非 web 端口（邮件等）走 service 探测，不再用 http 探活造成误判。
    """
    value = str(asset.asset or "").strip()
    if not value:
        return []
    if value.startswith(("http://", "https://")):
        return [("web", value)]
    if asset.asset_type not in {"domain", "ip", "service", "unknown"}:
        return []
    host = _host_for_asset(asset)
    if not host:
        return []
    metadata = asset.metadata or {}
    raw = asset.raw or {}
    port = str(metadata.get("port") or raw.get("port") or _port_in_value(value) or "").strip()
    protocol = str(metadata.get("protocol") or raw.get("protocol") or "").strip().lower()
    if protocol in {"http", "https"}:
        return [("web", f"{protocol}://{_host_with_port(host, port, protocol)}")]
    if port.isdigit():
        port_int = int(port)
        if is_web_port(port_int):
            scheme = "https" if port_int in HTTPS_PORTS else "http"
            return [("web", f"{scheme}://{_host_with_port(host, port, scheme)}")]
        return [("service", (host, port_int))]
    return [("web", f"https://{host}"), ("web", f"http://{host}")]


def _target_str(kind: str, target: object) -> str:
    if kind == "service":
        host, port = target  # type: ignore[misc]
        return f"{host}:{port}"
    return str(target)


def _probe_targets_for_asset(asset: Asset) -> list[str]:
    return [_target_str(kind, target) for kind, target in _probe_plan_for_asset(asset)]


def _split_probe_targets(assets: list[Asset]) -> tuple[list[str], list[tuple[str, int]]]:
    """把资产拆成 web 探测目标(url) 与非 web 服务目标((host, port))，各自去重。"""
    web: list[str] = []
    service: list[tuple[str, int]] = []
    seen_web: set[str] = set()
    seen_service: set[str] = set()
    for asset in assets:
        for kind, target in _probe_plan_for_asset(asset):
            if kind == "web":
                url = str(target)
                if url not in seen_web:
                    seen_web.add(url)
                    web.append(url)
            else:
                host, port = target  # type: ignore[misc]
                key = f"{host}:{port}"
                if key not in seen_service:
                    seen_service.add(key)
                    service.append((host, port))
    return web, service


def _run_probes_sync(
    web_targets: list[str], service_pairs: list[tuple[str, int]], settings: Settings
) -> tuple[list[Asset], dict[str, dict]]:
    assets: list[Asset] = []
    failures: dict[str, dict] = {}
    if web_targets:
        web_assets, web_failures = httpx_probe(web_targets, settings=settings)
        assets.extend(web_assets)
        failures.update(web_failures)
    if service_pairs:
        svc_assets, svc_failures = service_probe_targets(service_pairs, timeout=min(settings.timeout, 5.0))
        assets.extend(svc_assets)
        failures.update(svc_failures)
    return assets, failures


async def _run_probes_async(
    web_targets: list[str], service_pairs: list[tuple[str, int]], settings: Settings
) -> tuple[list[Asset], dict[str, dict]]:
    assets: list[Asset] = []
    failures: dict[str, dict] = {}
    if web_targets:
        web_assets, web_failures = await asyncio.to_thread(httpx_probe, web_targets, settings)
        assets.extend(web_assets)
        failures.update(web_failures)
    if service_pairs:
        svc_assets, svc_failures = await asyncio.to_thread(
            service_probe_targets, service_pairs, min(settings.timeout, 5.0)
        )
        assets.extend(svc_assets)
        failures.update(svc_failures)
    return assets, failures


def _host_with_port(value: str, port: str, protocol: str) -> str:
    if not port or (protocol == "https" and port == "443") or (protocol == "http" and port == "80"):
        return value
    return f"{value}:{port}"


def _mark_attempted(
    assets: list[Asset],
    hosts: list[str],
    probe_failures: dict[str, dict] | None = None,
) -> None:
    host_set = set(hosts)
    probe_failures = probe_failures or {}
    for asset in assets:
        host = _host_for_asset(asset)
        asset.metadata = dict(asset.metadata or {})
        if host in host_set:
            asset.metadata["dns_lookup_attempted"] = not _is_ip(host)
            asset.metadata["real_ip_attempted"] = True
        asset.metadata["alive_probe_attempted"] = True
        targets = _probe_targets_for_asset(asset)
        asset.metadata["alive_probe_targets"] = targets
        if not targets:
            continue
        reachable = any(target not in probe_failures for target in targets)
        asset.metadata["alive_probe_reachable"] = reachable
        if reachable:
            # 之前可能因其它来源标记过不可达，确认可达后清理
            asset.metadata.pop("unreachable_reason", None)
            asset.metadata.pop("unreachable_detail", None)
            continue
        failure = _representative_failure(targets, probe_failures)
        if failure:
            asset.metadata["unreachable_reason"] = failure.get("reason") or "unreachable"
            asset.metadata["unreachable_detail"] = failure.get("detail") or ""
            if failure.get("tls_error") and not asset.metadata.get("tls_error"):
                asset.metadata["tls_error"] = failure["tls_error"]


def _mark_cdn_bypass(assets: list[Asset], outcomes: dict[str, dict]) -> None:
    """把 CDN/WAF 域名的绕过结局盖到原始资产上（确定性证据，供 AI 在待验证/低质量桶研判）。

    结局按 host 匹配；写入 metadata['cdn_bypass']，经 bridge._backfill_reachability 随可达性
    一起回填，避免平台 record 重建时被丢弃。绕过成功/失败都如实记录，不改可达性分层。
    """
    if not outcomes:
        return
    normalized = {str(domain).strip().lower().rstrip("."): outcome for domain, outcome in outcomes.items()}
    for asset in assets:
        host = _host_for_asset(asset)
        outcome = normalized.get(host)
        if not outcome:
            continue
        asset.metadata = dict(asset.metadata or {})
        asset.metadata["cdn_bypass"] = dict(outcome)


def _bypass_outcome_breakdown(outcomes: dict[str, dict]) -> dict[str, int]:
    breakdown: dict[str, int] = {}
    for outcome in outcomes.values():
        result = str(outcome.get("result") or "no_candidates")
        breakdown[result] = breakdown.get(result, 0) + 1
    return breakdown


def _representative_failure(targets: list[str], probe_failures: dict[str, dict]) -> dict | None:
    """优先返回 https 目标的失败原因，否则取首个失败目标。"""
    https_targets = [target for target in targets if target.startswith("https://")]
    for target in [*https_targets, *targets]:
        if target in probe_failures:
            return probe_failures[target]
    return None


def _reason_breakdown(probe_failures: dict[str, dict]) -> dict[str, int]:
    breakdown: dict[str, int] = {}
    for failure in probe_failures.values():
        reason = str(failure.get("reason") or "unreachable")
        breakdown[reason] = breakdown.get(reason, 0) + 1
    return breakdown


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
