"""Post-query verification for collected assets.

Strategy templates expand passive API queries. After those mapping queries
return assets, collect workflows use this module to verify the resulting asset
set with DNS, real_ip and alive_probe.
"""

from __future__ import annotations

import asyncio
import ipaddress
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

from osint_ai.collectors.alive_probe import alive_probe_with_failures, async_alive_probe_with_failures
from osint_ai.collectors.dns import dns_lookup
from osint_ai.collectors.real_ip import analyze_real_ip
from osint_ai.config import Settings
from osint_ai.schemas import Asset


VERIFY_COLLECTORS = {"dns", "real_ip", "alive_probe"}


def query_tasks_only(tasks: list[dict]) -> list[dict]:
    return [task for task in tasks if str(task.get("collector") or "").lower() in {"fofa", "quake", "zerozone", "hunter"}]


def _verify_one_host(host: str, settings: Settings) -> tuple[bool, list[Asset], list[Asset]]:
    """验证单个 host：先做一次 DNS 解析，再把结果复用给 real_ip，避免重复解析。

    返回 (是否为 IP, dns 资产, real_ip 资产)。IP host 与原逻辑一致，不单独计 dns，
    也不预解析（让 analyze_real_ip 内部按需处理）。
    """
    if _is_ip(host):
        return True, [], analyze_real_ip(host, timeout=settings.timeout)
    dns_assets = dns_lookup(host, timeout=settings.timeout)
    real_ip_assets = analyze_real_ip(host, timeout=settings.timeout, precomputed_dns=dns_assets)
    return False, dns_assets, real_ip_assets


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


def verify_assets_sync(assets: list[Asset], settings: Settings) -> tuple[list[Asset], dict[str, int]]:
    hosts = _unique_hosts(assets)
    probe_targets = _unique_probe_targets(assets)
    verification_assets: list[Asset] = []
    summary = {
        "input_assets": len(assets),
        "dns_targets": 0,
        "real_ip_targets": 0,
        "alive_probe_targets": len(probe_targets),
        "dns_assets": 0,
        "real_ip_assets": 0,
        "alive_probe_assets": 0,
    }
    if hosts:
        workers = max(1, min(settings.probe_workers, len(hosts)))
        with ThreadPoolExecutor(max_workers=workers) as executor:
            host_results = list(executor.map(lambda host: _verify_one_host(host, settings), hosts))
        _accumulate_host_results(host_results, verification_assets, summary)
    if probe_targets:
        alive_assets, probe_failures = alive_probe_with_failures(probe_targets, settings=settings)
    else:
        alive_assets, probe_failures = [], {}
    summary["alive_probe_assets"] = len(alive_assets)
    verification_assets.extend(alive_assets)
    _mark_attempted(assets, hosts, probe_targets, probe_failures)
    summary["alive_probe_failures"] = len(probe_failures)
    summary["unreachable_reasons"] = _reason_breakdown(probe_failures)
    return verification_assets, summary


async def verify_assets_async(assets: list[Asset], settings: Settings) -> tuple[list[Asset], dict[str, int]]:
    hosts = _unique_hosts(assets)
    probe_targets = _unique_probe_targets(assets)
    verification_assets: list[Asset] = []
    summary = {
        "input_assets": len(assets),
        "dns_targets": 0,
        "real_ip_targets": 0,
        "alive_probe_targets": len(probe_targets),
        "dns_assets": 0,
        "real_ip_assets": 0,
        "alive_probe_assets": 0,
    }
    if hosts:
        host_results = await asyncio.gather(
            *[asyncio.to_thread(_verify_one_host, host, settings) for host in hosts]
        )
        _accumulate_host_results(list(host_results), verification_assets, summary)
    if probe_targets:
        alive_assets, probe_failures = await async_alive_probe_with_failures(
            probe_targets,
            settings=settings,
            timeout=min(settings.timeout, 5.0),
            retry=0,
            backoff=settings.default_backoff,
        )
    else:
        alive_assets, probe_failures = [], {}
    summary["alive_probe_assets"] = len(alive_assets)
    verification_assets.extend(alive_assets)
    _mark_attempted(assets, hosts, probe_targets, probe_failures)
    summary["alive_probe_failures"] = len(probe_failures)
    summary["unreachable_reasons"] = _reason_breakdown(probe_failures)
    return verification_assets, summary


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


def _unique_probe_targets(assets: list[Asset]) -> list[str]:
    seen: set[str] = set()
    targets: list[str] = []
    for asset in assets:
        for target in _probe_targets_for_asset(asset):
            if target in seen:
                continue
            seen.add(target)
            targets.append(target)
    return targets


def _host_for_asset(asset: Asset) -> str:
    value = str(asset.asset or "").strip()
    if not value:
        return ""
    if value.startswith(("http://", "https://")):
        return (urlparse(value).hostname or "").lower()
    return value.split("/", 1)[0].split(":", 1)[0].lower()


def _probe_targets_for_asset(asset: Asset) -> list[str]:
    value = str(asset.asset or "").strip()
    if not value:
        return []
    if value.startswith(("http://", "https://")):
        return [value]
    if asset.asset_type not in {"domain", "ip", "service", "unknown"}:
        return []
    metadata = asset.metadata or {}
    raw = asset.raw or {}
    port = str(metadata.get("port") or raw.get("port") or "").strip()
    protocol = str(metadata.get("protocol") or raw.get("protocol") or "").strip().lower()
    if protocol in {"http", "https"}:
        return [f"{protocol}://{_host_with_port(value, port, protocol)}"]
    if port == "443":
        return [f"https://{_host_with_port(value, port, 'https')}"]
    if port == "80":
        return [f"http://{_host_with_port(value, port, 'http')}"]
    if port:
        return [f"http://{value}:{port}"]
    return [f"https://{value}", f"http://{value}"]


def _host_with_port(value: str, port: str, protocol: str) -> str:
    if not port or (protocol == "https" and port == "443") or (protocol == "http" and port == "80"):
        return value
    return f"{value}:{port}"


def _mark_attempted(
    assets: list[Asset],
    hosts: list[str],
    probe_targets: list[str],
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
