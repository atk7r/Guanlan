"""Translate abstract filter specs into collector-specific query strings.

Add a new collector: implement _build_<name> and register it in _BUILDERS.
Add a new filter key: add a branch in _fofa_field / _quake_field /
_zerozone_field / _hunter_field.
"""

from __future__ import annotations

from typing import Any

_BUILDERS: dict[str, Any] = {}
# 基础默认源始终包含 FOFA / Quake；zerozone / hunter 由
# default_intent_collectors() 按当前运行环境中是否配置对应 key 动态追加。
DEFAULT_INTENT_COLLECTORS = ["fofa", "quake"]


def default_intent_collectors() -> list[str]:
    """默认展开使用的采集源：按当前运行环境中的 key 动态追加可用平台。"""
    # 延迟 import 规避 collectors 包内的循环依赖。
    from osint_ai.collectors.hunter import is_hunter_configured
    from osint_ai.collectors.zerozone import is_zerozone_configured

    collectors = list(DEFAULT_INTENT_COLLECTORS)
    if is_zerozone_configured():
        collectors.append("zerozone")
    if is_hunter_configured():
        collectors.append("hunter")
    return collectors


def register(name: str):
    def _decorator(fn):
        _BUILDERS[name] = fn
        return fn
    return _decorator


def supported_collectors() -> list[str]:
    return sorted(_BUILDERS)


def build_query(collector: str, filters: dict[str, Any]) -> str:
    """Build a query string for *collector* from abstract *filters*."""
    builder = _BUILDERS.get(collector)
    if builder is None:
        raise ValueError(f"no query dialect for collector: {collector!r}")
    if not filters:
        raise ValueError("filters must have at least one field")
    return builder(filters)


def expand_intent(intent: dict[str, Any], collectors: list[str] | None = None) -> list[dict[str, Any]]:
    """Expand one intent block into a list of per-collector task dicts."""
    if collectors is None:
        collectors = default_intent_collectors()
    filters = intent.get("filters") or {}
    tasks: list[dict[str, Any]] = []
    for collector in collectors:
        query = build_query(collector, filters)
        task: dict[str, Any] = {
            "collector": collector,
            "query": query,
            "size": intent.get("size", 100),
            "priority": intent.get("priority", "medium"),
        }
        if intent.get("purpose"):
            task["purpose"] = intent["purpose"]
        tasks.append(task)
    return tasks


def expand_intents(intents: list[dict[str, Any]], collectors: list[str] | None = None) -> list[dict[str, Any]]:
    tasks: list[dict[str, Any]] = []
    for intent in intents:
        tasks.extend(expand_intent(intent, collectors))
    return tasks


# ---------------------------------------------------------------------------
# FOFA dialect
# ---------------------------------------------------------------------------

@register("fofa")
def _build_fofa(filters: dict[str, Any]) -> str:
    return " && ".join(_fofa_field(k, v) for k, v in filters.items())


def _fofa_field(key: str, value: Any) -> str:
    if key == "domain":
        return f'domain="{value}"'
    if key == "title":
        if isinstance(value, list):
            inner = " || ".join(f'title="{v}"' for v in value)
            return f"({inner})"
        return f'title="{value}"'
    if key == "title_any":
        inner = " || ".join(f'title="{v}"' for v in value)
        return f"({inner})"
    if key == "port":
        return f'port="{value}"'
    if key == "protocol":
        return f'protocol="{value}"'
    if key == "country":
        return f'country="{value}"'
    if key == "cert":
        return f'cert="{value}"'
    if key == "body":
        return f'body="{value}"'
    if key == "banner":
        return f'body="{value}"'
    if key == "ip":
        return f'ip="{value}"'
    if key == "server":
        return f'server="{value}"'
    if key == "product":
        return f'app="{value}"'
    if key == "app":
        return f'app="{value}"'
    if key == "icon_hash":
        return f'icon_hash="{value}"'
    if key == "path":
        return f'url="{value}"'
    if key == "url":
        return f'url="{value}"'
    if key == "header":
        return f'header="{value}"'
    if key == "org":
        return f'org="{value}"'
    if key == "icp":
        return f'icp="{value}"'
    if key == "host":
        return f'host="{value}"'
    raise ValueError(f"unsupported filter key for fofa: {key!r}")


# ---------------------------------------------------------------------------
# Quake dialect
# ---------------------------------------------------------------------------

@register("quake")
def _build_quake(filters: dict[str, Any]) -> str:
    return " AND ".join(_quake_field(k, v) for k, v in filters.items())


def _quake_field(key: str, value: Any) -> str:
    if key == "domain":
        return f'domain:"{value}"'
    if key == "title":
        if isinstance(value, list):
            inner = " OR ".join(f'title:"{v}"' for v in value)
            return f"({inner})"
        return f'title:"{value}"'
    if key == "title_any":
        inner = " OR ".join(f'title:"{v}"' for v in value)
        return f"({inner})"
    if key == "port":
        return f'port:{value}'
    if key == "protocol":
        return f'protocol:"{value}"'
    if key == "country":
        return f'country:"{value}"'
    if key == "cert":
        return f'cert:"{value}"'
    if key == "body":
        return f'body:"{value}"'
    if key == "banner":
        return f'body:"{value}"'
    if key == "ip":
        return f'ip:"{value}"'
    if key == "server":
        return f'server:"{value}"'
    if key == "product":
        return f'product:"{value}"'
    if key == "app":
        return f'app:"{value}"'
    if key == "icon_hash":
        return f'favicon.hash:"{value}"'
    if key == "path":
        return f'url:"{value}"'
    if key == "url":
        return f'url:"{value}"'
    if key == "header":
        return f'header:"{value}"'
    if key == "org":
        return f'org:"{value}"'
    if key == "icp":
        return f'icp:"{value}"'
    if key == "host":
        return f'host:"{value}"'
    raise ValueError(f"unsupported filter key for quake: {key!r}")


# ---------------------------------------------------------------------------
# 0.zone dialect
# ---------------------------------------------------------------------------

@register("zerozone")
def _build_zerozone(filters: dict[str, Any]) -> str:
    return "&&".join(_zerozone_field(k, v) for k, v in filters.items())


def _zerozone_field(key: str, value: Any) -> str:
    if key == "domain":
        return str(value)
    if key == "title":
        if isinstance(value, list):
            inner = "||".join(f"title=={v}" for v in value)
            return f"({inner})"
        return f"title=={value}"
    if key == "title_any":
        inner = "||".join(f"title=={v}" for v in value)
        return f"({inner})"
    if key == "port":
        return f"port={value}"
    if key == "protocol":
        return f"service=={value}"
    if key == "country":
        return f"country=={value}"
    if key == "cert":
        return f"ssl_info.detail=={value}"
    if key == "body":
        return f"html_banner=={value}"
    if key == "banner":
        return f"banner=={value}"
    if key == "ip":
        return f"ip={value}"
    if key == "server":
        return f"server_name=={value}"
    if key == "product":
        return f"component=={value}"
    if key == "app":
        return f"app_name=={value}"
    if key == "icon_hash":
        return f"icon_md5_base64.md5=={value}"
    if key == "path":
        return f"url=={value}"
    if key == "url":
        return f"url=={value}"
    if key == "header":
        return f"res_header=={value}"
    if key == "org":
        return f"company=={value}"
    if key == "icp":
        return f"beian=={value}"
    if key == "host":
        return f"url=={value}"
    raise ValueError(f"unsupported filter key for zerozone: {key!r}")


# ---------------------------------------------------------------------------
# 奇安信鹰图 / Hunter dialect
# ---------------------------------------------------------------------------

@register("hunter")
def _build_hunter(filters: dict[str, Any]) -> str:
    return " and ".join(_hunter_field(k, v) for k, v in filters.items())


def _hunter_field(key: str, value: Any) -> str:
    if key == "domain":
        return f'domain="{value}"'
    if key == "title":
        if isinstance(value, list):
            inner = " or ".join(f'web.title="{v}"' for v in value)
            return f"({inner})"
        return f'web.title="{value}"'
    if key == "title_any":
        inner = " or ".join(f'web.title="{v}"' for v in value)
        return f"({inner})"
    if key == "port":
        return f'ip.port="{value}"'
    if key == "protocol":
        return f'protocol="{value}"'
    if key == "country":
        return f'ip.country="{value}"'
    if key == "cert":
        return f'cert="{value}"'
    if key == "body":
        return f'web.body="{value}"'
    if key == "banner":
        return f'banner="{value}"'
    if key == "ip":
        return f'ip="{value}"'
    if key == "server":
        return f'header.server="{value}"'
    if key == "product":
        return f'product.name="{value}"'
    if key == "app":
        return f'product.name="{value}"'
    if key == "icon_hash":
        return f'web.icon="{value}"'
    if key == "path":
        return f'url="{value}"'
    if key == "url":
        return f'url="{value}"'
    if key == "header":
        return f'header="{value}"'
    if key == "org":
        return f'as_org="{value}"'
    if key == "icp":
        return f'icp="{value}"'
    if key == "host":
        return f'domain="{value}"'
    raise ValueError(f"unsupported filter key for hunter: {key!r}")
