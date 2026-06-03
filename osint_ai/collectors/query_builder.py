"""Translate abstract filter specs into collector-specific query strings.

Add a new collector: implement _build_<name> and register it in _BUILDERS.
Add a new filter key: add a branch in _fofa_field / _quake_field /
_zerozone_field / _hunter_field.
"""

from __future__ import annotations

from typing import Any

_BUILDERS: dict[str, Any] = {}
# 基础测绘源始终包含 FOFA / Quake；Hunter 在策略装配阶段动态追加为补充源。
# 0.zone 使用单独的组织关联 / 攻击面查询意图，不复用测绘意图。
DEFAULT_INTENT_COLLECTORS = ["fofa", "quake"]
ZEROZONE_HIGH_VALUE_KEYWORDS = ["登录", "Login", "SSO", "CAS", "VPN", "OA", "门户", "管理系统", "API"]


def default_intent_collectors() -> list[str]:
    """Default parallel mapping sources: FOFA / Quake."""
    return list(DEFAULT_INTENT_COLLECTORS)


def hunter_intent_collectors() -> list[str]:
    """Return Hunter only when its credential is available."""
    from osint_ai.collectors.hunter import is_hunter_configured

    return ["hunter"] if is_hunter_configured() else []


def zerozone_intent_collectors() -> list[str]:
    """0.zone 只由组织关联 / 攻击面意图展开。"""
    from osint_ai.collectors.zerozone import is_zerozone_configured

    return ["zerozone"] if is_zerozone_configured() else []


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


def expand_zerozone_org_intents(intents: list[dict[str, Any]], collectors: list[str] | None = None) -> list[dict[str, Any]]:
    """Expand organization/attack-surface intents to 0.zone tasks only."""
    if collectors is None:
        collectors = zerozone_intent_collectors()
    tasks: list[dict[str, Any]] = []
    for intent in intents:
        tasks.extend(_expand_zerozone_org_intent(intent, collectors))
    return tasks


def build_zerozone_org_tasks(
    root_domain: str,
    org_names: list[str] | None = None,
    high_value_keywords: list[str] | None = None,
    size: int = 100,
    collectors: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Build 0.zone organization-association queries from target profile clues."""
    if collectors is None:
        collectors = zerozone_intent_collectors()
    if "zerozone" not in collectors:
        return []

    domain = str(root_domain or "").strip().lower().rstrip(".")
    names = _unique_text([*(org_names or [])])
    keywords = _unique_text([*(high_value_keywords or []), *ZEROZONE_HIGH_VALUE_KEYWORDS])[:8]
    queries: list[tuple[str, str, str]] = []
    if domain:
        queries.append((domain, "0.zone 根域名组织关联召回", "high"))
        for keyword in keywords[:5]:
            queries.append((f"{domain}&&title=={keyword}", f"0.zone 根域名+{keyword}入口召回", "high"))
    for name in names[:5]:
        queries.append((name, "0.zone 组织名称关联攻击面召回", "high"))
        for keyword in keywords[:3]:
            queries.append((f"{name}&&title=={keyword}", f"0.zone 组织名称+{keyword}入口召回", "medium"))

    tasks: list[dict[str, Any]] = []
    seen: set[str] = set()
    for query, purpose, priority in queries:
        if not query or query in seen:
            continue
        seen.add(query)
        tasks.append(
            {
                "collector": "zerozone",
                "query": query,
                "query_type": "site",
                "size": max(1, min(int(size or 100), 100)),
                "priority": priority,
                "purpose": purpose,
                "source_role": "organization_attack_surface",
            }
        )
    return tasks


def _expand_zerozone_org_intent(intent: dict[str, Any], collectors: list[str]) -> list[dict[str, Any]]:
    if "zerozone" not in collectors:
        return []
    filters = intent.get("filters") or {}
    org_values = _coerce_list(filters.get("org") or filters.get("company") or filters.get("icp"))
    keywords = _coerce_list(filters.get("title_any") or filters.get("title") or filters.get("high_value_keywords"))
    tasks = build_zerozone_org_tasks(
        root_domain=str(filters.get("domain") or filters.get("host") or ""),
        org_names=[str(value) for value in org_values],
        high_value_keywords=[str(value) for value in keywords],
        size=int(intent.get("size", 100)),
        collectors=collectors,
    )
    purpose = intent.get("purpose")
    if purpose:
        for task in tasks:
            task["purpose"] = f"{purpose} / {task['purpose']}"
    return tasks


def _coerce_list(value: Any) -> list[Any]:
    if value in (None, "", [], {}):
        return []
    if isinstance(value, list):
        return value
    return [value]


def _unique_text(values: list[Any]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        text = str(value or "").strip()
        if not text or text in seen:
            continue
        seen.add(text)
        result.append(text)
    return result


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
