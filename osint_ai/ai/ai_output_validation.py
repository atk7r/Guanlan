"""AI 输出确定性校验层。

本模块为每一类 AI / skill 产出的结构化 JSON 提供一个确定性校验器，统一签名：

    validate_xxx(obj) -> list[str]   # 返回人类可读错误列表，空列表表示合法

设计目标是“让 AI 稳定输出结构化结果”。在 CLAUDE.md §0 “代码不直接调用 LLM”
的约束下，代码不能自动重试生成；这里提供的是**确定性纠错信号**：agent 每步
生成后调用对应校验器，不过则按错误重生成（自检回路），反复不过再走兜底。

本模块只做结构 / 语法 / 范围 / 白名单校验，是纯函数，不调用 LLM、不发网络、
不读凭证，也不判断语义对错（语义质量由 skill 内部专家组负责）。
"""

from __future__ import annotations

from typing import Any

from osint_ai.schemas import FORBIDDEN_TASK_FIELDS

# ---------------------------------------------------------------------------
# 各平台 query 字符串里允许出现的原生字段名白名单。
# 来源：query_generation/SKILL.md 的 Platform Syntax 与 query_builder 方言函数的
# 并集。linter 用它判断 query 里 `字段<操作符>值` 左侧的字段是否合法。
# 新增平台字段时在此补充即可，保持与 SKILL.md 同步。
# ---------------------------------------------------------------------------
PLATFORM_QUERY_FIELDS: dict[str, set[str]] = {
    "fofa": {
        "domain", "host", "title", "body", "cert", "icp", "org", "app",
        "server", "protocol", "port", "icon_hash", "ip", "is_domain",
        "country", "header", "url", "after", "before",
    },
    "quake": {
        "domain", "host", "title", "body", "cert", "app", "server",
        "response", "ip", "port", "favicon.hash", "org", "icp",
        "country", "header", "url", "protocol",
    },
    "zerozone": {
        "title", "port", "service", "country", "ssl_info.detail",
        "html_banner", "banner", "ip", "server_name", "component",
        "app_name", "icon_md5_base64.md5", "url", "res_header", "company",
        "beian", "domain",
    },
    "hunter": {
        "domain", "ip", "ip.port", "ip.country", "protocol", "web.title",
        "web.body", "url", "cert", "banner", "header", "header.server",
        "product.name", "as_org", "icp", "country",
    },
}

# 表明 query 已绑定授权目标 scope 的字段（任一出现即视为有 scope 绑定）。
SCOPE_FIELDS: frozenset[str] = frozenset(
    {
        "domain", "host", "ip", "cert", "org", "icp", "company", "beian",
        "as_org", "server_name", "ssl_info.detail",
    }
)

ALLOWED_COLLECTORS: frozenset[str] = frozenset({"fofa", "quake", "zerozone", "hunter"})
MAX_QUERY_SIZE = 100


def _count_unescaped(text: str, char: str) -> int:
    """统计未转义的指定字符数量（反斜杠转义的不计）。"""
    count = 0
    escaped = False
    for ch in text:
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == char:
            count += 1
    return count


def _quotes_balanced(query: str) -> bool:
    """双引号成对（未转义的双引号数量为偶数）。"""
    return _count_unescaped(query, '"') % 2 == 0


def _parens_balanced(query: str) -> bool:
    """圆括号配对，且任意前缀里右括号不超过左括号（只统计引号外的括号）。"""
    depth = 0
    in_quote = False
    escaped = False
    for ch in query:
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == '"':
            in_quote = not in_quote
            continue
        if in_quote:
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


def _query_fields(query: str) -> list[str]:
    """从 query 字符串里抽取所有“字段名”token（操作符左侧、引号外的标识符）。

    覆盖 FOFA `field="v"` / `field=~v`、Quake `field:"v"` / `field:v`、
    0.zone `field==v`、Hunter `field="v"` 等形态。只在引号外扫描，避免把
    值里的内容误判为字段。
    """
    fields: list[str] = []
    token = ""
    in_quote = False
    escaped = False
    for ch in query:
        if escaped:
            escaped = False
            token = ""
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == '"':
            in_quote = not in_quote
            token = ""
            continue
        if in_quote:
            continue
        if ch in "=:!~":  # 操作符起始字符：= == != =~ : 等
            candidate = token.strip()
            if candidate:
                fields.append(candidate)
            token = ""
        elif ch in "()&|" or ch.isspace():
            token = ""
        else:
            token += ch
    return fields


def validate_query_syntax(collector: str, query: Any) -> list[str]:
    """确定性校验单条平台 query 字符串。

    校验项（均为零误报或低误报的硬规则）：
    - query 为非空字符串
    - 双引号成对、圆括号配对
    - 字段名在该平台白名单内
    - 至少绑定一个 scope 字段（SKILL.md 要求每条 query 必须 target-bound）

    不校验语义是否合理（那是 skill 专家组的职责）。
    """
    errors: list[str] = []
    name = str(collector or "").strip().lower()
    if name not in ALLOWED_COLLECTORS:
        errors.append(f"collector must be one of {sorted(ALLOWED_COLLECTORS)}")
        return errors
    if not isinstance(query, str) or not query.strip():
        errors.append(f"{name} query must be a non-empty string")
        return errors
    if not _quotes_balanced(query):
        errors.append(f"{name} query has unbalanced quotes")
    if not _parens_balanced(query):
        errors.append(f"{name} query has unbalanced parentheses")

    allowed_fields = {x.lower() for x in PLATFORM_QUERY_FIELDS[name]}
    fields = _query_fields(query)
    for field_name in fields:
        if field_name.lower() not in allowed_fields:
            errors.append(f"{name} query uses unknown field: {field_name!r}")
    # 0.zone 的 domain 以裸值表达（无字段名），无法用字段名确定性识别 scope，
    # 故对 zerozone 跳过 scope 字段强制；其余平台要求 query 必须 target-bound。
    if name != "zerozone":
        scope = {x.lower() for x in SCOPE_FIELDS}
        if not any(f.lower() in scope for f in fields):
            errors.append(f"{name} query missing target-bound scope (need one of {sorted(SCOPE_FIELDS)})")
    return errors


def validate_query_tasks(tasks: Any) -> list[str]:
    """在 schemas.validate_tasks 结构校验之上，补 query 字符串语法与 size 上限。

    仅针对 fofa/quake/zerozone/hunter 任务；dns/real_ip/alive_probe 不该出现在
    策略里（由上游结构校验拦截），这里只对测绘任务做 query 语法校验。
    """
    errors: list[str] = []
    if not isinstance(tasks, list):
        return ["tasks must be a list"]
    for index, task in enumerate(tasks):
        if not isinstance(task, dict):
            errors.append(f"tasks[{index}] must be an object")
            continue
        collector = str(task.get("collector") or "").strip().lower()
        if collector not in ALLOWED_COLLECTORS:
            errors.append(f"tasks[{index}]: collector must be one of {sorted(ALLOWED_COLLECTORS)}")
            continue
        for error in validate_query_syntax(collector, task.get("query")):
            errors.append(f"tasks[{index}]: {error}")
        size = task.get("size")
        if size is not None:
            try:
                if int(size) > MAX_QUERY_SIZE:
                    errors.append(f"tasks[{index}]: size must be clamped to {MAX_QUERY_SIZE} or less")
            except (TypeError, ValueError):
                errors.append(f"tasks[{index}]: size must be an integer")
    return errors


# ---------------------------------------------------------------------------
# 共用小工具
# ---------------------------------------------------------------------------
def _check_unit_interval(label: str, value: Any) -> list[str]:
    """数值必须是 [0,1] 区间内的 number。"""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return [f"{label} must be a number in [0,1]"]
    if number < 0.0 or number > 1.0:
        return [f"{label} must be in [0,1]"]
    return []


def _check_forbidden_fields(obj: dict[str, Any], label: str, errors: list[str]) -> None:
    """顶层 key 不得命中禁止字段集合（大小写不敏感）。"""
    for key in obj:
        if str(key).lower() in FORBIDDEN_TASK_FIELDS:
            errors.append(f"{label} has forbidden field: {key}")


def _check_forbidden_fields_recursive(obj: Any, label: str, errors: list[str]) -> None:
    """递归检查 AI 产物中是否出现禁止字段名。"""
    if isinstance(obj, dict):
        for key, value in obj.items():
            child_label = f"{label}.{key}"
            if str(key).lower() in FORBIDDEN_TASK_FIELDS:
                errors.append(f"{label} has forbidden field: {key}")
            _check_forbidden_fields_recursive(value, child_label, errors)
    elif isinstance(obj, list):
        for index, item in enumerate(obj):
            _check_forbidden_fields_recursive(item, f"{label}[{index}]", errors)


# ---------------------------------------------------------------------------
# target_intelligence -> target_profile
# ---------------------------------------------------------------------------
_PROFILE_STR_FIELDS = (
    "target_name", "official_name", "english_name", "target_type",
    "industry", "country", "region", "city", "official_website",
)
_PROFILE_LIST_FIELDS = (
    "root_domains", "aliases", "related_entities", "possible_subdomains",
    "possible_systems", "high_value_keywords", "identity_conflicts",
    "evidence_sources",
)


def validate_target_profile(profile: Any) -> list[str]:
    """校验 target_intelligence 输出的目标画像结构。

    注：`target_type` 在 SKILL.md 中是 examples 而非封闭枚举，故只校验类型，
    不强制取值，避免误杀合法的新目标类型。
    """
    if not isinstance(profile, dict):
        return ["target_profile must be an object"]
    errors: list[str] = []
    _check_forbidden_fields(profile, "target_profile", errors)
    for field_name in _PROFILE_STR_FIELDS:
        value = profile.get(field_name)
        if field_name in profile and value is not None and not isinstance(value, str):
            errors.append(f"target_profile.{field_name} must be a string")
    for field_name in _PROFILE_LIST_FIELDS:
        if field_name in profile and not isinstance(profile[field_name], list):
            errors.append(f"target_profile.{field_name} must be an array")
    if "confidence" in profile:
        errors.extend(_check_unit_interval("target_profile.confidence", profile["confidence"]))
    return errors


# ---------------------------------------------------------------------------
# asset_classification -> report semantic classification
# ---------------------------------------------------------------------------
_OWNERSHIP_VALUES = {"core", "secondary", "third_party", "unrelated"}
# 探测判不了时 AI 在待验证/低质量桶给的正交语义研判（不改确定性可达性分层）：
# likely_real=疑似真实可达服务 / likely_noise=疑似噪音 / needs_human=AI 也拿不准，待人工终裁
_REACHABILITY_VERDICTS = {"likely_real", "likely_noise", "needs_human"}


def validate_asset_classification(classification: Any) -> list[str]:
    """校验 asset_classification skill 输出。

    只做结构、枚举、范围、引用关系和禁止字段检查；不判断分类语义是否正确。
    """
    if not isinstance(classification, dict):
        return ["asset_classification must be an object"]
    errors: list[str] = []
    _check_forbidden_fields_recursive(classification, "asset_classification", errors)

    categories = classification.get("categories")
    assets = classification.get("assets")
    architecture = classification.get("architecture")
    sidestations = classification.get("sidestations", [])

    if not isinstance(categories, list):
        errors.append("asset_classification.categories must be an array")
        categories = []
    if not isinstance(assets, list):
        errors.append("asset_classification.assets must be an array")
        assets = []
    if not isinstance(architecture, dict):
        errors.append("asset_classification.architecture must be an object")
        architecture = {}
    if not isinstance(sidestations, list):
        errors.append("asset_classification.sidestations must be an array")

    category_ids: set[str] = set()
    for index, category in enumerate(categories):
        label = f"asset_classification.categories[{index}]"
        if not isinstance(category, dict):
            errors.append(f"{label} must be an object")
            continue
        cid = category.get("id")
        if not isinstance(cid, str) or not cid.strip():
            errors.append(f"{label}.id must be a non-empty string")
        elif cid in category_ids:
            errors.append(f"{label}.id must be unique: {cid}")
        else:
            category_ids.add(cid)
        if "name" in category and not isinstance(category.get("name"), str):
            errors.append(f"{label}.name must be a string")
        if "members" in category and not isinstance(category.get("members"), list):
            errors.append(f"{label}.members must be an array")
        if "rationale" in category and not isinstance(category.get("rationale"), str):
            errors.append(f"{label}.rationale must be a string")

    asset_values: set[str] = set()
    for index, asset in enumerate(assets):
        label = f"asset_classification.assets[{index}]"
        if not isinstance(asset, dict):
            errors.append(f"{label} must be an object")
            continue
        value = asset.get("asset")
        if not isinstance(value, str) or not value.strip():
            errors.append(f"{label}.asset must be a non-empty string")
        else:
            asset_values.add(value)
        category_id = asset.get("category_id")
        if not isinstance(category_id, str) or not category_id:
            errors.append(f"{label}.category_id must be a non-empty string")
        elif category_id not in category_ids:
            errors.append(f"{label}.category_id references unknown category: {category_id}")
        ownership = asset.get("ownership")
        if ownership not in _OWNERSHIP_VALUES:
            errors.append(f"{label}.ownership must be one of {sorted(_OWNERSHIP_VALUES)}")
        if "confidence" in asset:
            errors.extend(_check_unit_interval(f"{label}.confidence", asset["confidence"]))
        else:
            errors.append(f"{label}.confidence is required")
        if "reason" in asset and not isinstance(asset.get("reason"), str):
            errors.append(f"{label}.reason must be a string")
        verdict = asset.get("reachability_verdict")
        if verdict is not None and verdict not in _REACHABILITY_VERDICTS:
            errors.append(f"{label}.reachability_verdict must be one of {sorted(_REACHABILITY_VERDICTS)}")

    nodes = architecture.get("nodes") if isinstance(architecture, dict) else []
    edges = architecture.get("edges") if isinstance(architecture, dict) else []
    if not isinstance(nodes, list):
        errors.append("asset_classification.architecture.nodes must be an array")
        nodes = []
    if not isinstance(edges, list):
        errors.append("asset_classification.architecture.edges must be an array")
        edges = []

    node_ids: set[str] = set()
    for index, node in enumerate(nodes):
        label = f"asset_classification.architecture.nodes[{index}]"
        if not isinstance(node, dict):
            errors.append(f"{label} must be an object")
            continue
        node_id = node.get("id")
        if not isinstance(node_id, str) or not node_id.strip():
            errors.append(f"{label}.id must be a non-empty string")
        elif node_id in node_ids:
            errors.append(f"{label}.id must be unique: {node_id}")
        else:
            node_ids.add(node_id)
        if "label" in node and not isinstance(node.get("label"), str):
            errors.append(f"{label}.label must be a string")
        if "type" in node and not isinstance(node.get("type"), str):
            errors.append(f"{label}.type must be a string")

    valid_refs = set(node_ids) | {f"asset:{asset}" for asset in asset_values}
    for index, edge in enumerate(edges):
        label = f"asset_classification.architecture.edges[{index}]"
        if not isinstance(edge, dict):
            errors.append(f"{label} must be an object")
            continue
        for endpoint in ("from", "to"):
            ref = edge.get(endpoint)
            if not isinstance(ref, str) or not ref:
                errors.append(f"{label}.{endpoint} must be a non-empty string")
            elif ref not in valid_refs:
                errors.append(f"{label}.{endpoint} references unknown node or asset: {ref}")

    return errors


_RECON_REACH = {"confirmed", "pending", "low"}


def validate_recon(recon: Any) -> list[str]:
    """校验 recon.json（AI 可读测绘结果）结构：只做结构/枚举/类型/禁止字段检查。"""
    if not isinstance(recon, dict):
        return ["recon must be an object"]
    errors: list[str] = []
    _check_forbidden_fields_recursive(recon, "recon", errors)
    if not isinstance(recon.get("target"), str) or not str(recon.get("target") or "").strip():
        errors.append("recon.target must be a non-empty string")
    for field in ("infrastructure", "assets", "entry_points", "verification_tasks", "needs_human"):
        if not isinstance(recon.get(field), list):
            errors.append(f"recon.{field} must be an array")
    if not isinstance(recon.get("stats"), dict):
        errors.append("recon.stats must be an object")

    for index, asset in enumerate(recon.get("assets") or []):
        label = f"recon.assets[{index}]"
        if not isinstance(asset, dict):
            errors.append(f"{label} must be an object")
            continue
        if not isinstance(asset.get("host"), str) or not str(asset.get("host") or "").strip():
            errors.append(f"{label}.host must be a non-empty string")
        if asset.get("reachability") not in _RECON_REACH:
            errors.append(f"{label}.reachability must be one of {sorted(_RECON_REACH)}")
        verdict = asset.get("verdict")
        if verdict is not None and verdict not in _REACHABILITY_VERDICTS:
            errors.append(f"{label}.verdict must be one of {sorted(_REACHABILITY_VERDICTS)} or null")
        if "needs_human" in asset and not isinstance(asset.get("needs_human"), bool):
            errors.append(f"{label}.needs_human must be a boolean")
        if "entry_type" in asset and not isinstance(asset.get("entry_type"), list):
            errors.append(f"{label}.entry_type must be an array")
        if "evidence" in asset and not isinstance(asset.get("evidence"), dict):
            errors.append(f"{label}.evidence must be an object")

    for index, node in enumerate(recon.get("infrastructure") or []):
        label = f"recon.infrastructure[{index}]"
        if not isinstance(node, dict):
            errors.append(f"{label} must be an object")
            continue
        if not isinstance(node.get("ip"), str) or not str(node.get("ip") or "").strip():
            errors.append(f"{label}.ip must be a non-empty string")
        if "hosts" in node and not isinstance(node.get("hosts"), list):
            errors.append(f"{label}.hosts must be an array")

    return errors


# ---------------------------------------------------------------------------
# query_intelligence -> query_intents
# ---------------------------------------------------------------------------
_SCORE_DIMS = (
    "target_relevance", "false_positive_risk", "coverage",
    "platform_support", "query_cost", "verification_value", "final",
)


def validate_query_intents(obj: Any) -> list[str]:
    """校验 query_intelligence 输出。

    核心约束（SKILL.md）：每个 intent 必须带非空 scope（target-bound）；score 各维
    若提供须在 [0,1]。intent 类型不做封闭枚举强制（描述性字段，避免误报）。
    接受 {..., query_intents: [...]} 对象或直接的 intents 数组。
    """
    errors: list[str] = []
    if isinstance(obj, dict):
        _check_forbidden_fields(obj, "query_intents output", errors)
        intents = obj.get("query_intents")
    elif isinstance(obj, list):
        intents = obj
    else:
        return ["query_intents output must be an object or array"]
    if not isinstance(intents, list):
        errors.append("query_intents must be an array")
        return errors
    for index, intent in enumerate(intents):
        if not isinstance(intent, dict):
            errors.append(f"query_intents[{index}] must be an object")
            continue
        scope = intent.get("scope")
        if not isinstance(scope, dict) or not scope:
            errors.append(f"query_intents[{index}] missing non-empty scope (must be target-bound)")
        if "signals" in intent and not isinstance(intent["signals"], list):
            errors.append(f"query_intents[{index}].signals must be an array")
        if "platform_mapping" in intent and not isinstance(intent["platform_mapping"], list):
            errors.append(f"query_intents[{index}].platform_mapping must be an array")
        score = intent.get("score")
        if score is not None:
            if not isinstance(score, dict):
                errors.append(f"query_intents[{index}].score must be an object")
            else:
                for dim in _SCORE_DIMS:
                    if dim in score:
                        errors.extend(_check_unit_interval(f"query_intents[{index}].score.{dim}", score[dim]))
    return errors


# ---------------------------------------------------------------------------
# learning_profile -> 学习配置
# ---------------------------------------------------------------------------
_LEARNING_LIST_FIELDS = ("high_value_keywords", "keyword_candidates", "pattern_markers", "rationale")


def validate_learning_profile(obj: Any) -> list[str]:
    """校验 learning_profile 输出（对应 LearningConfig）。"""
    if not isinstance(obj, dict):
        return ["learning_profile must be an object"]
    errors: list[str] = []
    _check_forbidden_fields(obj, "learning_profile", errors)
    for field_name in _LEARNING_LIST_FIELDS:
        if field_name in obj and not isinstance(obj[field_name], list):
            errors.append(f"learning_profile.{field_name} must be an array")
    for field_name in ("default_pattern", "source"):
        value = obj.get(field_name)
        if field_name in obj and value is not None and not isinstance(value, str):
            errors.append(f"learning_profile.{field_name} must be a string")
    if "max_learned_keywords" in obj and obj["max_learned_keywords"] is not None:
        try:
            count = int(obj["max_learned_keywords"])
            if count < 1 or count > 50:
                errors.append("learning_profile.max_learned_keywords must be between 1 and 50")
        except (TypeError, ValueError):
            errors.append("learning_profile.max_learned_keywords must be an integer")
    return errors


# ---------------------------------------------------------------------------
# term_canonicalizer -> alias_map
# ---------------------------------------------------------------------------
def validate_alias_map(obj: Any) -> list[str]:
    """校验语义去重 alias_map 结构。

    形态：{field: {variant: {"canonical": str|null, "confidence": float}}}；
    variant 也可简写为字符串（隐含 confidence=1.0）。canonical 为 null 表示
    “保留为新词”，合法。
    """
    if not isinstance(obj, dict):
        return ["alias_map must be an object"]
    errors: list[str] = []
    for field_name, entries in obj.items():
        if not isinstance(entries, dict):
            errors.append(f"alias_map[{field_name!r}] must be an object of variant->spec")
            continue
        for variant, spec in entries.items():
            label = f"alias_map[{field_name!r}][{variant!r}]"
            if isinstance(spec, str):
                continue
            if not isinstance(spec, dict):
                errors.append(f"{label} must be a string or object")
                continue
            canonical = spec.get("canonical")
            if "canonical" in spec and canonical is not None and not isinstance(canonical, str):
                errors.append(f"{label}.canonical must be a string or null")
            if "confidence" in spec and spec["confidence"] is not None:
                errors.extend(_check_unit_interval(f"{label}.confidence", spec["confidence"]))
    return errors
