"""AI 输出确定性校验层测试。"""

from __future__ import annotations

import unittest

from osint_ai.ai.ai_output_validation import (
    validate_alias_map,
    validate_learning_profile,
    validate_query_intents,
    validate_query_syntax,
    validate_query_tasks,
    validate_target_profile,
)


class ValidateQuerySyntaxTests(unittest.TestCase):
    def test_valid_fofa_query_passes(self) -> None:
        self.assertEqual(validate_query_syntax("fofa", 'domain="pku.edu.cn"'), [])

    def test_valid_quake_query_with_group_passes(self) -> None:
        query = 'domain:"pku.edu.cn" AND (title:"登录" OR title:"SSO")'
        self.assertEqual(validate_query_syntax("quake", query), [])

    def test_valid_hunter_dotted_field_passes(self) -> None:
        query = 'domain="pku.edu.cn" and web.title="统一身份认证"'
        self.assertEqual(validate_query_syntax("hunter", query), [])

    def test_zerozone_bare_domain_passes(self) -> None:
        # 0.zone domain 是裸值，且豁免 scope 强制。
        self.assertEqual(validate_query_syntax("zerozone", "pku.edu.cn&&title==登录"), [])

    def test_unbalanced_quote_detected(self) -> None:
        errors = validate_query_syntax("fofa", 'domain="pku.edu.cn && title="统一身份认证"')
        self.assertTrue(any("unbalanced quotes" in e for e in errors))

    def test_missing_closing_quote_detected(self) -> None:
        # 用户提的场景：AI 漏了一个闭合引号。
        errors = validate_query_syntax("fofa", 'domain="pku.edu.cn" && title="统一身份认证')
        self.assertTrue(any("unbalanced quotes" in e for e in errors))

    def test_unbalanced_parens_detected(self) -> None:
        errors = validate_query_syntax("quake", 'domain:"x" AND (title:"a"')
        self.assertTrue(any("unbalanced parentheses" in e for e in errors))

    def test_unknown_field_detected(self) -> None:
        errors = validate_query_syntax("fofa", 'bogus="x" && domain="pku.edu.cn"')
        self.assertTrue(any("unknown field" in e for e in errors))

    def test_missing_scope_detected(self) -> None:
        errors = validate_query_syntax("fofa", 'title="登录"')
        self.assertTrue(any("missing target-bound scope" in e for e in errors))

    def test_empty_query_detected(self) -> None:
        self.assertTrue(validate_query_syntax("fofa", ""))
        self.assertTrue(validate_query_syntax("fofa", None))

    def test_unknown_collector_detected(self) -> None:
        self.assertTrue(validate_query_syntax("shodan", 'domain="x"'))


class ValidateQueryTasksTests(unittest.TestCase):
    def test_valid_tasks_pass(self) -> None:
        tasks = [
            {"collector": "fofa", "query": 'domain="pku.edu.cn"', "size": 100},
            {"collector": "quake", "query": 'domain:"pku.edu.cn"', "size": 50},
        ]
        self.assertEqual(validate_query_tasks(tasks), [])

    def test_bad_query_reports_with_index(self) -> None:
        tasks = [{"collector": "fofa", "query": 'domain="x'}]
        errors = validate_query_tasks(tasks)
        self.assertTrue(any(e.startswith("tasks[0]:") for e in errors))

    def test_size_over_limit_detected(self) -> None:
        tasks = [{"collector": "fofa", "query": 'domain="pku.edu.cn"', "size": 500}]
        errors = validate_query_tasks(tasks)
        self.assertTrue(any("size must be clamped" in e for e in errors))

    def test_non_mapping_collector_rejected(self) -> None:
        # 策略任务只允许测绘 query collector；dns/real_ip 由 collect verify 阶段内部执行。
        tasks = [{"collector": "dns", "target": "pku.edu.cn"}]
        errors = validate_query_tasks(tasks)
        self.assertTrue(any("collector must be one of" in e for e in errors))


class ValidateTargetProfileTests(unittest.TestCase):
    def test_valid_profile_passes(self) -> None:
        profile = {
            "target_name": "example.edu.cn",
            "target_type": "university",
            "root_domains": ["example.edu.cn"],
            "confidence": 0.8,
        }
        self.assertEqual(validate_target_profile(profile), [])

    def test_non_object_rejected(self) -> None:
        self.assertTrue(validate_target_profile("nope"))

    def test_confidence_out_of_range_detected(self) -> None:
        errors = validate_target_profile({"confidence": 1.5})
        self.assertTrue(any("[0,1]" in e for e in errors))

    def test_list_field_wrong_type_detected(self) -> None:
        errors = validate_target_profile({"root_domains": "example.edu.cn"})
        self.assertTrue(any("root_domains" in e for e in errors))

    def test_forbidden_field_detected(self) -> None:
        errors = validate_target_profile({"token": "secret"})
        self.assertTrue(any("forbidden field" in e for e in errors))


class ValidateQueryIntentsTests(unittest.TestCase):
    def test_valid_intents_pass(self) -> None:
        obj = {
            "query_intents": [
                {
                    "intent": "domain_discovery",
                    "scope": {"domain": "example.edu.cn"},
                    "signals": [],
                    "score": {"final": 0.9, "coverage": 0.5},
                }
            ]
        }
        self.assertEqual(validate_query_intents(obj), [])

    def test_bare_list_accepted(self) -> None:
        self.assertEqual(validate_query_intents([{"scope": {"domain": "x"}}]), [])

    def test_missing_scope_detected(self) -> None:
        errors = validate_query_intents({"query_intents": [{"intent": "x"}]})
        self.assertTrue(any("missing non-empty scope" in e for e in errors))

    def test_score_out_of_range_detected(self) -> None:
        obj = {"query_intents": [{"scope": {"domain": "x"}, "score": {"final": 2.0}}]}
        errors = validate_query_intents(obj)
        self.assertTrue(any("score.final" in e for e in errors))

    def test_non_object_rejected(self) -> None:
        self.assertTrue(validate_query_intents("nope"))


class ValidateLearningProfileTests(unittest.TestCase):
    def test_valid_profile_passes(self) -> None:
        obj = {
            "high_value_keywords": ["sso"],
            "keyword_candidates": ["vpn"],
            "pattern_markers": [],
            "default_pattern": "general_domain_scope",
            "max_learned_keywords": 20,
            "source": "ai_skill",
            "rationale": ["原因"],
        }
        self.assertEqual(validate_learning_profile(obj), [])

    def test_max_keywords_out_of_range_detected(self) -> None:
        errors = validate_learning_profile({"max_learned_keywords": 999})
        self.assertTrue(any("between 1 and 50" in e for e in errors))

    def test_list_field_wrong_type_detected(self) -> None:
        errors = validate_learning_profile({"high_value_keywords": "sso"})
        self.assertTrue(any("high_value_keywords" in e for e in errors))


class ValidateAliasMapTests(unittest.TestCase):
    def test_valid_alias_map_passes(self) -> None:
        alias_map = {
            "title": {
                "统一身份认证": {"canonical": "统一认证", "confidence": 0.92},
                "统一认证门户": "统一认证",
            }
        }
        self.assertEqual(validate_alias_map(alias_map), [])

    def test_null_canonical_allowed(self) -> None:
        alias_map = {"title": {"新词": {"canonical": None, "confidence": 0.0}}}
        self.assertEqual(validate_alias_map(alias_map), [])

    def test_confidence_out_of_range_detected(self) -> None:
        alias_map = {"title": {"x": {"canonical": "y", "confidence": 1.4}}}
        errors = validate_alias_map(alias_map)
        self.assertTrue(any("confidence" in e for e in errors))

    def test_bad_entries_type_detected(self) -> None:
        errors = validate_alias_map({"title": ["not", "a", "dict"]})
        self.assertTrue(any("variant->spec" in e for e in errors))


class StrategyBridgeIntegrationTests(unittest.TestCase):
    """两份 strategy_bridge（workflow 走 osint_ai.ai 版，MCP 走 agents 版）都必须
    在入队前拦下坏 query，防止两份实现漂移。"""

    BAD = [{"collector": "fofa", "query": 'domain="pku.edu.cn'}]  # 漏闭合引号
    GOOD = [{"collector": "fofa", "query": 'domain="pku.edu.cn"', "size": 100}]

    def test_osint_ai_bridge_rejects_bad_query(self) -> None:
        from osint_ai.ai.strategy_bridge import validate_strategy_tasks
        with self.assertRaises(ValueError):
            validate_strategy_tasks(self.BAD)

    def test_agents_bridge_rejects_bad_query(self) -> None:
        from agents.strategy_agent.strategy_bridge import validate_strategy_tasks
        with self.assertRaises(ValueError):
            validate_strategy_tasks(self.BAD)

    def test_both_bridges_accept_valid_query(self) -> None:
        from agents.strategy_agent.strategy_bridge import validate_strategy_tasks as agents_validate
        from osint_ai.ai.strategy_bridge import validate_strategy_tasks as ai_validate
        self.assertTrue(ai_validate(self.GOOD))
        self.assertTrue(agents_validate(self.GOOD))


if __name__ == "__main__":
    unittest.main()
