"""Unit tests for osint_ai.collectors.query_builder.

The query builder is pure rule-based mapping (intent filters -> collector
dialect), so its output is deterministic and fully unit-testable. These tests
lock the FOFA / Quake dialects and the intent-expansion contract.
"""

from __future__ import annotations

import unittest

from osint_ai.collectors import query_builder as qb


class FofaDialectTests(unittest.TestCase):
    def test_single_field(self) -> None:
        self.assertEqual(qb.build_query("fofa", {"domain": "a.com"}), 'domain="a.com"')

    def test_port_is_quoted(self) -> None:
        self.assertEqual(qb.build_query("fofa", {"port": 443}), 'port="443"')

    def test_protocol_field_name(self) -> None:
        self.assertEqual(qb.build_query("fofa", {"protocol": "https"}), 'protocol="https"')

    def test_body_field_name(self) -> None:
        self.assertEqual(qb.build_query("fofa", {"body": "hi"}), 'body="hi"')

    def test_title_any_or_group(self) -> None:
        self.assertEqual(
            qb.build_query("fofa", {"title_any": ["登录", "SSO"]}),
            '(title="登录" || title="SSO")',
        )

    def test_title_list_behaves_like_title_any(self) -> None:
        self.assertEqual(
            qb.build_query("fofa", {"title": ["a", "b"]}),
            '(title="a" || title="b")',
        )

    def test_multi_field_joined_with_and(self) -> None:
        # dict insertion order is preserved -> deterministic output
        query = qb.build_query("fofa", {"domain": "a.com", "title_any": ["登录"]})
        self.assertEqual(query, 'domain="a.com" && (title="登录")')


class QuakeDialectTests(unittest.TestCase):
    def test_single_field(self) -> None:
        self.assertEqual(qb.build_query("quake", {"domain": "a.com"}), 'domain:"a.com"')

    def test_port_is_unquoted(self) -> None:
        self.assertEqual(qb.build_query("quake", {"port": 443}), "port:443")

    def test_protocol_maps_to_service(self) -> None:
        self.assertEqual(qb.build_query("quake", {"protocol": "https"}), 'service:"https"')

    def test_body_maps_to_response(self) -> None:
        self.assertEqual(qb.build_query("quake", {"body": "hi"}), 'response:"hi"')

    def test_title_any_or_group(self) -> None:
        self.assertEqual(
            qb.build_query("quake", {"title_any": ["登录", "SSO"]}),
            '(title:"登录" OR title:"SSO")',
        )

    def test_multi_field_joined_with_and(self) -> None:
        query = qb.build_query("quake", {"domain": "a.com", "title_any": ["登录"]})
        self.assertEqual(query, 'domain:"a.com" AND (title:"登录")')


class BuildQueryErrorTests(unittest.TestCase):
    def test_unknown_collector(self) -> None:
        with self.assertRaises(ValueError):
            qb.build_query("shodan", {"domain": "a.com"})

    def test_empty_filters(self) -> None:
        with self.assertRaises(ValueError):
            qb.build_query("fofa", {})

    def test_unsupported_filter_key(self) -> None:
        with self.assertRaises(ValueError):
            qb.build_query("fofa", {"nonexistent": "x"})


class ExpandIntentTests(unittest.TestCase):
    def test_default_collectors_are_fofa_and_quake(self) -> None:
        tasks = qb.expand_intent({"filters": {"domain": "a.com"}})
        self.assertEqual([t["collector"] for t in tasks], ["fofa", "quake"])

    def test_carries_size_priority_and_purpose(self) -> None:
        intent = {
            "purpose": "主域名测绘",
            "priority": "high",
            "size": 50,
            "filters": {"domain": "a.com"},
        }
        tasks = qb.expand_intent(intent)
        for task in tasks:
            self.assertEqual(task["size"], 50)
            self.assertEqual(task["priority"], "high")
            self.assertEqual(task["purpose"], "主域名测绘")

    def test_defaults_when_fields_missing(self) -> None:
        task = qb.expand_intent({"filters": {"domain": "a.com"}})[0]
        self.assertEqual(task["size"], 100)
        self.assertEqual(task["priority"], "medium")
        self.assertNotIn("purpose", task)

    def test_explicit_collector_subset(self) -> None:
        tasks = qb.expand_intent({"filters": {"domain": "a.com"}}, collectors=["fofa"])
        self.assertEqual([t["collector"] for t in tasks], ["fofa"])

    def test_expand_intents_flattens_all(self) -> None:
        intents = [
            {"filters": {"domain": "a.com"}},
            {"filters": {"domain": "b.com"}},
        ]
        tasks = qb.expand_intents(intents)
        self.assertEqual(len(tasks), 4)  # 2 intents x (fofa, quake)


class RegisterTests(unittest.TestCase):
    def tearDown(self) -> None:
        qb._BUILDERS.pop("dummy", None)

    def test_register_adds_dialect(self) -> None:
        @qb.register("dummy")
        def _build_dummy(filters):  # noqa: ANN001
            return ",".join(f"{k}={v}" for k, v in filters.items())

        self.assertIn("dummy", qb.supported_collectors())
        self.assertEqual(qb.build_query("dummy", {"domain": "a.com"}), "domain=a.com")

    def test_supported_collectors_sorted(self) -> None:
        collectors = qb.supported_collectors()
        self.assertEqual(collectors, sorted(collectors))
        self.assertIn("fofa", collectors)
        self.assertIn("quake", collectors)


if __name__ == "__main__":
    unittest.main()
