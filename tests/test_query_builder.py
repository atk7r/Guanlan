"""Unit tests for osint_ai.collectors.query_builder.

The query builder is pure rule-based mapping (intent filters -> collector
dialect), so its output is deterministic and fully unit-testable. These tests
lock the FOFA / Quake dialects and the intent-expansion contract.
"""

from __future__ import annotations

import unittest
from unittest.mock import patch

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

    def test_feature_store_fields(self) -> None:
        cases = {
            "product": 'app="nginx"',
            "app": 'app="nginx"',
            "icon_hash": 'icon_hash="12345"',
            "path": 'url="/login"',
            "url": 'url="/admin"',
            "header": 'header="x-powered-by"',
            "org": 'org="example"',
            "icp": 'icp="ICP"',
            "host": 'host="sso.a.com"',
            "banner": 'body="welcome"',
        }
        for field, expected in cases.items():
            with self.subTest(field=field):
                self.assertEqual(qb.build_query("fofa", {field: expected.split('"')[1]}), expected)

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

    def test_protocol_field_name(self) -> None:
        self.assertEqual(qb.build_query("quake", {"protocol": "https"}), 'protocol:"https"')

    def test_body_field_name(self) -> None:
        self.assertEqual(qb.build_query("quake", {"body": "hi"}), 'body:"hi"')

    def test_feature_store_fields(self) -> None:
        cases = {
            "product": 'product:"nginx"',
            "app": 'app:"nginx"',
            "icon_hash": 'favicon.hash:"12345"',
            "path": 'url:"/login"',
            "url": 'url:"/admin"',
            "header": 'header:"x-powered-by"',
            "org": 'org:"example"',
            "icp": 'icp:"ICP"',
            "host": 'host:"sso.a.com"',
            "banner": 'body:"welcome"',
        }
        values = {
            "product": "nginx",
            "app": "nginx",
            "icon_hash": "12345",
            "path": "/login",
            "url": "/admin",
            "header": "x-powered-by",
            "org": "example",
            "icp": "ICP",
            "host": "sso.a.com",
            "banner": "welcome",
        }
        for field, expected in cases.items():
            with self.subTest(field=field):
                self.assertEqual(qb.build_query("quake", {field: values[field]}), expected)

    def test_title_any_or_group(self) -> None:
        self.assertEqual(
            qb.build_query("quake", {"title_any": ["登录", "SSO"]}),
            '(title:"登录" OR title:"SSO")',
        )

    def test_multi_field_joined_with_and(self) -> None:
        query = qb.build_query("quake", {"domain": "a.com", "title_any": ["登录"]})
        self.assertEqual(query, 'domain:"a.com" AND (title:"登录")')


class ZerozoneDialectTests(unittest.TestCase):
    def test_domain_defaults_to_keyword_search(self) -> None:
        self.assertEqual(qb.build_query("zerozone", {"domain": "a.com"}), "a.com")

    def test_site_fields_use_zerozone_grammar(self) -> None:
        self.assertEqual(
            qb.build_query("zerozone", {"title": "Portal", "port": 443, "cert": "a.com"}),
            "title==Portal&&port=443&&ssl_info.detail==a.com",
        )

    def test_title_any_or_group(self) -> None:
        self.assertEqual(
            qb.build_query("zerozone", {"title_any": ["Login", "SSO"]}),
            "(title==Login||title==SSO)",
        )


class HunterDialectTests(unittest.TestCase):
    def test_domain_uses_hunter_domain_filter(self) -> None:
        self.assertEqual(qb.build_query("hunter", {"domain": "a.com"}), 'domain="a.com"')

    def test_multi_field_joined_with_and(self) -> None:
        self.assertEqual(
            qb.build_query("hunter", {"domain": "a.com", "port": 443}),
            'domain="a.com" and ip.port="443"',
        )

    def test_title_any_or_group(self) -> None:
        self.assertEqual(
            qb.build_query("hunter", {"title_any": ["Login", "SSO"]}),
            '(web.title="Login" or web.title="SSO")',
        )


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


@patch.dict("os.environ", {"ZEROZONE_KEY_ID": "", "QIANXIN_HUNTER_API_KEY": ""})
class ExpandIntentTests(unittest.TestCase):
    def test_default_collectors_are_fofa_and_quake_without_key(self) -> None:
        tasks = qb.expand_intent({"filters": {"domain": "a.com"}})
        self.assertEqual([t["collector"] for t in tasks], ["fofa", "quake"])

    @patch.dict("os.environ", {"ZEROZONE_KEY_ID": "demo-key"})
    def test_default_does_not_include_zerozone_when_key_configured(self) -> None:
        tasks = qb.expand_intent({"filters": {"domain": "a.com"}})
        self.assertEqual([t["collector"] for t in tasks], ["fofa", "quake"])

    @patch.dict("os.environ", {"QIANXIN_HUNTER_API_KEY": "demo-key"})
    def test_default_does_not_include_hunter_when_key_configured(self) -> None:
        tasks = qb.expand_intent({"filters": {"domain": "a.com"}})
        self.assertEqual([t["collector"] for t in tasks], ["fofa", "quake"])

    @patch.dict("os.environ", {"ZEROZONE_KEY_ID": "demo-zone", "QIANXIN_HUNTER_API_KEY": "demo-hunter"})
    def test_default_stays_primary_mapping_when_optional_keys_configured(self) -> None:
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

    def test_zerozone_can_be_requested_explicitly(self) -> None:
        tasks = qb.expand_intent({"filters": {"domain": "a.com"}}, collectors=["zerozone"])
        self.assertEqual(tasks[0]["collector"], "zerozone")
        self.assertEqual(tasks[0]["query"], "a.com")

    def test_hunter_can_be_requested_explicitly(self) -> None:
        tasks = qb.expand_intent({"filters": {"domain": "a.com"}}, collectors=["hunter"])
        self.assertEqual(tasks[0]["collector"], "hunter")
        self.assertEqual(tasks[0]["query"], 'domain="a.com"')

    @patch.dict("os.environ", {"ZEROZONE_KEY_ID": "demo-key"})
    def test_zerozone_org_intents_expand_separately(self) -> None:
        tasks = qb.expand_zerozone_org_intents(
            [
                {
                    "purpose": "组织攻击面",
                    "filters": {
                        "domain": "a.com",
                        "org": "Example Inc",
                        "title_any": ["SSO"],
                    },
                }
            ]
        )
        self.assertTrue(tasks)
        self.assertEqual({task["collector"] for task in tasks}, {"zerozone"})
        self.assertIn("a.com", [task["query"] for task in tasks])
        self.assertIn("Example Inc", [task["query"] for task in tasks])
        self.assertTrue(all(task["source_role"] == "organization_attack_surface" for task in tasks))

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
        self.assertIn("zerozone", collectors)
        self.assertIn("hunter", collectors)


if __name__ == "__main__":
    unittest.main()
