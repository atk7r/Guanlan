"""CLI 采集后自动学习开关的离线覆盖。"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agents.collect_agent.config_loader import is_auto_learn_enabled
from apps.cli import main as cli_main


def _write_config(body: str) -> Path:
    tmp = tempfile.NamedTemporaryFile("w", suffix=".ini", delete=False, encoding="utf-8")
    tmp.write(body)
    tmp.close()
    return Path(tmp.name)


class AutoLearnConfigTests(unittest.TestCase):
    def test_auto_learn_true(self) -> None:
        path = _write_config("[learning]\nauto_learn = true\n")
        self.addCleanup(path.unlink)
        self.assertTrue(is_auto_learn_enabled(path))

    def test_auto_learn_false(self) -> None:
        path = _write_config("[learning]\nauto_learn = false\n")
        self.addCleanup(path.unlink)
        self.assertFalse(is_auto_learn_enabled(path))

    def test_auto_learn_missing_section_defaults_false(self) -> None:
        path = _write_config("[collect_agent]\ndev = true\n")
        self.addCleanup(path.unlink)
        self.assertFalse(is_auto_learn_enabled(path))


class AutoLearnHelperTests(unittest.TestCase):
    def test_full_path_invokes_learning(self) -> None:
        calls: list[dict[str, object]] = []

        def _fake(**kwargs: object) -> dict[str, object]:
            calls.append(kwargs)
            return {"lesson_count": 2, "summary_path": "summary.txt"}

        with patch.object(cli_main, "run_learning_workflow", _fake):
            cli_main._auto_learn("pku.edu.cn", "education", {"collect_result": "output/collect_agent/full_results/x.json"})

        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["target"], "pku.edu.cn")
        self.assertEqual(calls[0]["target_type"], "education")
        self.assertEqual(calls[0]["collect_result_path"], "output/collect_agent/full_results/x.json")

    def test_dev_path_used_when_no_full_path(self) -> None:
        calls: list[dict[str, object]] = []

        with patch.object(cli_main, "run_learning_workflow", lambda **kw: calls.append(kw) or {"lesson_count": 0, "summary_path": "s"}):
            cli_main._auto_learn("x.edu", None, {"dev_result": "output/collect_agent/dev_results/x.json"})

        self.assertEqual(calls[0]["collect_result_path"], "output/collect_agent/dev_results/x.json")
        self.assertEqual(calls[0]["target_type"], "generic")

    def test_missing_target_is_noop(self) -> None:
        with patch.object(cli_main, "run_learning_workflow", side_effect=AssertionError("should not run")):
            cli_main._auto_learn(None, "education", {"collect_result": "x.json"})

    def test_missing_collect_path_is_noop(self) -> None:
        with patch.object(cli_main, "run_learning_workflow", side_effect=AssertionError("should not run")):
            cli_main._auto_learn("x.edu", "education", {})

    def test_learning_failure_does_not_raise(self) -> None:
        def _boom(**kwargs: object) -> dict[str, object]:
            raise RuntimeError("learning broke")

        with patch.object(cli_main, "run_learning_workflow", _boom):
            # 不应抛出：学习失败只告警，不影响采集。
            cli_main._auto_learn("x.edu", "education", {"collect_result": "x.json"})


if __name__ == "__main__":
    unittest.main()
