"""兼容入口。

真实统一 CLI 已迁移到 `apps.cli.main`。保留本模块是为了兼容旧的
`python -m osint_ai.main` 或外部引用。
"""

from __future__ import annotations

from apps.cli.main import main


if __name__ == "__main__":
    raise SystemExit(main())

