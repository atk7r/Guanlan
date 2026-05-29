"""项目根入口。

保留这个薄入口是为了让用户可以直接运行 `python main.py`，真实 CLI
实现集中在 `apps.cli.main` 中，便于测试和复用。
"""

from apps.cli.main import main


if __name__ == "__main__":
    raise SystemExit(main())
