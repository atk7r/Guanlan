"""运行环境检测配置。"""

from __future__ import annotations

from pathlib import Path


MIN_PYTHON = (3, 10)
PROJECT_ROOT = Path(__file__).resolve().parents[1]
CACHE_DIR = PROJECT_ROOT / ".cache"
ENVIRONMENT_CACHE_PATH = CACHE_DIR / "environment_summary.json"
OUTPUT_DIR = PROJECT_ROOT / "output"

