"""运行配置和日志脱敏。

本模块只保存非 Secret 配置，例如超时、并发限制、限速间隔和 User-Agent。
具体采集凭证由对应 collector 在发起请求前动态读取，避免进入全局配置、
AI 工作流、日志或报告。
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Dict, Optional

from agents.collect_agent.config_loader import load_mode_config


SENSITIVE_NAMES = (
    "QUAKE_TOKEN",
    "FOFA_EMAIL",
    "FOFA_KEY",
    "QIANXIN_HUNTER_API_KEY",
    "QAX_HUNTER_API_KEY",
    "QIANXIN_HUNTER_KEY",
    "HUNTER_PROXY_USERNAME",
    "HUNTER_PROXY_PASSWORD",
    "HUNTER_PROXY_USER",
    "HUNTER_PROXY_PASS",
    "token",
    "key",
    "authorization",
    "api_key",
)


def mask_secret(value: Optional[str]) -> str:
    """把敏感值压缩成固定脱敏形式，避免完整值进入日志。"""
    if not value:
        return ""
    if len(value) <= 6:
        return "***"
    return f"{value[:2]}***{value[-2:]}"


def sanitize_log_text(text: str) -> str:
    """替换日志文本中常见的敏感字段名。"""
    sanitized = text
    for marker in ("Authorization", "X-QuakeToken", "X-Quake-Token", "Cookie", "token", "api_key", "password", "secret"):
        sanitized = sanitized.replace(marker, "[REDACTED_FIELD]")
    return sanitized


class SecretRedactionFilter(logging.Filter):
    """logging 过滤器：输出前统一清洗 msg 和 args。"""

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = sanitize_log_text(str(record.msg))
        if record.args:
            record.args = tuple(sanitize_log_text(str(arg)) for arg in record.args)
        return True


def setup_logging(level: str = "INFO") -> None:
    """初始化日志，并挂载全局脱敏过滤器。"""
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    logging.getLogger().addFilter(SecretRedactionFilter())


@dataclass(frozen=True)
class Settings:
    """采集运行参数；不承载任何本地采集凭证。"""

    timeout: float
    asset_timeout: float
    probe_workers: int
    enable_favicon: bool
    max_assets: int
    max_pages: int = 1
    user_agent: str = "osint-ai-collector/0.1"
    rate_limits: Dict[str, float] = field(default_factory=dict)
    concurrency_limits: Dict[str, int] = field(default_factory=dict)
    default_retries: int = 2
    default_backoff: float = 0.5

    @classmethod
    def from_env(cls) -> "Settings":
        """返回安全默认配置。

        方法名保留兼容旧调用，但这里不读取系统环境中的采集凭证。
        """
        return cls.from_mode("full")

    @classmethod
    def from_mode(cls, mode: str) -> "Settings":
        """Return non-secret runtime settings loaded from config.ini."""
        mode_config = load_mode_config(mode)
        return cls(
            timeout=mode_config.http_timeout,
            asset_timeout=mode_config.asset_timeout,
            probe_workers=mode_config.probe_workers,
            enable_favicon=mode_config.enable_favicon,
            max_assets=mode_config.max_assets,
            max_pages=mode_config.max_pages,
            user_agent="osint-ai-collector/0.1",
            rate_limits={
                "quake": 1.0,
                "fofa": 1.0,
                "zerozone": 1.0,
                "hunter": 2.0,
                "alive_probe": 0.1,
                "dns": 0.0,
                "real_ip": 0.0,
            },
            concurrency_limits={
                "alive_probe": mode_config.probe_workers,
                "dns": mode_config.probe_workers,
                "js": 30,
                "document": 30,
                "fofa": 2,
                "quake": 2,
                "zerozone": 2,
                "hunter": 1,
                "real_ip": mode_config.probe_workers,
                "ai_cleaner": 20,
            },
            default_retries=2,
            default_backoff=0.5,
        )

    def __post_init__(self) -> None:
        pass
