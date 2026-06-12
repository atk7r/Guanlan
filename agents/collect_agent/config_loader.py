"""collect_agent 配置读取。"""

from __future__ import annotations

import configparser
import logging
import os
from dataclasses import dataclass
from pathlib import Path


logger = logging.getLogger(__name__)

VALID_MODES = {"full", "dev"}
PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "apps" / "config" / "config.ini"

# Hunter 代理连接信息优先从环境变量读取，避免把代理地址 / 账号 / 密码明文写进
# 仓库内的 config.ini。config.ini 仅保留 enabled / scheme，并作为旧配置的兼容兜底。
HUNTER_PROXY_HOST_ENV = ("HUNTER_PROXY_HOST",)
HUNTER_PROXY_PORT_ENV = ("HUNTER_PROXY_PORT",)
HUNTER_PROXY_USERNAME_ENV = ("HUNTER_PROXY_USERNAME", "HUNTER_PROXY_USER")
HUNTER_PROXY_PASSWORD_ENV = ("HUNTER_PROXY_PASSWORD", "HUNTER_PROXY_PASS")


@dataclass(frozen=True)
class CollectModeConfig:
    """Runtime knobs for one collect mode."""

    mode: str
    probe_workers: int
    http_timeout: float
    asset_timeout: float
    enable_favicon: bool
    max_assets: int
    max_pages: int = 1


@dataclass(frozen=True)
class CollectAgentConfig:
    """Central collect_agent config loaded from config.ini."""

    dev: bool
    dev_mode: CollectModeConfig
    full_mode: CollectModeConfig

    def mode_config(self, mode: str) -> CollectModeConfig:
        if mode == "dev":
            return self.dev_mode
        if mode == "full":
            return self.full_mode
        raise ValueError("mode must be full or dev")


@dataclass(frozen=True)
class Socks5ProxyConfig:
    """SOCKS5 proxy settings for collectors that explicitly opt in."""

    enabled: bool
    scheme: str = "socks5"
    host: str = "127.0.0.1"
    port: int = 1080
    username: str = ""
    password: str = ""


def load_collect_agent_config(config_path: str | Path = DEFAULT_CONFIG_PATH) -> CollectAgentConfig:
    """Load collect_agent config in one place; callers must not use configparser directly."""
    parser = _read_parser(config_path)
    return CollectAgentConfig(
        dev=parser.getboolean("collect_agent", "dev"),
        dev_mode=_load_mode_config(parser, "dev"),
        full_mode=_load_mode_config(parser, "full"),
    )


def is_dev_locked(config_path: str | Path = DEFAULT_CONFIG_PATH) -> bool:
    """读取 config.ini 中的 collect_agent.dev 开关。

    当 dev=true 时，项目处于轻量验证模式，禁止进入 full 采集。
    这个限制用于防止 Claude Code 在用户只给出目标名称时误触发重采集流程。
    """
    return load_collect_agent_config(config_path).dev


def resolve_mode(config_path: str | Path = DEFAULT_CONFIG_PATH) -> str:
    """Resolve the active collect mode from config.ini."""
    return "dev" if load_collect_agent_config(config_path).dev else "full"


def is_auto_learn_enabled(config_path: str | Path = DEFAULT_CONFIG_PATH) -> bool:
    """读取 config.ini 中的 [learning] auto_learn，缺省 False。

    控制采集结束后是否在 CLI 编排层自动触发 learning/memory。仅作用于 CLI
    （main.py）；run_collect_workflow 与 MCP run_collect 始终保持纯采集，不受此开关影响。
    """
    return _read_parser(config_path).getboolean("learning", "auto_learn", fallback=False)


def load_hunter_proxy_config(config_path: str | Path = DEFAULT_CONFIG_PATH) -> Socks5ProxyConfig:
    """Load Hunter's optional SOCKS5 proxy config.

    The proxy module is collector-agnostic, but this config gate is currently
    only consumed by the Hunter collector.

    代理地址 / 端口 / 账号 / 密码优先从环境变量读取（见 HUNTER_PROXY_* 常量），
    避免敏感信息进入仓库内的 config.ini；config.ini 中的同名字段仅作兼容兜底。
    """
    parser = _read_parser(config_path)
    section = "proxy.hunter"
    has_section = parser.has_section(section)
    enabled = parser.getboolean(section, "enabled", fallback=False) if has_section else False
    if not enabled:
        return Socks5ProxyConfig(enabled=False)

    host = _env_first(HUNTER_PROXY_HOST_ENV)
    if not host and has_section:
        host = parser.get(section, "host", fallback="").strip()
    if not host:
        # enabled=true 但拿不到代理地址：直连而不是卡在无效代理上，仅告警提示配置环境变量。
        logger.warning("Hunter 代理已启用但未提供 HUNTER_PROXY_HOST，已回退为直连")
        return Socks5ProxyConfig(enabled=False)

    config = Socks5ProxyConfig(
        enabled=True,
        scheme=parser.get(section, "scheme", fallback="socks5") if has_section else "socks5",
        host=host,
        port=_resolve_proxy_port(parser, section, has_section),
        username=_env_first(HUNTER_PROXY_USERNAME_ENV) or (parser.get(section, "username", fallback="") if has_section else ""),
        password=_env_first(HUNTER_PROXY_PASSWORD_ENV) or (parser.get(section, "password", fallback="") if has_section else ""),
    )
    _validate_proxy_config(config)
    return config


def _env_first(names: tuple[str, ...]) -> str:
    """返回第一个非空环境变量值（去除首尾空白），都没有则返回空串。"""
    for name in names:
        value = os.getenv(name)
        if value and value.strip():
            return value.strip()
    return ""


def _resolve_proxy_port(parser: configparser.ConfigParser, section: str, has_section: bool) -> int:
    env_value = _env_first(HUNTER_PROXY_PORT_ENV)
    if env_value:
        try:
            return int(env_value)
        except ValueError as exc:
            raise ValueError("HUNTER_PROXY_PORT must be an integer") from exc
    if has_section:
        return parser.getint(section, "port", fallback=1080)
    return 1080


def load_mode_config(mode: str, config_path: str | Path = DEFAULT_CONFIG_PATH) -> CollectModeConfig:
    """Load the finalized per-mode runtime config."""
    normalized = mode.strip().lower()
    if normalized not in VALID_MODES:
        raise ValueError("mode must be full or dev")
    return load_collect_agent_config(config_path).mode_config(normalized)


def _read_parser(config_path: str | Path) -> configparser.ConfigParser:
    parser = configparser.ConfigParser()
    requested = Path(config_path).expanduser()
    paths = [requested]
    if not requested.is_absolute():
        paths.append(PROJECT_ROOT / requested)
    paths.append(PROJECT_ROOT / "config.ini")
    loaded = parser.read([path.as_posix() for path in paths], encoding="utf-8")
    if not loaded:
        raise FileNotFoundError("config.ini not found")
    return parser


def _load_mode_config(parser: configparser.ConfigParser, mode: str) -> CollectModeConfig:
    section = f"collect_agent.{mode}"
    if not parser.has_section(section):
        raise ValueError(f"missing config section: {section}")
    config = CollectModeConfig(
        mode=mode,
        probe_workers=parser.getint(section, "probe_workers"),
        http_timeout=parser.getfloat(section, "http_timeout"),
        asset_timeout=parser.getfloat(section, "asset_timeout"),
        enable_favicon=parser.getboolean(section, "enable_favicon"),
        max_assets=parser.getint(section, "max_assets"),
        max_pages=parser.getint(section, "max_pages", fallback=1),
    )
    _validate_mode_config(config)
    return config


def _validate_mode_config(config: CollectModeConfig) -> None:
    if config.probe_workers < 1:
        raise ValueError(f"{config.mode}.probe_workers must be >= 1")
    if config.http_timeout <= 0:
        raise ValueError(f"{config.mode}.http_timeout must be positive")
    if config.asset_timeout <= 0:
        raise ValueError(f"{config.mode}.asset_timeout must be positive")
    if config.max_assets < 1:
        raise ValueError(f"{config.mode}.max_assets must be >= 1")
    if config.max_pages < 1:
        raise ValueError(f"{config.mode}.max_pages must be >= 1")


def _validate_proxy_config(config: Socks5ProxyConfig) -> None:
    if not config.enabled:
        return
    if config.scheme not in {"socks5", "socks5h"}:
        raise ValueError("proxy.hunter.scheme must be socks5 or socks5h")
    if not config.host.strip():
        raise ValueError("proxy.hunter.host is required when enabled")
    if config.port < 1 or config.port > 65535:
        raise ValueError("proxy.hunter.port must be between 1 and 65535")

