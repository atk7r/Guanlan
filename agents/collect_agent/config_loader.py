"""collect_agent 配置读取。"""

from __future__ import annotations

import configparser
from dataclasses import dataclass
from pathlib import Path


VALID_MODES = {"full", "dev"}
PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "apps" / "config" / "config.ini"


@dataclass(frozen=True)
class CollectModeConfig:
    """Runtime knobs for one collect mode."""

    mode: str
    probe_workers: int
    http_timeout: float
    asset_timeout: float
    enable_favicon: bool
    max_assets: int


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
    """
    parser = _read_parser(config_path)
    section = "proxy.hunter"
    if not parser.has_section(section):
        return Socks5ProxyConfig(enabled=False)
    config = Socks5ProxyConfig(
        enabled=parser.getboolean(section, "enabled", fallback=False),
        scheme=parser.get(section, "scheme", fallback="socks5"),
        host=parser.get(section, "host", fallback="127.0.0.1"),
        port=parser.getint(section, "port", fallback=1080),
        username=parser.get(section, "username", fallback=""),
        password=parser.get(section, "password", fallback=""),
    )
    _validate_proxy_config(config)
    return config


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


def _validate_proxy_config(config: Socks5ProxyConfig) -> None:
    if not config.enabled:
        return
    if config.scheme not in {"socks5", "socks5h"}:
        raise ValueError("proxy.hunter.scheme must be socks5 or socks5h")
    if not config.host.strip():
        raise ValueError("proxy.hunter.host is required when enabled")
    if config.port < 1 or config.port > 65535:
        raise ValueError("proxy.hunter.port must be between 1 and 65535")

