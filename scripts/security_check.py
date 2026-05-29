"""安全边界自检脚本。

扫描 Skill、AI 工作流和策略目录，确保这些区域没有出现凭证读取或请求
鉴权相关字符串。collector 目录不在扫描范围内，因为采集器是唯一允许
按需使用本地凭证的边界。
"""

from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCAN_DIRS = [
    ROOT / "osint_ai" / "skills",
    ROOT / "osint_ai" / "ai",
    ROOT / "osint_ai" / "strategies",
    ROOT / "strategies",
]

FORBIDDEN_PATTERNS = [
    "os.getenv",
    "load_dotenv",
    "QUAKE_TOKEN",
    "FOFA_KEY",
    "FOFA_EMAIL",
    "Authorization",
    "X-QuakeToken",
]


def main() -> int:
    """执行扫描并返回进程退出码。"""
    findings: list[str] = []
    for directory in SCAN_DIRS:
        if not directory.exists():
            continue
        for path in directory.rglob("*"):
            if not path.is_file():
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for pattern in FORBIDDEN_PATTERNS:
                if pattern in text:
                    rel = path.relative_to(ROOT).as_posix()
                    findings.append(f"{rel}: forbidden pattern {pattern}")

    if findings:
        print("SECURITY CHECK FAILED")
        for finding in findings:
            print(finding)
        return 1
    print("SECURITY CHECK OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
