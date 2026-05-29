"""Build a GitHub-ready source package.

The package intentionally excludes local runtime output, generated strategies,
target profiles, caches, virtual environments, IDE files and possible secrets.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile


ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
PACKAGE_PREFIX = "osint_ai"

EXCLUDE_DIRS = {
    ".cache",
    ".claude",
    ".git",
    ".idea",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    ".venv",
    ".vscode",
    "Lib",
    "Scripts",
    "Include",
    "__pycache__",
    "output",
    "profiles",
    "strategies",
    "examples",
    "dist",
    "logs",
    "tmp",
    "cache",
}

EXCLUDE_FILES = {
    ".mcp.json",
    "pyvenv.cfg",
    "edu.txt",
}

EXCLUDE_SUFFIXES = {
    ".pyc",
    ".pyo",
    ".pyd",
    ".tmp",
    ".cache",
    ".sqlite",
    ".db",
    ".log",
    ".key",
    ".pem",
    ".p12",
    ".pfx",
}

EXCLUDE_NAMES = {
    ".env",
}
ALLOW_SCRIPT_FILES = {
    "build_github_package.py",
    "security_check.py",
}


def build_package() -> dict[str, object]:
    """Create the source package and return a JSON-serializable summary."""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    DIST.mkdir(parents=True, exist_ok=True)
    archive_path = DIST / f"osint_ai_github_source_{timestamp}.zip"
    files = list(_iter_package_files())

    with ZipFile(archive_path, "w", compression=ZIP_DEFLATED) as zip_file:
        for path in files:
            arcname = Path(PACKAGE_PREFIX) / _archive_relative_path(path.relative_to(ROOT))
            zip_file.write(path, arcname.as_posix())

    manifest = {
        "created_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "archive": archive_path.as_posix(),
        "file_count": len(files),
        "included_roots": sorted({_archive_relative_path(path.relative_to(ROOT)).parts[0] for path in files}),
        "excluded": {
            "runtime_output": ["output/", ".cache/", "logs/", "tmp/", "cache/"],
            "local_environment": ["Lib/", "Scripts/", "Include/", "pyvenv.cfg", ".venv/"],
            "local_strategy_artifacts": ["strategies/", "profiles/", "examples/", "edu.txt"],
            "local_mcp_config": [".mcp.json"],
            "ide": [".idea/", ".vscode/"],
            "secrets": [".env", ".env.*", "*.key", "*.pem", "*.p12", "*.pfx"],
        },
    }
    manifest_path = DIST / f"osint_ai_github_source_{timestamp}.manifest.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    manifest["manifest"] = manifest_path.as_posix()
    return manifest


def _iter_package_files():
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT)
        if _excluded(rel):
            continue
        yield path


def _excluded(rel: Path) -> bool:
    if _allowed_script_file(rel):
        return False
    parts = set(rel.parts)
    if parts & EXCLUDE_DIRS:
        return True
    if rel.name in EXCLUDE_FILES or rel.name in EXCLUDE_NAMES:
        return True
    if rel.suffix.lower() in EXCLUDE_SUFFIXES:
        return True
    if rel.name.startswith(".env."):
        return True
    return False


def _allowed_script_file(rel: Path) -> bool:
    return bool(rel.parts and rel.parts[0].lower() == "scripts" and rel.name in ALLOW_SCRIPT_FILES)


def _archive_relative_path(rel: Path) -> Path:
    if _allowed_script_file(rel):
        return Path("scripts") / rel.name
    return rel


def main() -> int:
    print(json.dumps(build_package(), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
