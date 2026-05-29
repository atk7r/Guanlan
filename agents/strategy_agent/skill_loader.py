"""Skill loader for the standalone strategy agent."""

from __future__ import annotations

from pathlib import Path
from typing import Any


SKILLS_DIR = Path(__file__).resolve().parent / "skills"


def load_skill_prompt(skill_name: str) -> str:
    skill_dir = _resolve_skill_dir(skill_name)
    for filename in ("prompt.md", "template.md"):
        path = skill_dir / filename
        if path.exists():
            return path.read_text(encoding="utf-8")
    raise ValueError(f"skill prompt not found: {skill_name}")


def load_skill_metadata(skill_name: str) -> dict[str, Any]:
    skill_dir = _resolve_skill_dir(skill_name)
    skill_path = skill_dir / "SKILL.md"
    if not skill_path.exists():
        raise ValueError(f"skill metadata not found: {skill_name}")
    return {
        "name": skill_dir.name,
        "path": str(skill_dir),
        "skill_md": skill_path.read_text(encoding="utf-8"),
        "prompt_file": _first_existing(skill_dir, ("prompt.md", "template.md")),
    }


def list_available_skills() -> list[str]:
    if not SKILLS_DIR.exists():
        return []
    return sorted(path.name for path in SKILLS_DIR.iterdir() if path.is_dir() and (path / "SKILL.md").exists())


def _resolve_skill_dir(skill_name: str) -> Path:
    name = skill_name.strip()
    if not name or "/" in name or "\\" in name or ".." in name:
        raise ValueError("invalid skill name")
    skill_dir = SKILLS_DIR / name
    if not skill_dir.exists() or not skill_dir.is_dir():
        raise ValueError(f"skill not found: {name}")
    try:
        skill_dir.resolve().relative_to(SKILLS_DIR.resolve())
    except ValueError as exc:
        raise ValueError("skill path escapes skills directory") from exc
    return skill_dir


def _first_existing(skill_dir: Path, filenames: tuple[str, ...]) -> str | None:
    for filename in filenames:
        path = skill_dir / filename
        if path.exists():
            return str(path)
    return None

