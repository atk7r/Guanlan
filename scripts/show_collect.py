"""Print a compact, UTF-8-safe summary of a collect JSON result.

Why this exists: on Windows, ad-hoc ``python -c`` one-liners that print Chinese
text through the PowerShell pipe can garble or appear to hang. This script forces
UTF-8 output and only reads the small summary nodes plus a筛选过的 asset subset,
so it never dumps the full ``assets`` array into the terminal/context.

Usage::

    .venv/Scripts/python.exe scripts/show_collect.py output/collect_agent/full_results/<file>.json

It prints: asset counts, verification summary, layer counts (confirmed/pending),
the alive_probe-confirmed table, and high-value entry candidates.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


# Meaningful-title gate mirrors CLAUDE.md / learner._is_confirmed.
_NOISE_TITLES = {"", "403 forbidden", "404 not found", "error", "没有找到站点"}
_HIGH_VALUE_HINTS = (
    "sso", "vpn", "admin", "管理", "后台", "登录", "login", "auth",
    "统一身份", "统一认证", "门户", "portal", "oa", "邮件", "mail",
)


def _status(asset: dict[str, Any]) -> int | None:
    value = (asset.get("metadata") or {}).get("status_code")
    try:
        return int(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


def _has_alive_probe(asset: dict[str, Any]) -> bool:
    if asset.get("source") == "alive_probe":
        return True
    merged = (asset.get("raw") or {}).get("merged_sources") or []
    return any(isinstance(item, dict) and item.get("source") == "alive_probe" for item in merged)


def _is_confirmed(asset: dict[str, Any]) -> bool:
    title = str((asset.get("metadata") or {}).get("title") or "").strip().lower()
    return _has_alive_probe(asset) and _status(asset) in {200, 302, 401} and title not in _NOISE_TITLES


def _is_high_value(asset: dict[str, Any]) -> bool:
    meta = asset.get("metadata") or {}
    text = " ".join(
        [str(asset.get("asset") or ""), str(meta.get("title") or ""), str(meta.get("final_url") or "")]
    ).lower()
    return any(hint in text for hint in _HIGH_VALUE_HINTS)


def summarize(data: dict[str, Any]) -> dict[str, Any]:
    assets = [a for a in (data.get("assets") or []) if isinstance(a, dict)]
    confirmed = [a for a in assets if _is_confirmed(a)]
    pending = [a for a in assets if not _is_confirmed(a)]
    high_value = [a for a in confirmed if _is_high_value(a)]
    return {
        "target": data.get("target"),
        "mode": data.get("mode"),
        "summary": data.get("summary") or {},
        "verification_summary": data.get("verification_summary") or {},
        "asset_count": len(assets),
        "confirmed": confirmed,
        "pending_count": len(pending),
        "high_value": high_value,
    }


def _row(asset: dict[str, Any]) -> str:
    meta = asset.get("metadata") or {}
    title = (str(meta.get("title") or "(无标题)").strip() or "(无标题)")[:50]
    return f"  {meta.get('status_code')} | {title} | {asset.get('asset')}"


def render(view: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append(f"target={view['target']}  mode={view['mode']}  assets={view['asset_count']}")
    s = view["summary"]
    if s:
        lines.append(
            f"tasks: total={s.get('task_count')} success={s.get('success_tasks')} "
            f"skipped={s.get('skipped_tasks')} errors={s.get('error_count')}"
        )
    v = view["verification_summary"]
    if v:
        lines.append(
            f"verify: alive_ok={v.get('alive_probe_assets')} "
            f"alive_fail={v.get('alive_probe_failures')} real_ip={v.get('real_ip_assets')} "
            f"reasons={v.get('unreachable_reasons')}"
        )
    lines.append(f"layers: confirmed={len(view['confirmed'])} pending/low={view['pending_count']}")
    lines.append(f"--- confirmed (alive_probe 200/302/401 + 有意义标题): {len(view['confirmed'])} ---")
    lines.extend(_row(a) for a in view["confirmed"])
    lines.append(f"--- high-value entries (confirmed only): {len(view['high_value'])} ---")
    if view["high_value"]:
        lines.extend(_row(a) for a in view["high_value"])
    else:
        lines.append("  (none)")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    # Force UTF-8 so Chinese output never garbles through the Windows pipe.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]

    parser = argparse.ArgumentParser(description="Summarize a collect JSON result (UTF-8 safe).")
    parser.add_argument("path", help="Path to a collect result JSON file.")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON instead of a table.")
    args = parser.parse_args(argv)

    path = Path(args.path).expanduser()
    data = json.loads(path.read_text(encoding="utf-8"))
    view = summarize(data)
    if args.json:
        printable = {k: v for k, v in view.items() if k not in {"confirmed", "high_value"}}
        printable["confirmed"] = [{"status": _status(a), "title": (a.get("metadata") or {}).get("title"), "asset": a.get("asset")} for a in view["confirmed"]]
        printable["high_value"] = [a.get("asset") for a in view["high_value"]]
        print(json.dumps(printable, ensure_ascii=False, indent=2))
    else:
        print(render(view))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
