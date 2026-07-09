"""SOC platform settings — auto-notify rules, SLA thresholds."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

SETTINGS_FILE = Path(__file__).resolve().parent / "data" / "soc" / "settings.json"

DEFAULTS: dict[str, Any] = {
    # Notification channels (used by soc_notifier.py)
    "auto_notify_critical": False,
    "auto_notify_high": False,
    "auto_notify_medium": False,
    "sla_critical_minutes": 15,
    "sla_high_minutes": 60,
    "sla_medium_minutes": 240,
    # New notifier config (can also be set via environment variables)
    "webhook_url": "",
    "alert_email": "",
}


def get_settings() -> dict[str, Any]:
    SETTINGS_FILE.parent.mkdir(parents=True, exist_ok=True)
    if not SETTINGS_FILE.exists():
        return dict(DEFAULTS)
    try:
        with open(SETTINGS_FILE, encoding="utf-8") as f:
            data = json.load(f)
        merged = dict(DEFAULTS)
        merged.update(data)
        return merged
    except (json.JSONDecodeError, OSError):
        return dict(DEFAULTS)


def save_settings(updates: dict[str, Any]) -> dict[str, Any]:
    current = get_settings()
    allowed = set(DEFAULTS.keys())
    for key, val in updates.items():
        if key in allowed:
            current[key] = val
    SETTINGS_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
        json.dump(current, f, indent=2)
    return current


def should_auto_notify(severity: str) -> bool:
    s = get_settings()
    if severity == "critical":
        return bool(s.get("auto_notify_critical"))
    if severity == "high":
        return bool(s.get("auto_notify_high"))
    if severity == "medium":
        return bool(s.get("auto_notify_medium"))
    return False


def sla_minutes_for_severity(severity: str) -> int:
    s = get_settings()
    return int(s.get(f"sla_{severity}_minutes", 240) or 240)