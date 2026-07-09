"""
SOC Multi-Channel Notifier for SubnetMaster AI

Replaces the previous Telegram-only integration.
Supports:
- In-app notifications (always on)
- Generic webhooks (Discord, Slack, Teams, n8n, etc.)
- Simple SMTP email (optional)

Usage:
    from soc_notifier import send_soc_notification, get_notifier

    send_soc_notification(alert, channels=["webhook", "app"])
"""

from __future__ import annotations

import json
import os
import smtplib
from datetime import datetime, timezone
from email.mime.text import MIMEText
from pathlib import Path
from typing import Any, Dict, List

import requests

from soc_settings import get_settings

NOTIFICATIONS_FILE = Path(__file__).resolve().parent / "data" / "soc" / "notifications.json"
MAX_NOTIFICATIONS = 200


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _load_notifications() -> list[dict[str, Any]]:
    if not NOTIFICATIONS_FILE.exists():
        return []
    try:
        with open(NOTIFICATIONS_FILE, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _save_notifications(notifs: list[dict[str, Any]]) -> None:
    NOTIFICATIONS_FILE.parent.mkdir(parents=True, exist_ok=True)
    notifs = notifs[:MAX_NOTIFICATIONS]
    with open(NOTIFICATIONS_FILE, "w", encoding="utf-8") as f:
        json.dump(notifs, f, indent=2, ensure_ascii=False)


def record_in_app_notification(alert: dict[str, Any]) -> dict[str, Any]:
    """Always store alert in local notification history."""
    notif = {
        "id": f"NOTIF-{alert.get('id', 'unknown')}",
        "timestamp": _utc_now(),
        "type": "soc_alert",
        "severity": alert.get("severity", "medium"),
        "title": alert.get("title", "SOC Event"),
        "device": alert.get("device", ""),
        "ip": alert.get("ip", ""),
        "description": alert.get("description", "")[:300],
        "alert_id": alert.get("id"),
        "read": False,
    }
    notifs = _load_notifications()
    notifs.insert(0, notif)
    _save_notifications(notifs)
    return notif


def get_notifications(limit: int = 50, unread_only: bool = False) -> list[dict[str, Any]]:
    notifs = _load_notifications()
    if unread_only:
        notifs = [n for n in notifs if not n.get("read")]
    return notifs[:limit]


def mark_notification_read(notif_id: str) -> bool:
    notifs = _load_notifications()
    changed = False
    for n in notifs:
        if n.get("id") == notif_id:
            n["read"] = True
            changed = True
    if changed:
        _save_notifications(notifs)
    return changed


def format_webhook_payload(alert: dict[str, Any], *, dashboard_url: str = "") -> dict[str, Any]:
    """Generic payload + nice text for Discord/Slack style webhooks."""
    sev = alert.get("severity", "medium").upper()
    emoji = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡"}.get(sev, "⚪")

    text = (
        f"{emoji} **SOC ALERT — {sev}**\n"
        f"**{alert.get('title', 'Security Event')}**\n"
        f"Device: `{alert.get('device', '—')}` | IP: `{alert.get('ip', '—')}`\n"
        f"Risk: {alert.get('risk_score', 0)}/100\n"
    )
    if dashboard_url:
        text += f"\n👉 {dashboard_url}"

    return {
        "text": text,
        "alert": alert,
        "dashboard_url": dashboard_url,
    }


def send_webhook_notification(webhook_url: str, alert: dict[str, Any], dashboard_url: str = "") -> dict[str, Any]:
    """Send to any generic webhook (Discord/Slack compatible)."""
    if not webhook_url or not webhook_url.startswith(("http://", "https://")):
        return {"success": False, "error": "Invalid or missing webhook URL"}

    payload = format_webhook_payload(alert, dashboard_url=dashboard_url)

    try:
        # Discord and many others prefer "content" for simple messages
        discord_style = {"content": payload["text"]}
        resp = requests.post(webhook_url, json=discord_style, timeout=12)
        if resp.status_code in (200, 204):
            return {"success": True, "status": resp.status_code}
        return {"success": False, "error": f"HTTP {resp.status_code}: {resp.text[:200]}"}
    except requests.RequestException as e:
        return {"success": False, "error": str(e)}


def send_email_notification(to_email: str, alert: dict[str, Any], smtp_config: dict | None = None) -> dict[str, Any]:
    """Very basic SMTP support. Configure via env or settings."""
    if not to_email:
        return {"success": False, "error": "No recipient email"}

    cfg = smtp_config or {}
    host = cfg.get("host") or os.getenv("SMTP_HOST", "localhost")
    port = int(cfg.get("port") or os.getenv("SMTP_PORT", 25))
    user = cfg.get("user") or os.getenv("SMTP_USER")
    password = cfg.get("password") or os.getenv("SMTP_PASSWORD")
    from_addr = cfg.get("from") or os.getenv("SMTP_FROM", "subnetmaster@localhost")

    subject = f"[SOC {alert.get('severity', 'MED').upper()}] {alert.get('title', 'Alert')}"
    body = (
        f"Device: {alert.get('device')}\n"
        f"IP: {alert.get('ip')}\n"
        f"Risk Score: {alert.get('risk_score')}\n\n"
        f"{alert.get('description', '')}"
    )

    msg = MIMEText(body)
    msg["Subject"] = subject
    msg["From"] = from_addr
    msg["To"] = to_email

    try:
        with smtplib.SMTP(host, port, timeout=15) as server:
            if user and password:
                server.starttls()
                server.login(user, password)
            server.sendmail(from_addr, [to_email], msg.as_string())
        return {"success": True}
    except Exception as e:
        return {"success": False, "error": str(e)}


def get_configured_channels() -> dict[str, Any]:
    """Returns current notification config (from settings + env)."""
    s = get_settings()
    return {
        "app_inbox": True,  # always available
        "webhook_url": os.getenv("SOC_WEBHOOK_URL") or s.get("webhook_url", ""),
        "email": os.getenv("SOC_ALERT_EMAIL") or s.get("alert_email", ""),
        "email_enabled": bool(os.getenv("SOC_ALERT_EMAIL") or s.get("alert_email")),
    }


def send_soc_notification(
    alert: dict[str, Any],
    *,
    channels: list[str] | None = None,
    dashboard_url: str = "",
) -> dict[str, Any]:
    """
    Main entry point for sending SOC notifications.

    channels: ["app", "webhook", "email"]  (default = all configured)
    """
    if channels is None:
        channels = ["app", "webhook", "email"]

    cfg = get_configured_channels()
    results: dict[str, Any] = {"channels": {}, "alert_id": alert.get("id")}

    # 1. Always record in-app
    if "app" in channels:
        notif = record_in_app_notification(alert)
        results["channels"]["app"] = {"success": True, "id": notif["id"]}

    # 2. Webhook
    if "webhook" in channels and cfg.get("webhook_url"):
        wh_result = send_webhook_notification(cfg["webhook_url"], alert, dashboard_url)
        results["channels"]["webhook"] = wh_result

    # 3. Email
    if "email" in channels and cfg.get("email_enabled") and cfg.get("email"):
        email_result = send_email_notification(cfg["email"], alert)
        results["channels"]["email"] = email_result

    return results


# Convenience for direct testing
if __name__ == "__main__":
    test_alert = {
        "id": "TEST-001",
        "severity": "critical",
        "title": "Test SOC Notification",
        "device": "R1",
        "ip": "10.0.0.1",
        "risk_score": 95,
        "description": "This is a test from soc_notifier.py",
    }
    print("Configured channels:", get_configured_channels())
    res = send_soc_notification(test_alert)
    print("Send result:", res)
    print("Recent notifications:", get_notifications(3))
