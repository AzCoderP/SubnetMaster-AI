"""
SOC Telegram notifications — professional alert escalation to ops channel.

SOC TELEGRAM DISABLED by user request.
All SOC alert sending and Telegram connections for SOC are stopped.
No messages will be sent, no API calls made for SOC alerts.
"""
from __future__ import annotations

import os
from typing import Any

import requests

# Hard disable for SOC Telegram alerts and connection.
# Set to False only if you want to re-enable SOC-specific Telegram notifications.
SOC_TELEGRAM_ENABLED = False

SEVERITY_EMOJI = {
    "critical": "🔴",
    "high": "🟠",
    "medium": "🟡",
    "low": "🔵",
    "info": "⚪",
}


def is_configured() -> bool:
    if not SOC_TELEGRAM_ENABLED:
        return False
    return bool(
        os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
        and os.getenv("TELEGRAM_CHAT_ID", "").strip()
    )


def _escape_md(text: str) -> str:
    """Escape Telegram MarkdownV2 special characters in user content."""
    for ch in r"_*[]()~`>#+-=|{}.!":
        text = text.replace(ch, f"\\{ch}")
    return text


def format_alert_message(alert: dict[str, Any], *, dashboard_url: str = "") -> str:
    sev = alert.get("severity", "medium")
    emoji = SEVERITY_EMOJI.get(sev, "⚪")
    mitre = alert.get("mitre", {})
    enrichment = alert.get("enrichment", {})

    lines = [
        f"{emoji} *SOC ALERT — {sev.upper()}*",
        "",
        f"📌 *{_escape_md(alert.get('title', 'Security Event'))}*",
        f"🆔 `{alert.get('id', '—')}`",
        "",
        f"🖥 Device: `{_escape_md(alert.get('device', '—'))}`",
        f"🌐 IP: `{_escape_md(alert.get('ip') or '—')}`",
        f"📊 Risk Score: *{alert.get('risk_score', 0)}/100*",
        "",
        f"🛡 MITRE: `{mitre.get('technique', '—')}` {_escape_md(mitre.get('name', ''))}",
        f"📂 Tactic: {_escape_md(mitre.get('tactic', '—'))}",
        "",
        f"🏷 Asset: {_escape_md(enrichment.get('asset_name', '—'))} \\({enrichment.get('asset_criticality', '—')}\\)",
    ]

    if alert.get("correlation_id"):
        lines.append(f"🔗 Correlation: `{alert['correlation_id']}`")
    if alert.get("incident_id"):
        lines.append(f"🔥 Incident: `{alert['incident_id']}`")

    lines.extend([
        "",
        f"📝 {_escape_md(alert.get('description', '')[:200])}",
    ])

    if dashboard_url:
        lines.extend(["", f"👉 [Open SOC Dashboard]({dashboard_url})"])

    lines.append("")
    lines.append("_SubnetMaster AI SOC Operations Center_")
    return "\n".join(lines)


def format_test_message() -> str:
    return (
        "✅ *SOC Telegram Test*\n\n"
        "SubnetMaster AI SOC playbook is configured correctly\\.\n"
        "You will receive alerts for critical/high events\\.\n\n"
        "_Network Operations Center_"
    )


def send_message(text: str, *, parse_mode: str = "MarkdownV2") -> dict[str, Any]:
    if not SOC_TELEGRAM_ENABLED:
        return {"success": False, "error": "SOC Telegram disabled", "skipped": True, "disabled": True}

    token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.getenv("TELEGRAM_CHAT_ID", "").strip()

    if not token or not chat_id:
        return {
            "success": False,
            "error": "TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID required in .env",
        }

    url = f"https://api.telegram.org/bot{token}/sendMessage"
    try:
        resp = requests.post(
            url,
            json={
                "chat_id": chat_id,
                "text": text,
                "parse_mode": parse_mode,
                "disable_web_page_preview": False,
            },
            timeout=15,
        )
        data = resp.json()
        if resp.status_code == 200 and data.get("ok"):
            return {
                "success": True,
                "message_id": data.get("result", {}).get("message_id"),
            }
        return {
            "success": False,
            "error": data.get("description", f"HTTP {resp.status_code}"),
        }
    except requests.RequestException as exc:
        return {"success": False, "error": str(exc)}


def send_alert_notification(
    alert: dict[str, Any],
    *,
    dashboard_url: str = "",
) -> dict[str, Any]:
    if not SOC_TELEGRAM_ENABLED:
        return {"success": False, "error": "SOC Telegram disabled", "skipped": True, "disabled": True}
    if not is_configured():
        return {"success": False, "error": "Telegram not configured", "skipped": True}

    text = format_alert_message(alert, dashboard_url=dashboard_url)
    result = send_message(text)
    result["preview"] = text.replace("\\", "")[:500]
    return result


def send_test_notification() -> dict[str, Any]:
    if not SOC_TELEGRAM_ENABLED:
        return {"success": False, "error": "SOC Telegram alerts and connection are disabled", "disabled": True}
    if not is_configured():
        return {"success": False, "error": "Telegram not configured"}
    return send_message(format_test_message())