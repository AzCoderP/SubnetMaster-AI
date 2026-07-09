"""
SubnetMaster AI — SOC / SIEM-lite engine.

Professional features aligned with modern SIEM/SOC practices:
- Log normalization & ingestion (webhook / API)
- MITRE ATT&CK mapping
- Risk-based alert scoring
- Real-time event correlation
- Incident management
- SOAR-lite playbooks
"""
from __future__ import annotations

import json
import os
import secrets
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from soc_settings import get_settings, should_auto_notify, sla_minutes_for_severity
from soc_telegram import is_configured as telegram_configured
from soc_notifier import send_soc_notification, record_in_app_notification

# NOTE: Old Telegram integration is disabled.
# New flexible notifier available (in-app + webhook + email) → see soc_notifier.py

PROJECT_ROOT = Path(__file__).resolve().parent
SOC_DATA_DIR = PROJECT_ROOT / "data" / "soc"
ALERTS_FILE = SOC_DATA_DIR / "alerts.json"
INCIDENTS_FILE = SOC_DATA_DIR / "incidents.json"
MAX_ALERTS = 500

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

# MITRE ATT&CK mapping for network security events
EVENT_CATALOG: dict[str, dict[str, Any]] = {
    "PORT_SCAN": {
        "title": "Network Port Scan Detected",
        "severity": "medium",
        "mitre_tactic": "Discovery",
        "mitre_technique": "T1046",
        "mitre_name": "Network Service Discovery",
        "category": "reconnaissance",
        "playbook": "block_source_acl",
    },
    "ARP_SPOOFING": {
        "title": "ARP Spoofing / Cache Poisoning",
        "severity": "high",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1557.002",
        "mitre_name": "Adversary-in-the-Middle: ARP Cache Poisoning",
        "category": "lateral_movement",
        "playbook": "isolate_vlan",
    },
    "VLAN_HOPPING": {
        "title": "VLAN Hopping Attempt",
        "severity": "high",
        "mitre_tactic": "Lateral Movement",
        "mitre_technique": "T1599",
        "mitre_name": "Network Boundary Bridging",
        "category": "lateral_movement",
        "playbook": "isolate_vlan",
    },
    "ADMIN_BRUTE_FORCE": {
        "title": "Administrative Brute Force",
        "severity": "critical",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1110",
        "mitre_name": "Brute Force",
        "category": "authentication",
        "playbook": "block_source_acl",
    },
    "UNAUTHORIZED_SSH": {
        "title": "Unauthorized SSH Login Attempt",
        "severity": "high",
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1021.004",
        "mitre_name": "Remote Services: SSH",
        "category": "authentication",
        "playbook": "block_source_acl",
    },
    "CONFIG_CHANGE": {
        "title": "Unauthorized Configuration Change",
        "severity": "medium",
        "mitre_tactic": "Persistence",
        "mitre_technique": "T1542",
        "mitre_name": "Pre-OS Boot",
        "category": "configuration",
        "playbook": "rollback_config",
    },
    "SUBNET_CONFLICT": {
        "title": "Subnet Overlap / IP Conflict",
        "severity": "medium",
        "mitre_tactic": "Impact",
        "mitre_technique": "T1498",
        "mitre_name": "Network Denial of Service",
        "category": "network_design",
        "playbook": "notify_ops",
    },
    "COMPLIANCE_VIOLATION": {
        "title": "Security Compliance Violation",
        "severity": "medium",
        "mitre_tactic": "Defense Evasion",
        "mitre_technique": "T1562",
        "mitre_name": "Impair Defenses",
        "category": "compliance",
        "playbook": "notify_ops",
    },
}

DEFAULT_ASSETS: list[dict[str, Any]] = [
    {"name": "BasOfisRouter", "ip": "10.10.99.6", "type": "router", "criticality": "critical", "vlan": "Mgmt"},
    {"name": "Admin-PC", "ip": "10.10.99.10", "type": "endpoint", "criticality": "high", "vlan": "Admin"},
    {"name": "SMM-PC-1", "ip": "10.10.2.1", "type": "endpoint", "criticality": "medium", "vlan": "Sales"},
    {"name": "Dev-PC-1", "ip": "10.10.3.1", "type": "endpoint", "criticality": "medium", "vlan": "Engineering"},
    {"name": "Server-NTP", "ip": "10.10.1.5", "type": "server", "criticality": "high", "vlan": "Infrastructure"},
]

PLAYBOOKS: list[dict[str, Any]] = [
    {
        "id": "block_source_acl",
        "name": "Block Source IP (ACL)",
        "description": "Generate Cisco ACL to deny suspicious source at perimeter.",
        "actions": ["generate_acl", "log_timeline"],
    },
    {
        "id": "isolate_vlan",
        "name": "Isolate VLAN",
        "description": "Recommend VLAN isolation steps for affected segment.",
        "actions": ["vlan_isolation_steps", "log_timeline"],
    },
    {
        "id": "notify_ops",
        "name": "Notify Operations",
        "description": "Escalate (Telegram disabled - see soc_telegram.py).",
        "actions": ["notify_telegram", "log_timeline"],
    },
    {
        "id": "notify_telegram",
        "name": "Telegram Alert",
        "description": "SOC Telegram disabled by user (no messages sent).",
        "actions": ["notify_telegram"],
    },
    {
        "id": "rollback_config",
        "name": "Config Rollback",
        "description": "Document rollback procedure for unauthorized change.",
        "actions": ["rollback_steps", "log_timeline"],
    },
]


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ensure_data_dir() -> None:
    SOC_DATA_DIR.mkdir(parents=True, exist_ok=True)


def _load_json(path: Path, default: Any) -> Any:
    _ensure_data_dir()
    if not path.exists():
        return default
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return default


def _save_json(path: Path, data: Any) -> None:
    _ensure_data_dir()
    tmp = path.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    tmp.replace(path)


def _normalize_event_type(raw: str) -> str:
    key = (raw or "UNKNOWN").upper().replace(" ", "_").replace("-", "_")
    return key if key in EVENT_CATALOG else key


def _asset_for_ip(ip: str, assets: list[dict] | None = None) -> dict[str, Any] | None:
    pool = assets or DEFAULT_ASSETS
    for a in pool:
        if a.get("ip") == ip:
            return a
    return None


def _criticality_score(criticality: str) -> int:
    return {"critical": 40, "high": 30, "medium": 20, "low": 10}.get(criticality, 15)


def _compute_risk_score(
    severity: str,
    asset: dict[str, Any] | None,
    correlated_count: int = 0,
) -> int:
    base = {"critical": 55, "high": 40, "medium": 25, "low": 12, "info": 5}.get(severity, 20)
    asset_boost = _criticality_score(asset.get("criticality", "medium")) if asset else 10
    correlation_boost = min(correlated_count * 8, 24)
    return min(100, base + asset_boost + correlation_boost)


def _find_correlated(alerts: list[dict], device: str, ip: str, window_minutes: int = 10) -> list[str]:
    """Return alert IDs correlated by device/IP within time window."""
    now = datetime.now(timezone.utc)
    related: list[str] = []
    for a in alerts:
        if a.get("status") == "resolved":
            continue
        try:
            ts = datetime.fromisoformat(a["timestamp"].replace("Z", "+00:00"))
        except ValueError:
            continue
        delta = (now - ts).total_seconds() / 60
        if delta > window_minutes:
            continue
        if a.get("device") == device or a.get("ip") == ip:
            related.append(a["id"])
    return related


def _sla_status(alert: dict[str, Any]) -> dict[str, Any]:
    """Compute SLA breach status for an open alert."""
    sev = alert.get("severity", "medium")
    limit = sla_minutes_for_severity(sev)
    try:
        ts = datetime.fromisoformat(alert["timestamp"].replace("Z", "+00:00"))
        age_min = (datetime.now(timezone.utc) - ts).total_seconds() / 60
    except (ValueError, KeyError):
        age_min = 0

    breached = alert.get("status") not in ("resolved", "false_positive") and age_min > limit
    return {
        "sla_minutes": limit,
        "age_minutes": round(age_min, 1),
        "breached": breached,
        "remaining_minutes": max(0, round(limit - age_min, 1)),
    }


def _enrich_alert(alert: dict[str, Any]) -> dict[str, Any]:
    out = dict(alert)
    out["sla"] = _sla_status(alert)
    return out


def _append_timeline(alert_id: str, action: str, detail: str) -> None:
    alerts = _load_json(ALERTS_FILE, [])
    for a in alerts:
        if a["id"] == alert_id:
            a.setdefault("timeline", []).append({
                "at": _utc_now(),
                "action": action,
                "detail": detail,
            })
            _save_json(ALERTS_FILE, alerts)
            return


def _next_incident_id(incidents: list[dict]) -> str:
    nums = []
    for inc in incidents:
        cid = inc.get("id", "")
        if cid.startswith("INC-"):
            try:
                nums.append(int(cid.split("-")[1]))
            except ValueError:
                pass
    n = max(nums, default=0) + 1
    return f"INC-{n:04d}"


def ingest_alert(
    payload: dict[str, Any],
    *,
    source: str = "webhook",
    assets: list[dict] | None = None,
) -> dict[str, Any]:
    """Normalize and store an inbound security event."""
    device = (payload.get("device") or payload.get("hostname") or "Unknown").strip()
    ip = (payload.get("ip") or payload.get("source_ip") or "").strip()
    event_raw = payload.get("event") or payload.get("event_type") or payload.get("type") or "UNKNOWN"
    event_type = _normalize_event_type(str(event_raw))
    catalog = EVENT_CATALOG.get(event_type, {
        "title": f"Security Event: {event_type}",
        "severity": (payload.get("severity") or payload.get("status") or "medium").lower(),
        "mitre_tactic": "Unknown",
        "mitre_technique": "—",
        "mitre_name": "Unmapped Event",
        "category": "general",
        "playbook": "notify_ops",
    })

    severity = (payload.get("severity") or payload.get("status") or catalog["severity"]).lower()
    if severity == "critical":
        sev = "critical"
    elif severity in SEVERITY_ORDER:
        sev = severity
    else:
        sev = catalog["severity"]

    asset = _asset_for_ip(ip, assets)
    if not asset and device:
        for a in (assets or DEFAULT_ASSETS):
            if a.get("name", "").lower() == device.lower():
                asset = a
                if not ip:
                    ip = a.get("ip", "")
                break

    alerts = _load_json(ALERTS_FILE, [])
    correlated = _find_correlated(alerts, device, ip)
    risk = _compute_risk_score(sev, asset, len(correlated))

    correlation_id = None
    if len(correlated) >= 2:
        correlation_id = f"COR-{uuid.uuid4().hex[:8]}"
        risk = min(100, risk + 10)

    alert = {
        "id": f"ALT-{uuid.uuid4().hex[:10]}",
        "timestamp": payload.get("timestamp") or _utc_now(),
        "source": source,
        "device": device,
        "ip": ip,
        "event_type": event_type,
        "severity": sev,
        "status": "new",
        "risk_score": risk,
        "title": catalog["title"],
        "description": payload.get("description") or (
            f"{catalog['title']} on {device} ({ip or 'unknown IP'})"
        ),
        "mitre": {
            "tactic": catalog["mitre_tactic"],
            "technique": catalog["mitre_technique"],
            "name": catalog["mitre_name"],
        },
        "category": catalog["category"],
        "recommended_playbook": catalog.get("playbook"),
        "correlation_id": correlation_id,
        "correlated_alert_ids": correlated[:5],
        "incident_id": None,
        "enrichment": {
            "asset_name": asset["name"] if asset else device,
            "asset_type": asset.get("type") if asset else "unknown",
            "asset_criticality": asset.get("criticality", "medium") if asset else "unknown",
            "vlan": asset.get("vlan") if asset else None,
        },
        "timeline": [
            {"at": _utc_now(), "action": "created", "detail": f"Alert ingested from {source}"},
        ],
        "raw": payload,
    }

    alerts.insert(0, alert)
    alerts = alerts[:MAX_ALERTS]
    _save_json(ALERTS_FILE, alerts)

    if len(correlated) >= 3 and not any(a.get("incident_id") for a in alerts if a["id"] in correlated):
        _auto_create_incident(alert, correlated)

    # New multi-channel SOC notifications (in-app + configured webhooks/email)
    if should_auto_notify(sev):
        try:
            dashboard_url = ""  # can be enhanced later
            send_soc_notification(alert, dashboard_url=dashboard_url)
        except Exception:
            pass  # never break alert ingestion because of notifications

    return alert


def _try_telegram_notify(alert: dict[str, Any], dashboard_url: str = "") -> dict[str, Any]:
    # SOC Telegram fully disabled - this function is a no-op.
    return {"success": False, "error": "SOC Telegram disabled", "skipped": True, "disabled": True}
    # Original call removed to stop alert messages and Telegram connection:
    # result = send_alert_notification(alert, dashboard_url=dashboard_url)


def _auto_create_incident(trigger_alert: dict, related_ids: list[str]) -> dict[str, Any]:
    incidents = _load_json(INCIDENTS_FILE, [])
    inc_id = _next_incident_id(incidents)
    incident = {
        "id": inc_id,
        "title": f"Correlated: {trigger_alert['event_type']} on {trigger_alert['device']}",
        "severity": trigger_alert["severity"],
        "status": "open",
        "alert_ids": list(set(related_ids + [trigger_alert["id"]]))[:20],
        "created_at": _utc_now(),
        "updated_at": _utc_now(),
        "assignee": None,
        "timeline": [
            {
                "at": _utc_now(),
                "action": "auto_created",
                "detail": "Incident auto-created from correlated alerts (3+ in 10 min)",
            },
        ],
    }
    incidents.insert(0, incident)
    _save_json(INCIDENTS_FILE, incidents)

    alerts = _load_json(ALERTS_FILE, [])
    for a in alerts:
        if a["id"] in incident["alert_ids"]:
            a["incident_id"] = inc_id
            a["timeline"].append({
                "at": _utc_now(),
                "action": "linked_incident",
                "detail": f"Linked to {inc_id}",
            })
    _save_json(ALERTS_FILE, alerts)
    return incident


def get_alerts(
    *,
    status: str | None = None,
    severity: str | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    alerts = _load_json(ALERTS_FILE, [])
    if status:
        alerts = [a for a in alerts if a.get("status") == status]
    if severity:
        alerts = [a for a in alerts if a.get("severity") == severity]
    return [_enrich_alert(a) for a in alerts[:limit]]


def search_alerts(query: str, limit: int = 30) -> list[dict[str, Any]]:
    q = (query or "").strip().lower()
    if not q:
        return []
    alerts = _load_json(ALERTS_FILE, [])
    matched = []
    for a in alerts:
        hay = " ".join([
            a.get("id", ""),
            a.get("title", ""),
            a.get("device", ""),
            a.get("ip", ""),
            a.get("event_type", ""),
            a.get("severity", ""),
        ]).lower()
        if q in hay:
            matched.append(_enrich_alert(a))
    return matched[:limit]


def get_alert(alert_id: str) -> dict[str, Any] | None:
    for a in _load_json(ALERTS_FILE, []):
        if a["id"] == alert_id:
            return _enrich_alert(a)
    return None


def update_alert_status(alert_id: str, status: str, detail: str = "") -> dict[str, Any] | None:
    valid = {"new", "acknowledged", "investigating", "resolved", "false_positive"}
    if status not in valid:
        return None
    alerts = _load_json(ALERTS_FILE, [])
    for a in alerts:
        if a["id"] == alert_id:
            a["status"] = status
            a["timeline"].append({
                "at": _utc_now(),
                "action": status,
                "detail": detail or f"Status changed to {status}",
            })
            _save_json(ALERTS_FILE, alerts)
            return _enrich_alert(a)
    return None


def get_incidents(limit: int = 30) -> list[dict[str, Any]]:
    return _load_json(INCIDENTS_FILE, [])[:limit]


def create_incident(title: str, alert_ids: list[str], severity: str = "high") -> dict[str, Any]:
    incidents = _load_json(INCIDENTS_FILE, [])
    inc_id = _next_incident_id(incidents)
    incident = {
        "id": inc_id,
        "title": title,
        "severity": severity,
        "status": "open",
        "alert_ids": alert_ids,
        "created_at": _utc_now(),
        "updated_at": _utc_now(),
        "assignee": None,
        "timeline": [{"at": _utc_now(), "action": "created", "detail": "Manual incident created"}],
    }
    incidents.insert(0, incident)
    _save_json(INCIDENTS_FILE, incidents)

    alerts = _load_json(ALERTS_FILE, [])
    for a in alerts:
        if a["id"] in alert_ids:
            a["incident_id"] = inc_id
    _save_json(ALERTS_FILE, alerts)
    return incident


def update_incident(incident_id: str, status: str) -> dict[str, Any] | None:
    valid = {"open", "investigating", "contained", "closed"}
    if status not in valid:
        return None
    incidents = _load_json(INCIDENTS_FILE, [])
    for inc in incidents:
        if inc["id"] == incident_id:
            inc["status"] = status
            inc["updated_at"] = _utc_now()
            inc["timeline"].append({
                "at": _utc_now(),
                "action": status,
                "detail": f"Incident status → {status}",
            })
            _save_json(INCIDENTS_FILE, incidents)
            return inc
    return None


def run_playbook(
    playbook_id: str,
    alert_id: str,
    *,
    dashboard_url: str = "",
) -> dict[str, Any]:
    alert = get_alert(alert_id)
    if not alert:
        return {"success": False, "error": "Alert not found"}

    pb = next((p for p in PLAYBOOKS if p["id"] == playbook_id), None)
    if not pb:
        return {"success": False, "error": "Playbook not found"}

    output: dict[str, Any] = {"playbook": pb["name"], "actions_taken": []}
    ip = alert.get("ip") or "0.0.0.0"

    if playbook_id == "block_source_acl":
        output["acl_config"] = "\n".join([
            "ip access-list extended SOC-BLOCK-IN",
            f" deny ip host {ip} any log",
            " permit ip any any",
            "!",
            "interface GigabitEthernet0/0",
            " ip access-group SOC-BLOCK-IN in",
        ])
        output["actions_taken"].append("ACL generated")

    elif playbook_id == "isolate_vlan":
        vlan = alert.get("enrichment", {}).get("vlan") or "unknown"
        output["steps"] = [
            f"Identify switch ports in VLAN {vlan}",
            "shutdown affected access ports",
            "Verify no trunk native VLAN mismatch",
            "Document isolation in change log",
        ]
        output["actions_taken"].append("Isolation steps documented")

    elif playbook_id in ("notify_ops", "notify_telegram"):
        # Use the new multi-channel notifier (webhook / email / app)
        notify_result = send_soc_notification(alert, dashboard_url=dashboard_url)
        output["notifications"] = notify_result
        output["message"] = (
            f"[SOC] {alert['severity'].upper()}: {alert['title']} — "
            f"{alert['device']} ({ip}) — Risk {alert['risk_score']}"
        )
        channels = list(notify_result.get("channels", {}).keys())
        output["actions_taken"].append(f"Notification sent via: {', '.join(channels) or 'app inbox'}")

    elif playbook_id == "rollback_config":
        output["steps"] = [
            "show archive config differences",
            "configure replace flash:backup-config force",
            "verify connectivity post-rollback",
        ]
        output["actions_taken"].append("Rollback procedure documented")

    alerts = _load_json(ALERTS_FILE, [])
    for a in alerts:
        if a["id"] == alert_id:
            a["status"] = "investigating"
            a["timeline"].append({
                "at": _utc_now(),
                "action": "playbook_executed",
                "detail": f"Playbook: {pb['name']}",
            })
    _save_json(ALERTS_FILE, alerts)

    return {"success": True, "alert_id": alert_id, **output}


def get_dashboard_metrics(assets: list[dict] | None = None) -> dict[str, Any]:
    alerts = _load_json(ALERTS_FILE, [])
    incidents = _load_json(INCIDENTS_FILE, [])

    open_alerts = [a for a in alerts if a.get("status") not in ("resolved", "false_positive")]
    counts = {s: 0 for s in ("critical", "high", "medium", "low", "info")}
    for a in open_alerts:
        sev = a.get("severity", "medium")
        counts[sev] = counts.get(sev, 0) + 1

    resolved = [a for a in alerts if a.get("status") == "resolved" and a.get("timeline")]
    mttr_minutes = 0.0
    if resolved:
        deltas = []
        for a in resolved[:20]:
            tl = a.get("timeline", [])
            if len(tl) >= 2:
                try:
                    start = datetime.fromisoformat(tl[0]["at"].replace("Z", "+00:00"))
                    end = datetime.fromisoformat(tl[-1]["at"].replace("Z", "+00:00"))
                    deltas.append((end - start).total_seconds() / 60)
                except ValueError:
                    pass
        if deltas:
            mttr_minutes = round(sum(deltas) / len(deltas), 1)

    event_breakdown: dict[str, int] = {}
    for a in alerts[:100]:
        et = a.get("event_type", "OTHER")
        event_breakdown[et] = event_breakdown.get(et, 0) + 1

    sla_breached = sum(
        1 for a in open_alerts if _sla_status(a).get("breached")
    )

    return {
        "timestamp": _utc_now(),
        "alert_counts": counts,
        "open_alerts": len(open_alerts),
        "total_alerts": len(alerts),
        "open_incidents": sum(1 for i in incidents if i.get("status") not in ("closed",)),
        "total_incidents": len(incidents),
        "mttr_minutes": mttr_minutes,
        "sla_breached": sla_breached,
        "mean_risk_score": round(
            sum(a.get("risk_score", 0) for a in open_alerts) / max(len(open_alerts), 1), 1
        ),
        "event_breakdown": event_breakdown,
        "alert_trends": get_alert_trends(),
        "assets": assets or DEFAULT_ASSETS,
        "top_risk_alerts": [
            _enrich_alert(a) for a in sorted(
                open_alerts, key=lambda x: x.get("risk_score", 0), reverse=True
            )[:5]
        ],
        "telegram_configured": telegram_configured(),
        "settings": get_settings(),
    }


def get_alert_trends(hours: int = 24, buckets: int = 12) -> list[dict[str, Any]]:
    """Alert volume trend — last N hours split into buckets."""
    alerts = _load_json(ALERTS_FILE, [])
    now = datetime.now(timezone.utc)
    span_sec = hours * 3600
    bucket_sec = span_sec / buckets
    result: list[dict[str, Any]] = []

    for i in range(buckets - 1, -1, -1):
        start = now.timestamp() - (i + 1) * bucket_sec
        end = now.timestamp() - i * bucket_sec
        label = datetime.fromtimestamp(start, tz=timezone.utc).strftime("%H:%M")
        count = 0
        for a in alerts:
            try:
                ts = datetime.fromisoformat(a["timestamp"].replace("Z", "+00:00")).timestamp()
                if start <= ts < end:
                    count += 1
            except ValueError:
                continue
        result.append({"hour": label, "count": count})

    return result


def assets_from_vlsm(results: list[dict] | None) -> list[dict[str, Any]]:
    """Build asset inventory from VLSM subnet plan."""
    if not results:
        return DEFAULT_ASSETS
    assets = []
    for r in results:
        crit = "high" if r.get("required", 0) > 50 else "medium"
        assets.append({
            "name": f"{r['department']}-GW",
            "ip": r["gateway"],
            "type": "gateway",
            "criticality": crit,
            "vlan": r["department"],
            "subnet": f"{r['network_id']}/{r['prefix']}",
        })
    return assets


def simulate_demo_alerts(count: int = 3) -> list[dict[str, Any]]:
    """Seed demo alerts for SOC dashboard testing."""
    import random
    devices = DEFAULT_ASSETS
    events = list(EVENT_CATALOG.keys())
    created = []
    for _ in range(min(count, 10)):
        d = random.choice(devices)
        evt = random.choice(events)
        created.append(ingest_alert({
            "device": d["name"],
            "ip": d["ip"],
            "event": evt,
            "status": "CRITICAL" if evt == "ADMIN_BRUTE_FORCE" else "HIGH",
        }, source="simulator"))
    return created


def verify_webhook_secret(provided: str | None) -> bool:
    """
    Protect SOC ingest endpoint.
    - If SOC_WEBHOOK_SECRET is set: require matching X-SOC-Webhook-Secret header.
    - If secret is empty: allow only when FLASK_DEBUG is on (local lab).
      Production / public deploy must set a strong secret.
    """
    expected = os.getenv("SOC_WEBHOOK_SECRET", "").strip()
    debug = os.getenv("FLASK_DEBUG", "0").lower() in ("1", "true", "yes")
    if not expected:
        return debug
    if not provided:
        return False
    return secrets.compare_digest(provided, expected)


def reset_soc_demo_data(alert_count: int = 5) -> dict[str, Any]:
    """
    Wipe bloated lab SOC data and seed a small clean demo set.
    Safe for GitHub demos — no real customer data.
    """
    SOC_DATA_DIR.mkdir(parents=True, exist_ok=True)
    _save_json(ALERTS_FILE, [])
    _save_json(INCIDENTS_FILE, [])
    notif_path = SOC_DATA_DIR / "notifications.json"
    scans_path = SOC_DATA_DIR / "pkt_scans.json"
    _save_json(notif_path, [])
    _save_json(scans_path, [])
    created = simulate_demo_alerts(alert_count)
    return {
        "alerts_seeded": len(created),
        "incidents_cleared": True,
        "message": "SOC demo data reset to a clean lab baseline.",
    }


def seed_initial_data_if_empty() -> None:
    alerts = _load_json(ALERTS_FILE, [])
    if alerts:
        return
    simulate_demo_alerts(5)