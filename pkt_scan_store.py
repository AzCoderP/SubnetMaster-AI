"""Persist Packet Tracer security scan history."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCANS_FILE = Path(__file__).resolve().parent / "data" / "soc" / "pkt_scans.json"
MAX_SCANS = 50


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _load() -> list[dict[str, Any]]:
    SCANS_FILE.parent.mkdir(parents=True, exist_ok=True)
    if not SCANS_FILE.exists():
        return []
    try:
        with open(SCANS_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return []


def _save(scans: list[dict[str, Any]]) -> None:
    SCANS_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = SCANS_FILE.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(scans[:MAX_SCANS], f, indent=2, ensure_ascii=False)
    tmp.replace(SCANS_FILE)


def save_scan(
    filename: str,
    result: dict[str, Any],
    *,
    username: str = "",
) -> dict[str, Any]:
    record = {
        "id": f"SCAN-{uuid.uuid4().hex[:10]}",
        "timestamp": _utc_now(),
        "filename": filename,
        "username": username,
        "security_score": result.get("security_score", 0),
        "grade": result.get("grade", "F"),
        "status": result.get("status", "critical"),
        "total_findings": result.get("total_findings", 0),
        "finding_counts": result.get("finding_counts", {}),
        "devices": result.get("devices", {}),
        "soc_alerts_created": result.get("soc_alerts_created", 0),
        "findings": result.get("findings", []),
        "device_ip_map": result.get("device_ip_map", {}),
        "verdict_az": result.get("verdict_az", ""),
        "verdict_en": result.get("verdict_en", ""),
    }
    scans = _load()
    scans.insert(0, record)
    _save(scans)
    return record


def get_scan_history(limit: int = 15) -> list[dict[str, Any]]:
    scans = _load()
    return [
        {
            "id": s["id"],
            "timestamp": s["timestamp"],
            "filename": s["filename"],
            "username": s.get("username", ""),
            "security_score": s["security_score"],
            "grade": s["grade"],
            "status": s["status"],
            "total_findings": s["total_findings"],
            "soc_alerts_created": s.get("soc_alerts_created", 0),
        }
        for s in scans[:limit]
    ]


def get_scan(scan_id: str) -> dict[str, Any] | None:
    for s in _load():
        if s["id"] == scan_id:
            return s
    return None


def export_hardening_script(scan_id: str) -> str | None:
    scan = get_scan(scan_id)
    if not scan:
        return None
    lines = [
        "! SubnetMaster AI — Network Hardening Script",
        f"! Scan: {scan_id} · Score: {scan['security_score']}/100 ({scan['grade']})",
        f"! File: {scan.get('filename', 'unknown.pkt')}",
        "!",
    ]
    current_device = None
    for f in scan.get("findings", []):
        dev = f.get("device", "Device")
        if dev != current_device:
            lines.append("!")
            lines.append(f"! === {dev} ({f.get('device_type', '')}) ===")
            current_device = dev
        lines.append(f"! [{f.get('severity', '').upper()}] {f.get('title', '')}")
        for cli in f.get("fix_cli", []):
            lines.append(cli)
        lines.append("!")
    return "\n".join(lines)