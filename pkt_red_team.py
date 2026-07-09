"""
Red Team simulation — generate realistic SOC attacks from PKT scan vulnerabilities.
"""
from __future__ import annotations

from typing import Any

from soc_engine import ingest_alert

# Finding title keywords → attack event to simulate
ATTACK_MAP: list[tuple[str, str, str]] = [
    ("Telnet", "ADMIN_BRUTE_FORCE", "critical"),
    ("Enable Secret", "ADMIN_BRUTE_FORCE", "critical"),
    ("SSH Version", "UNAUTHORIZED_SSH", "high"),
    ("SNMP", "PORT_SCAN", "high"),
    ("HTTP Server", "CONFIG_CHANGE", "medium"),
    ("ACL on VTY", "PORT_SCAN", "medium"),
    ("VLAN 1", "VLAN_HOPPING", "high"),
    ("native VLAN", "VLAN_HOPPING", "high"),
    ("Duplicate IP", "SUBNET_CONFLICT", "high"),
    ("Passwords Not Encrypted", "COMPLIANCE_VIOLATION", "medium"),
]


def simulate_red_team(
    findings: list[dict[str, Any]],
    topology_devices: dict[str, Any],
    *,
    device_ip_map: dict[str, str] | None = None,
    assets: list[dict] | None = None,
) -> list[dict[str, Any]]:
    """Create SOC alerts simulating attacks that exploit found weaknesses."""
    created: list[dict[str, Any]] = []
    seen_events: set[str] = set()

    device_ips = device_ip_map or _build_ip_map(topology_devices)

    for finding in findings:
        title = finding.get("title", "")
        device = finding.get("device", "Unknown")
        for keyword, event, severity in ATTACK_MAP:
            if keyword.lower() not in title.lower():
                continue
            key = f"{device}:{event}"
            if key in seen_events:
                break
            seen_events.add(key)

            ip = device_ips.get(device.lower(), "") or device_ips.get(device, "")
            alert = ingest_alert({
                "device": device,
                "ip": ip,
                "event": event,
                "severity": severity,
                "description": (
                    f"[Red Team Sim] Exploiting: {finding.get('title')} on {device} "
                    f"(from PKT security scan)"
                ),
                "source": "red_team_sim",
            }, source="red_team_sim", assets=assets)
            created.append(alert)
            break

    return created


def _build_ip_map(devices: dict[str, Any]) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for name in devices.get("router_names", []):
        mapping[name.lower()] = ""
    for name in devices.get("switch_names", []):
        mapping[name.lower()] = ""
    return mapping