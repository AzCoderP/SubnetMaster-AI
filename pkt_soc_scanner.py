"""
Packet Tracer (.pkt) Security Scanner — SOC integration.

Upload a .pkt lab → parse router/switch/PC configs → security score + findings
→ optional SOC alert ingestion.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

from challenge_grader import decrypt_pkt_bytes, parse_topology
from pkt_scan_store import save_scan
from soc_engine import ingest_alert

SEVERITY_WEIGHT = {"critical": 20, "high": 12, "medium": 6, "low": 3, "info": 0}

DEFAULT_HOSTNAMES = {"router", "switch", "r1", "sw1", "router0", "switch0"}


def _finding(
    fid: str,
    *,
    severity: str,
    category: str,
    device: str,
    device_type: str,
    title: str,
    description_az: str,
    description_en: str,
    fix_cli: list[str] | None = None,
    mitre_technique: str = "T1562",
    mitre_name: str = "Impair Defenses",
) -> dict[str, Any]:
    return {
        "id": fid,
        "severity": severity,
        "category": category,
        "device": device,
        "device_type": device_type,
        "title": title,
        "description_az": description_az,
        "description_en": description_en,
        "fix_cli": fix_cli or [],
        "mitre": {
            "tactic": "Defense Evasion",
            "technique": mitre_technique,
            "name": mitre_name,
        },
        "deduction": SEVERITY_WEIGHT.get(severity, 5),
    }


def _config_has(config: str, pattern: str) -> bool:
    return bool(re.search(pattern, config, re.MULTILINE | re.IGNORECASE))


def _config_lacks(config: str, pattern: str) -> bool:
    return not _config_has(config, pattern)


def _scan_router(name: str, config: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    dev = name or "Router"
    low = config.lower()

    if _config_lacks(config, r"^service password-encryption") or "no service password-encryption" in low:
        findings.append(_finding(
            f"{dev}_no_pw_encrypt",
            severity="high",
            category="encryption",
            device=dev,
            device_type="router",
            title="Passwords Not Encrypted",
            description_az="`service password-encryption` aktiv deyil — parolalar açıq mətn saxlanır.",
            description_en="`service password-encryption` is disabled — passwords stored in cleartext.",
            fix_cli=["configure terminal", "service password-encryption", "end"],
            mitre_technique="T1552.001",
            mitre_name="Unsecured Credentials: Credentials In Files",
        ))

    if _config_has(config, r"transport input\s+telnet") or (
        _config_has(config, r"line vty") and _config_lacks(config, r"transport input\s+ssh")
    ):
        findings.append(_finding(
            f"{dev}_telnet",
            severity="critical",
            category="access_control",
            device=dev,
            device_type="router",
            title="Telnet Allowed on VTY",
            description_az="VTY xətlərində Telnet açıqdır — SSH istifadə edin.",
            description_en="Telnet is permitted on VTY lines — use SSH only.",
            fix_cli=[
                "configure terminal",
                "line vty 0 4",
                " transport input ssh",
                " login",
                "end",
            ],
            mitre_technique="T1021",
            mitre_name="Remote Services",
        ))

    if _config_lacks(config, r"ip ssh version 2"):
        findings.append(_finding(
            f"{dev}_no_ssh_v2",
            severity="high",
            category="access_control",
            device=dev,
            device_type="router",
            title="SSH Version 2 Not Enforced",
            description_az="`ip ssh version 2` konfiqurasiya edilməyib.",
            description_en="`ip ssh version 2` is not configured.",
            fix_cli=[
                "configure terminal",
                "ip domain-name corp.local",
                "crypto key generate rsa modulus 2048",
                "ip ssh version 2",
                "end",
            ],
        ))

    if _config_has(config, r"^ip http server") and _config_lacks(config, r"no ip http server"):
        findings.append(_finding(
            f"{dev}_http_server",
            severity="medium",
            category="management",
            device=dev,
            device_type="router",
            title="HTTP Server Enabled",
            description_az="HTTP server aktivdir — `no ip http server` tövsiyə olunur.",
            description_en="HTTP server is enabled — disable with `no ip http server`.",
            fix_cli=["configure terminal", "no ip http server", "no ip http secure-server", "end"],
        ))

    if _config_lacks(config, r"enable secret"):
        findings.append(_finding(
            f"{dev}_no_enable_secret",
            severity="critical",
            category="access_control",
            device=dev,
            device_type="router",
            title="No Enable Secret",
            description_az="`enable secret` təyin edilməyib — privileged mode qorunmasızdır.",
            description_en="No `enable secret` — privileged EXEC mode is unprotected.",
            fix_cli=["configure terminal", "enable secret YourStrongPassword", "end"],
            mitre_technique="T1078",
            mitre_name="Valid Accounts",
        ))

    hostname_m = re.search(r"^hostname\s+(\S+)", config, re.MULTILINE | re.IGNORECASE)
    hostname = (hostname_m.group(1) if hostname_m else dev).lower()
    if hostname in DEFAULT_HOSTNAMES or hostname == dev.lower():
        findings.append(_finding(
            f"{dev}_default_hostname",
            severity="low",
            category="hardening",
            device=dev,
            device_type="router",
            title="Default or Generic Hostname",
            description_az="Router hostname standart/qeyri-peşəkardır — unikal hostname təyin edin.",
            description_en="Router uses a default/generic hostname — set a unique hostname.",
            fix_cli=["configure terminal", f"hostname {dev}-Core", "end"],
        ))

    if _config_has(config, r"snmp-server community\s+public"):
        findings.append(_finding(
            f"{dev}_snmp_public",
            severity="high",
            category="management",
            device=dev,
            device_type="router",
            title="SNMP Community 'public'",
            description_az="SNMP `public` community aşkar edildi — böyük təhlükədir.",
            description_en="SNMP community `public` detected — critical exposure.",
            fix_cli=["configure terminal", "no snmp-server community public", "end"],
            mitre_technique="T1602",
            mitre_name="Data from Configuration Repository",
        ))

    if _config_lacks(config, r"access-class") and _config_has(config, r"line vty"):
        findings.append(_finding(
            f"{dev}_no_vty_acl",
            severity="medium",
            category="access_control",
            device=dev,
            device_type="router",
            title="No ACL on VTY Lines",
            description_az="VTY girişinə IP ACL tətbiq edilməyib.",
            description_en="No IP ACL restricting VTY access.",
            fix_cli=[
                "configure terminal",
                "ip access-list standard MGMT-ONLY",
                " permit 10.10.99.0 0.0.0.255",
                " deny any log",
                "line vty 0 4",
                " access-class MGMT-ONLY in",
                "end",
            ],
        ))

    return findings


def _scan_switch(name: str, config: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    dev = name or "Switch"
    low = config.lower()

    if _config_lacks(config, r"^service password-encryption") or "no service password-encryption" in low:
        findings.append(_finding(
            f"{dev}_no_pw_encrypt",
            severity="high",
            category="encryption",
            device=dev,
            device_type="switch",
            title="Passwords Not Encrypted",
            description_az="Switch-də parol şifrələnməsi aktiv deyil.",
            description_en="Password encryption disabled on switch.",
            fix_cli=["configure terminal", "service password-encryption", "end"],
        ))

    if _config_has(config, r"switchport mode access") and _config_has(config, r"switchport access vlan 1"):
        findings.append(_finding(
            f"{dev}_vlan1_access",
            severity="medium",
            category="network",
            device=dev,
            device_type="switch",
            title="Ports in Default VLAN 1",
            description_az="Portlar default VLAN 1-dədir — VLAN 1-dən qaçının.",
            description_en="Access ports assigned to default VLAN 1 — use dedicated VLANs.",
            fix_cli=["configure terminal", "vlan 10", " name USERS", "interface range fa0/1-12", " switchport access vlan 10", "end"],
        ))

    if _config_has(config, r"switchport mode trunk") and _config_lacks(config, r"switchport trunk native vlan"):
        findings.append(_finding(
            f"{dev}_native_vlan_default",
            severity="medium",
            category="network",
            device=dev,
            device_type="switch",
            title="Trunk Native VLAN Not Changed",
            description_az="Trunk native VLAN 1-də qalıb — VLAN hopping riski.",
            description_en="Trunk uses default native VLAN 1 — VLAN hopping risk.",
            fix_cli=["configure terminal", "interface gi0/1", " switchport trunk native vlan 999", "end"],
            mitre_technique="T1599",
            mitre_name="Network Boundary Bridging",
        ))

    if _config_lacks(config, r"enable secret"):
        findings.append(_finding(
            f"{dev}_no_enable_secret",
            severity="high",
            category="access_control",
            device=dev,
            device_type="switch",
            title="No Enable Secret on Switch",
            description_az="Switch-də enable secret yoxdur.",
            description_en="No enable secret on switch.",
            fix_cli=["configure terminal", "enable secret YourStrongPassword", "end"],
        ))

    return findings


# ===================== ENHANCED SCANNERS (using new parse_topology data) =====================

def _scan_router_enhanced(router: dict) -> list[dict[str, Any]]:
    """Deeper router analysis using interfaces + security posture."""
    findings = []
    name = router.get("name") or "Router"
    config = router.get("config", "")
    sec = router.get("security", {})
    interfaces = router.get("interfaces", [])

    # Use existing logic + new security data
    findings.extend(_scan_router(name, config))

    if not sec.get("has_enable_secret"):
        findings.append(_finding(
            f"{name}_no_enable_secret",
            severity="critical",
            category="access_control",
            device=name,
            device_type="router",
            title="No Enable Secret",
            description_az="Router-da enable secret yoxdur.",
            description_en="Router has no enable secret configured.",
            fix_cli=["configure terminal", "enable secret StrongPass123", "end"],
        ))

    if not sec.get("has_ssh"):
        findings.append(_finding(
            f"{name}_no_ssh",
            severity="high",
            category="encryption",
            device=name,
            device_type="router",
            title="SSH Not Enabled",
            description_az="Router-da SSH aktiv deyil.",
            description_en="SSH is not enabled on the router.",
            fix_cli=["configure terminal", "ip domain-name example.com", "crypto key generate rsa", "line vty 0 4", " transport input ssh", "end"],
        ))

    if sec.get("has_telnet"):
        findings.append(_finding(
            f"{name}_telnet_enabled",
            severity="high",
            category="encryption",
            device=name,
            device_type="router",
            title="Telnet Still Enabled",
            description_az="Telnet aktivdir — şifrəsizdir.",
            description_en="Telnet is enabled (insecure).",
            fix_cli=["configure terminal", "line vty 0 4", " transport input ssh", "end"],
        ))

    return findings


def _scan_switch_enhanced(switch: dict) -> list[dict[str, Any]]:
    """Deeper switch analysis using interfaces + security posture."""
    findings = []
    name = switch.get("name") or "Switch"
    config = switch.get("config", "")
    sec = switch.get("security", {})

    findings.extend(_scan_switch(name, config))

    if not sec.get("has_enable_secret"):
        findings.append(_finding(
            f"{name}_no_enable_secret",
            severity="high",
            category="access_control",
            device=name,
            device_type="switch",
            title="No Enable Secret on Switch",
            description_az="Switch-də enable secret yoxdur.",
            description_en="Switch has no enable secret.",
            fix_cli=["configure terminal", "enable secret YourStrongPass", "end"],
        ))

    if not sec.get("has_ssh"):
        findings.append(_finding(
            f"{name}_ssh_disabled",
            severity="medium",
            category="encryption",
            device=name,
            device_type="switch",
            title="SSH Not Configured",
            description_az="Switch-da SSH konfiqurasiya edilməyib.",
            description_en="SSH is not configured on the switch.",
        ))

    return findings


def _scan_pcs(pcs: list[dict]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen_ips: dict[str, str] = {}

    for pc in pcs:
        name = pc.get("name") or "PC"
        for net in pc.get("networks", []):
            ip = (net.get("ip") or "").strip()
            gw = (net.get("gateway") or "").strip()
            mask = (net.get("mask") or "").strip()
            dhcp = (net.get("dhcp") or "").lower() == "true"

            if ip and ip != "0.0.0.0":
                if ip in seen_ips:
                    findings.append(_finding(
                        f"dup_ip_{ip.replace('.', '_')}",
                        severity="high",
                        category="network",
                        device=name,
                        device_type="pc",
                        title="Duplicate IP Address",
                        description_az=f"IP {ip} artıq {seen_ips[ip]} cihazındadır.",
                        description_en=f"IP {ip} already used on {seen_ips[ip]}.",
                        mitre_technique="T1498",
                        mitre_name="Network Denial of Service",
                    ))
                else:
                    seen_ips[ip] = name

            if dhcp:
                findings.append(_finding(
                    f"{name}_dhcp",
                    severity="low",
                    category="network",
                    device=name,
                    device_type="pc",
                    title="PC Uses DHCP",
                    description_az=f"{name} DHCP istifadə edir — server/infra üçün static IP tövsiyə olunur.",
                    description_en=f"{name} uses DHCP — static IP recommended for infra endpoints.",
                ))

            if ip and gw and mask:
                try:
                    net_obj = ipaddress.ip_network(f"{ip}/{mask}", strict=False)
                    if ipaddress.ip_address(gw) not in net_obj:
                        findings.append(_finding(
                            f"{name}_gw_mismatch",
                            severity="medium",
                            category="network",
                            device=name,
                            device_type="pc",
                            title="Gateway Not in Same Subnet",
                            description_az=f"{name}: gateway {gw} PC subnetində deyil.",
                            description_en=f"{name}: gateway {gw} not in PC subnet.",
                        ))
                except ValueError:
                    pass

    return findings


def _compute_score(findings: list[dict]) -> tuple[int, str, str]:
    deduction = sum(f.get("deduction", 0) for f in findings)
    score = max(0, 100 - deduction)
    if score >= 85:
        return score, "A", "secure"
    if score >= 70:
        return score, "B", "good"
    if score >= 55:
        return score, "C", "fair"
    if score >= 40:
        return score, "D", "weak"
    return score, "F", "critical"


def _summary_counts(findings: list[dict]) -> dict[str, int]:
    counts = {s: 0 for s in ("critical", "high", "medium", "low", "info")}
    for f in findings:
        counts[f.get("severity", "medium")] = counts.get(f.get("severity", "medium"), 0) + 1
    return counts


def _build_device_ip_map(topology: dict) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for r in topology.get("routers", []):
        name = (r.get("name") or "Router").lower()
        for m in re.finditer(r"ip address\s+(\S+)", r.get("config", ""), re.I):
            mapping[name] = m.group(1)
            break
    for s in topology.get("switches", []):
        mapping[(s.get("name") or "Switch").lower()] = ""
    for pc in topology.get("pcs", []):
        name = (pc.get("name") or "PC").lower()
        for net in pc.get("networks", []):
            if net.get("ip"):
                mapping[name] = net["ip"]
    return mapping


def scan_pkt_security(
    pkt_bytes: bytes,
    *,
    ingest_soc_alerts: bool = True,
    lang: str = "az",
    filename: str = "upload.pkt",
    username: str = "",
) -> dict[str, Any]:
    """Full security scan of a Packet Tracer .pkt file."""
    try:
        xml_bytes = decrypt_pkt_bytes(pkt_bytes)
        topology = parse_topology(xml_bytes)
    except Exception as exc:
        return {"success": False, "error": f"Could not read .pkt file: {exc}"}

    routers = topology.get("routers", [])
    switches = topology.get("switches", [])
    pcs = topology.get("pcs", [])

    if not routers and not switches and not pcs:
        return {
            "success": False,
            "error": "No router, switch, or PC devices found in this .pkt file.",
        }

    findings: list[dict[str, Any]] = []

    # Use enhanced device data (interfaces + security posture)
    for r in routers:
        findings.extend(_scan_router_enhanced(r))
    for s in switches:
        findings.extend(_scan_switch_enhanced(s))
    findings.extend(_scan_pcs(pcs))

    score, grade, status = _compute_score(findings)
    counts = _summary_counts(findings)

    devices_summary = {
        "routers": len(routers),
        "switches": len(switches),
        "pcs": len(pcs),
        "router_names": [r.get("name") or "Router" for r in routers],
        "switch_names": [s.get("name") or "Switch" for s in switches],
    }

    soc_alerts: list[dict[str, Any]] = []
    if ingest_soc_alerts:
        for f in findings:
            if f["severity"] not in ("critical", "high", "medium"):
                continue
            desc = f["description_az"] if lang == "az" else f["description_en"]
            alert = ingest_alert({
                "device": f["device"],
                "ip": _device_ip(f["device"], topology),
                "event": "COMPLIANCE_VIOLATION",
                "severity": f["severity"].upper(),
                "description": f"[PKT Scan] {f['title']}: {desc}",
                "source": "pkt_security_scan",
            }, source="pkt_scan")
            soc_alerts.append({"finding_id": f["id"], "alert_id": alert["id"]})

    tips_az = []
    tips_en = []
    if counts["critical"]:
        tips_az.append("KRİTİK: Telnet və enable secret problemlərini dərhal düzəldin.")
        tips_en.append("CRITICAL: Fix Telnet and enable secret issues immediately.")
    if counts["high"]:
        tips_az.append("SSH v2 və parol şifrələnməsini aktiv edin.")
        tips_en.append("Enable SSH v2 and password encryption.")
    if not findings:
        tips_az.append("Əla! Əsas təhlükəsizlik yoxlamalarından keçdi.")
        tips_en.append("Great! Passed core security checks.")
    else:
        tips_az.append("Hər finding üçün Fix CLI bloklarını router/switch-ə tətbiq edin.")
        tips_en.append("Apply Fix CLI blocks to each device in Packet Tracer.")

    device_ip_map = _build_device_ip_map(topology)

    result = {
        "success": True,
        "security_score": score,
        "grade": grade,
        "status": status,
        "finding_counts": counts,
        "total_findings": len(findings),
        "findings": findings,
        "devices": devices_summary,
        "device_ip_map": device_ip_map,
        "soc_alerts_created": len(soc_alerts),
        "soc_alerts": soc_alerts,
        "tips_az": tips_az,
        "tips_en": tips_en,
        "verdict_az": _verdict_az(score, status),
        "verdict_en": _verdict_en(score, status),
    }

    record = save_scan(filename, result, username=username)
    result["scan_id"] = record["id"]
    return result


def _device_ip(device_name: str, topology: dict) -> str:
    for r in topology.get("routers", []):
        if (r.get("name") or "").lower() == device_name.lower():
            for m in re.finditer(r"ip address\s+(\S+)", r.get("config", ""), re.I):
                return m.group(1)
    for pc in topology.get("pcs", []):
        if (pc.get("name") or "").lower() == device_name.lower():
            for net in pc.get("networks", []):
                if net.get("ip"):
                    return net["ip"]
    return ""


def _verdict_az(score: int, status: str) -> str:
    if status == "secure":
        return f"Şəbəkə təhlükəsizlik baxımından yaxşıdır ({score}/100)."
    if status == "good":
        return f"Yaxşı, amma bir neçə hardening addımı lazımdır ({score}/100)."
    if status == "fair":
        return f"Orta risk — Packet Tracer labını production üslubunda düzəldin ({score}/100)."
    return f"Yüksək risk — bu konfiqurasiya real şəbəkədə təhlükəlidir ({score}/100)."


def _verdict_en(score: int, status: str) -> str:
    if status == "secure":
        return f"Network is in good security shape ({score}/100)."
    if status == "good":
        return f"Good, but several hardening steps needed ({score}/100)."
    if status == "fair":
        return f"Moderate risk — harden this lab before treating it as production-like ({score}/100)."
    return f"High risk — this configuration would be dangerous on a real network ({score}/100)."