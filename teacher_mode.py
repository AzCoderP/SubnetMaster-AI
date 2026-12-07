"""
Teacher Mode — analyze Packet Tracer .pkt files, find config mistakes,
and return visual feedback plus correct Cisco CLI fixes.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

from challenge_grader import decrypt_pkt_bytes, parse_topology


def _suggest_host_ip(network_id: str, prefix: int | str, gateway: str) -> str:
    try:
        net = ipaddress.ip_network(f"{network_id}/{prefix}", strict=False)
        for host in net.hosts():
            if str(host) != gateway:
                return str(host)
    except ValueError:
        pass
    return gateway


def _ip_in_subnet(ip: str, network_id: str, prefix: int | str) -> bool:
    try:
        net = ipaddress.ip_network(f"{network_id}/{prefix}", strict=False)
        return ipaddress.ip_address(ip) in net
    except ValueError:
        return False


def _mask_matches(mask: str, expected_mask: str) -> bool:
    try:
        return ipaddress.ip_address(mask) == ipaddress.ip_address(expected_mask)
    except ValueError:
        return mask == expected_mask


def _issue(
    issue_id: str,
    *,
    severity: str,
    device_type: str,
    device_name: str,
    category: str,
    field: str,
    location: str,
    wrong: str | None,
    correct: str | None,
    message_az: str,
    message_en: str,
    fix_cli: list[str] | None = None,
    fix_steps: list[str] | None = None,
    highlight: dict | None = None,
) -> dict[str, Any]:
    return {
        "id": issue_id,
        "severity": severity,
        "device_type": device_type,
        "device_name": device_name,
        "category": category,
        "field": field,
        "location": location,
        "wrong": wrong,
        "correct": correct,
        "message_az": message_az,
        "message_en": message_en,
        "fix_cli": fix_cli or [],
        "fix_steps": fix_steps or [],
        "highlight": highlight or {},
    }


def _parse_router_interfaces(config: str) -> list[dict[str, Any]]:
    interfaces: list[dict[str, Any]] = []
    blocks = re.split(r"(?=^interface\s+)", config, flags=re.MULTILINE | re.IGNORECASE)
    for block in blocks:
        if not block.strip().lower().startswith("interface"):
            continue
        lines = block.strip().splitlines()
        name_match = re.match(r"interface\s+(\S+)", lines[0], re.IGNORECASE)
        if not name_match:
            continue
        name = name_match.group(1)
        ip = mask = vlan = None
        shutdown = False
        for line in lines[1:]:
            low = line.strip().lower()
            if low == "shutdown":
                shutdown = True
            m = re.search(r"ip address\s+(\S+)\s+(\S+)", line, re.IGNORECASE)
            if m:
                ip, mask = m.group(1), m.group(2)
            m = re.search(r"encapsulation\s+dot1Q\s+(\d+)", line, re.IGNORECASE)
            if m:
                vlan = int(m.group(1))
        interfaces.append({
            "name": name,
            "ip": ip,
            "mask": mask,
            "vlan": vlan,
            "shutdown": shutdown,
        })
    return interfaces


def _parse_switch_vlans(config: str) -> set[int]:
    return {int(m.group(1)) for m in re.finditer(r"^vlan\s+(\d+)\b", config, re.MULTILINE | re.IGNORECASE)}


def _vlan_for_department(dept_index: int) -> int:
    return (dept_index + 1) * 10


def _department_for_pc(pc_index: int, expected_results: list[dict], tasks: list[dict] | None) -> dict | None:
    if tasks:
        for task in tasks:
            if task.get("check") == "pc_network" and task.get("pc_index") == pc_index:
                dept = task.get("department")
                if dept:
                    for r in expected_results:
                        if r["department"] == dept:
                            return r
    if pc_index < len(expected_results):
        return expected_results[pc_index]
    return None


def _collect_all_ips(topology: dict) -> list[tuple[str, str, str]]:
    """Return (device_name, role, ip) tuples."""
    entries: list[tuple[str, str, str]] = []
    for router in topology["routers"]:
        for iface in _parse_router_interfaces(router["config"]):
            if iface["ip"]:
                entries.append((router["name"] or "Router", iface["name"], iface["ip"]))
    for pc in topology["pcs"]:
        for net in pc["networks"]:
            if net.get("ip") and net["ip"] != "0.0.0.0":
                entries.append((pc["name"] or "PC", "Desktop IP", net["ip"]))
    return entries


def _build_device_snapshots(topology: dict) -> list[dict[str, Any]]:
    snapshots: list[dict[str, Any]] = []

    for router in topology["routers"]:
        snapshots.append({
            "type": "router",
            "name": router["name"] or "Router0",
            "model": "1941",
            "interfaces": _parse_router_interfaces(router["config"]),
            "hostname": _extract_hostname(router["config"]),
        })

    for switch in topology["switches"]:
        snapshots.append({
            "type": "switch",
            "name": switch["name"] or "Switch0",
            "model": "2960-24TT",
            "vlans": sorted(_parse_switch_vlans(switch["config"])),
            "hostname": _extract_hostname(switch["config"]),
        })

    for pc in topology["pcs"]:
        snapshots.append({
            "type": "pc",
            "name": pc["name"] or "PC",
            "networks": pc["networks"],
        })

    return snapshots


def _extract_hostname(config: str) -> str | None:
    m = re.search(r"^hostname\s+(\S+)", config, re.MULTILINE | re.IGNORECASE)
    return m.group(1) if m else None


def _expected_vlan_map(expected_results: list[dict]) -> dict[str, int]:
    mapping: dict[str, int] = {}
    for i, r in enumerate(expected_results):
        mapping[r["department"]] = _vlan_for_department(i)
    return mapping


def _router_fix_subif(vlan: int, ip: str, mask: str) -> list[str]:
    return [
        f"interface GigabitEthernet0/0.{vlan}",
        f" encapsulation dot1Q {vlan}",
        f" ip address {ip} {mask}",
        " no shutdown",
    ]


def _router_fix_physical(ip: str, mask: str) -> list[str]:
    return [
        "interface GigabitEthernet0/0",
        f" ip address {ip} {mask}",
        " no shutdown",
    ]


def _switch_vlan_fix(vlans: list[int], names: dict[int, str] | None = None) -> list[str]:
    lines: list[str] = []
    names = names or {}
    for vlan in vlans:
        lines.append(f"vlan {vlan}")
        if vlan in names:
            lines.append(f" name {names[vlan]}")
    return lines


def _pc_fix_steps(pc_name: str, ip: str, mask: str, gateway: str) -> list[str]:
    return [
        f"{pc_name} → Desktop → IP Configuration",
        f"IPv4 Address: {ip}",
        f"Subnet Mask: {mask}",
        f"Default Gateway: {gateway}",
        "Disable DHCP / Use static IP",
    ]


def analyze_teacher_mode(
    pkt_bytes: bytes,
    *,
    expected_results: list[dict] | None = None,
    base_network: str | None = None,
    tasks: list[dict] | None = None,
    expected_hostname: str | None = None,
    lang: str = "az",
) -> dict[str, Any]:
    try:
        xml_bytes = decrypt_pkt_bytes(pkt_bytes)
        topology = parse_topology(xml_bytes)
    except Exception as exc:
        return {"success": False, "error": f"Could not read .pkt file: {exc}"}
    if not any(topology.values()):
        return {"success": False, "error": "No readable devices in this lab; a score cannot be calculated."}

    issues: list[dict[str, Any]] = []
    fix_cli_blocks: list[str] = []
    expected_results = expected_results or []

    snapshots = _build_device_snapshots(topology)
    vlan_by_dept = _expected_vlan_map(expected_results) if expected_results else {}

    # ── Duplicate IPs ──────────────────────────────────────────
    seen: dict[str, str] = {}
    for device_name, role, ip in _collect_all_ips(topology):
        if ip in seen:
            issues.append(_issue(
                f"dup_{ip.replace('.', '_')}",
                severity="error",
                device_type="network",
                device_name=device_name,
                category="duplicate_ip",
                field="IP Address",
                location=f"{device_name} ({role})",
                wrong=ip,
                correct=None,
                message_az=f"Bu IP ({ip}) artıq {seen[ip]} cihazında istifadə olunur — konflikt var!",
                message_en=f"IP {ip} is already used on {seen[ip]} — conflict detected.",
                fix_cli=["! Assign a unique IP to each device"],
            ))
        else:
            seen[ip] = f"{device_name} ({role})"

    # ── Router hostname ────────────────────────────────────────
    if expected_hostname and topology["routers"]:
        router = topology["routers"][0]
        actual = _extract_hostname(router["config"])
        if not actual or actual.lower() != expected_hostname.lower():
            issues.append(_issue(
                "hostname",
                severity="warning",
                device_type="router",
                device_name=router["name"] or "Router0",
                category="hostname",
                field="Hostname",
                location="Router → global config",
                wrong=actual or "(not set)",
                correct=expected_hostname,
                message_az=f"Bax, router hostname səhvdir — `{expected_hostname}` olmalıdır.",
                message_en=f"Router hostname should be `{expected_hostname}`.",
                fix_cli=[
                    "configure terminal",
                    f"hostname {expected_hostname}",
                    "end",
                ],
                highlight={"config_line": f"hostname {expected_hostname}"},
            ))
            fix_cli_blocks.append("\n".join([
                "configure terminal",
                f"hostname {expected_hostname}",
                "end",
            ]))

    # ── Router gateways (per department) ───────────────────────
    if expected_results and topology["routers"]:
        router = topology["routers"][0]
        interfaces = _parse_router_interfaces(router["config"])
        multi_vlan = len(expected_results) > 1

        for i, exp in enumerate(expected_results):
            dept = exp["department"]
            gw = exp["gateway"]
            mask = exp["subnet_mask"]
            vlan = vlan_by_dept.get(dept)

            if multi_vlan:
                match = next(
                    (iface for iface in interfaces
                     if iface["vlan"] == vlan and iface["ip"] == gw and _mask_matches(iface["mask"] or "", mask)),
                    None,
                )
                wrong_iface = next((iface for iface in interfaces if iface["vlan"] == vlan), None)
                if not match:
                    wrong_ip = wrong_iface["ip"] if wrong_iface else None
                    wrong_mask = wrong_iface["mask"] if wrong_iface else None
                    subif = f"GigabitEthernet0/0.{vlan}"
                    issues.append(_issue(
                        f"router_gw_{dept}",
                        severity="error",
                        device_type="router",
                        device_name=router["name"] or "Router0",
                        category="gateway",
                        field="Sub-interface IP",
                        location=f"{router['name'] or 'Router0'} → {subif}",
                        wrong=f"{wrong_ip}/{wrong_mask}" if wrong_ip else "(missing)",
                        correct=f"{gw}/{mask}",
                        message_az=(
                            f"Bax, {dept} üçün gateway səhvdir — `{gw}` və mask `{mask}` "
                            f"olmalıdır (VLAN {vlan})."
                        ),
                        message_en=(
                            f"{dept} gateway should be `{gw}` with mask `{mask}` on VLAN {vlan}."
                        ),
                        fix_cli=[
                            "configure terminal",
                            *_router_fix_subif(vlan, gw, mask),
                            "end",
                        ],
                        highlight={"interface": subif, "vlan": vlan},
                    ))
                    fix_cli_blocks.append("\n".join([
                        "configure terminal",
                        *_router_fix_subif(vlan, gw, mask),
                        "end",
                    ]))
                elif wrong_iface and wrong_iface.get("shutdown"):
                    issues.append(_issue(
                        f"router_down_{dept}",
                        severity="error",
                        device_type="router",
                        device_name=router["name"] or "Router0",
                        category="interface_state",
                        field="Interface status",
                        location=subif,
                        wrong="shutdown",
                        correct="no shutdown",
                        message_az=f"{subif} söndürülüb (shutdown) — `no shutdown` yazın.",
                        message_en=f"{subif} is shutdown — run `no shutdown`.",
                        fix_cli=["configure terminal", f"interface {subif}", " no shutdown", "end"],
                    ))
            else:
                match = next(
                    (iface for iface in interfaces
                     if iface["ip"] == gw and _mask_matches(iface["mask"] or "", mask)),
                    None,
                )
                if not match:
                    wrong = next((iface for iface in interfaces if iface["ip"]), None)
                    issues.append(_issue(
                        f"router_gw_{dept}",
                        severity="error",
                        device_type="router",
                        device_name=router["name"] or "Router0",
                        category="gateway",
                        field="Interface IP",
                        location=f"{router['name'] or 'Router0'} → GigabitEthernet0/0",
                        wrong=f"{wrong['ip']}/{wrong['mask']}" if wrong and wrong["ip"] else "(missing)",
                        correct=f"{gw}/{mask}",
                        message_az=f"Bax, router IP səhvdir — doğrusu `{gw}` / `{mask}` olmalıdır.",
                        message_en=f"Router IP should be `{gw}` / `{mask}`.",
                        fix_cli=[
                            "configure terminal",
                            *_router_fix_physical(gw, mask),
                            "end",
                        ],
                    ))
                    fix_cli_blocks.append("\n".join([
                        "configure terminal",
                        *_router_fix_physical(gw, mask),
                        "end",
                    ]))

    # ── Switch VLANs ───────────────────────────────────────────
    if expected_results and topology["switches"] and len(expected_results) > 1:
        switch = topology["switches"][0]
        present = _parse_switch_vlans(switch["config"])
        needed = sorted(vlan_by_dept.values())
        missing = [v for v in needed if v not in present]
        if missing:
            names = {vlan_by_dept[d]: d for d in vlan_by_dept}
            issues.append(_issue(
                "switch_vlans",
                severity="error",
                device_type="switch",
                device_name=switch["name"] or "Switch0",
                category="vlan",
                field="VLAN database",
                location=f"{switch['name'] or 'Switch0'} → VLAN config",
                wrong=f"Missing VLANs: {missing}",
                correct=f"VLANs {needed}",
                message_az=f"Switch-də VLAN-lar əskikdir: {missing}. Yaradın və portlara təyin edin.",
                message_en=f"Switch is missing VLANs: {missing}.",
                fix_cli=[
                    "configure terminal",
                    *_switch_vlan_fix(missing, names),
                    "end",
                ],
            ))
            fix_cli_blocks.append("\n".join([
                "configure terminal",
                *_switch_vlan_fix(missing, names),
                "end",
            ]))

    # ── PC configurations ──────────────────────────────────────
    for pc_index, pc in enumerate(topology["pcs"]):
        exp = _department_for_pc(pc_index, expected_results, tasks) if expected_results else None
        pc_name = pc["name"] or f"PC{pc_index}"

        if not pc["networks"]:
            if exp:
                host_ip = _suggest_host_ip(exp["network_id"], exp["prefix"], exp["gateway"])
                issues.append(_issue(
                    f"pc_empty_{pc_index}",
                    severity="error",
                    device_type="pc",
                    device_name=pc_name,
                    category="missing_config",
                    field="IP Configuration",
                    location=f"{pc_name} → Desktop → IP Configuration",
                    wrong="(not configured)",
                    correct=f"{host_ip} / {exp['subnet_mask']}",
                    message_az=f"{pc_name}-da IP konfiqurasiyası yoxdur — static IP təyin edin.",
                    message_en=f"{pc_name} has no IP configuration.",
                    fix_steps=_pc_fix_steps(pc_name, host_ip, exp["subnet_mask"], exp["gateway"]),
                ))
            continue

        net = pc["networks"][0]
        ip = (net.get("ip") or "").strip()
        mask = (net.get("mask") or "").strip()
        gw = (net.get("gateway") or "").strip()
        dhcp = (net.get("dhcp") or "").lower() == "true"

        if dhcp:
            issues.append(_issue(
                f"pc_dhcp_{pc_index}",
                severity="warning",
                device_type="pc",
                device_name=pc_name,
                category="dhcp",
                field="DHCP",
                location=f"{pc_name} → Desktop → IP Configuration",
                wrong="DHCP enabled",
                correct="Static IP",
                message_az=f"{pc_name} hələ DHCP istifadə edir — static IP yazın.",
                message_en=f"{pc_name} still uses DHCP — set static IP.",
            ))

        if not exp:
            if gw and ip and not _same_subnet(ip, gw, mask):
                issues.append(_issue(
                    f"pc_gw_mismatch_{pc_index}",
                    severity="error",
                    device_type="pc",
                    device_name=pc_name,
                    category="gateway",
                    field="Default Gateway",
                    location=f"{pc_name} → Default Gateway",
                    wrong=gw,
                    correct="(same subnet as PC)",
                    message_az=f"Gateway `{gw}` PC IP `{ip}` ilə eyni subnet-də deyil.",
                    message_en=f"Gateway `{gw}` is not in the same subnet as PC `{ip}`.",
                ))
            continue

        dept = exp["department"]
        host_ip = _suggest_host_ip(exp["network_id"], exp["prefix"], exp["gateway"])

        if not ip or ip == "0.0.0.0":
            issues.append(_issue(
                f"pc_no_ip_{pc_index}",
                severity="error",
                device_type="pc",
                device_name=pc_name,
                category="ip_address",
                field="IP Address",
                location=f"{pc_name} → Desktop → IP Configuration",
                wrong="(empty)",
                correct=host_ip,
                message_az=f"Bax, {pc_name}-da IP yoxdur — `{host_ip}` yazın ({dept} subnet).",
                message_en=f"{pc_name} needs IP `{host_ip}` in {dept} subnet.",
                fix_steps=_pc_fix_steps(pc_name, host_ip, exp["subnet_mask"], exp["gateway"]),
            ))
        elif not _ip_in_subnet(ip, exp["network_id"], exp["prefix"]):
            issues.append(_issue(
                f"pc_wrong_subnet_{pc_index}",
                severity="error",
                device_type="pc",
                device_name=pc_name,
                category="ip_address",
                field="IP Address",
                location=f"{pc_name} → Desktop → IP Configuration",
                wrong=ip,
                correct=host_ip,
                message_az=(
                    f"Bax, bura səhv IP yazmısan — `{ip}` {dept} subnetində deyil. "
                    f"Doğrusu `{host_ip}` olmalıdır ({exp['network_id']}/{exp['prefix']})."
                ),
                message_en=(
                    f"Wrong IP `{ip}` — should be `{host_ip}` in {dept} "
                    f"({exp['network_id']}/{exp['prefix']})."
                ),
                fix_steps=_pc_fix_steps(pc_name, host_ip, exp["subnet_mask"], exp["gateway"]),
                highlight={"department": dept, "network": f"{exp['network_id']}/{exp['prefix']}"},
            ))

        if mask and not _mask_matches(mask, exp["subnet_mask"]):
            issues.append(_issue(
                f"pc_wrong_mask_{pc_index}",
                severity="error",
                device_type="pc",
                device_name=pc_name,
                category="subnet_mask",
                field="Subnet Mask",
                location=f"{pc_name} → Subnet Mask",
                wrong=mask,
                correct=exp["subnet_mask"],
                message_az=f"Mask səhvdir — `{exp['subnet_mask']}` olmalıdır.",
                message_en=f"Subnet mask should be `{exp['subnet_mask']}`.",
                fix_steps=_pc_fix_steps(pc_name, ip if _ip_in_subnet(ip, exp["network_id"], exp["prefix"]) else host_ip,
                                        exp["subnet_mask"], exp["gateway"]),
            ))

        if gw and gw != exp["gateway"]:
            issues.append(_issue(
                f"pc_wrong_gw_{pc_index}",
                severity="error",
                device_type="pc",
                device_name=pc_name,
                category="gateway",
                field="Default Gateway",
                location=f"{pc_name} → Default Gateway",
                wrong=gw,
                correct=exp["gateway"],
                message_az=f"Gateway səhvdir — `{exp['gateway']}` olmalıdır ({dept}).",
                message_en=f"Default gateway should be `{exp['gateway']}` for {dept}.",
                fix_steps=_pc_fix_steps(pc_name, ip if _ip_in_subnet(ip, exp["network_id"], exp["prefix"]) else host_ip,
                                        exp["subnet_mask"], exp["gateway"]),
            ))
        elif not gw:
            issues.append(_issue(
                f"pc_missing_gw_{pc_index}",
                severity="warning",
                device_type="pc",
                device_name=pc_name,
                category="gateway",
                field="Default Gateway",
                location=f"{pc_name} → Default Gateway",
                wrong="(empty)",
                correct=exp["gateway"],
                message_az=f"Default gateway boşdur — `{exp['gateway']}` yazın.",
                message_en=f"Set default gateway to `{exp['gateway']}`.",
                fix_steps=_pc_fix_steps(pc_name, ip if _ip_in_subnet(ip, exp["network_id"], exp["prefix"]) else host_ip,
                                        exp["subnet_mask"], exp["gateway"]),
            ))

    # ── No reference plan: generic sanity checks ───────────────
    if not expected_results:
        for pc_index, pc in enumerate(topology["pcs"]):
            for net in pc.get("networks", []):
                ip = net.get("ip", "")
                gw = net.get("gateway", "")
                mask = net.get("mask", "")
                if ip and gw and mask and not _same_subnet(ip, gw, mask):
                    issues.append(_issue(
                        f"generic_gw_{pc_index}",
                        severity="error",
                        device_type="pc",
                        device_name=pc["name"] or f"PC{pc_index}",
                        category="gateway",
                        field="Default Gateway",
                        location="PC IP Configuration",
                        wrong=gw,
                        correct="(gateway in same subnet)",
                        message_az="PC və gateway eyni subnet-də deyil.",
                        message_en="PC and default gateway are not in the same subnet.",
                    ))

    error_count = sum(1 for i in issues if i["severity"] == "error")
    warning_count = sum(1 for i in issues if i["severity"] == "warning")

    combined_cli = "\n!\n".join(block for block in fix_cli_blocks if block.strip())
    if combined_cli:
        combined_cli = "!\n! SubnetMaster AI — Teacher Mode fix script\n!\n" + combined_cli

    health = 100
    if issues:
        health = max(0, 100 - error_count * 15 - warning_count * 5)
    if not expected_results:
        from lab_analyzer import diagnose, score_checks
        devices = [{**device, "kind": kind} for key, kind in (("routers", "router"), ("switches", "switch"), ("pcs", "endpoint"), ("other", "other")) for device in topology[key]]
        health = score_checks(diagnose(devices))["percent"]

    return {
        "success": True,
        "lang": lang,
        "reference": {
            "base_network": base_network,
            "departments": [r["department"] for r in expected_results],
            "has_plan": bool(expected_results),
        },
        "topology_summary": {
            "routers": len(topology["routers"]),
            "switches": len(topology["switches"]),
            "pcs": len(topology["pcs"]),
        },
        "devices": snapshots,
        "issues": issues,
        "issue_count": len(issues),
        "error_count": error_count,
        "warning_count": warning_count,
        "health_score": health,
        "score_basis": "Static diagnostic checks only; not overall lab correctness" if not expected_results else "Legacy reference-plan health heuristic; not a complete task rubric",
        "fix_script": combined_cli,
        "status": "clean" if not issues else ("critical" if error_count else "warnings"),
    }


def _same_subnet(ip: str, gateway: str, mask: str) -> bool:
    try:
        pc_net = ipaddress.ip_network(f"{ip}/{mask}", strict=False)
        return ipaddress.ip_address(gateway) in pc_net
    except ValueError:
        return False
