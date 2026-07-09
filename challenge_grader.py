"""
Grade uploaded Packet Tracer .pkt files against challenge task expectations.
"""
from __future__ import annotations

import ipaddress
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent
UNPACKET_DIR = PROJECT_ROOT / "vendor" / "Unpacket"

if str(UNPACKET_DIR) not in sys.path:
    sys.path.insert(0, str(UNPACKET_DIR))

from Decipher.pt_crypto import decrypt_pkt  # noqa: E402


def decrypt_pkt_bytes(pkt_bytes: bytes) -> bytes:
    return decrypt_pkt(pkt_bytes)


def _running_config_text(device: ET.Element) -> str:
    lines = []
    engine = device.find("ENGINE")
    if engine is None:
        return ""
    for tag in ("RUNNINGCONFIG", "STARTUPCONFIG"):
        cfg = engine.find(tag)
        if cfg is None:
            continue
        for line_el in cfg.findall("LINE"):
            if line_el.text:
                lines.append(line_el.text.strip())
    return "\n".join(lines)


def _device_model(device: ET.Element) -> str:
    type_el = device.find("./ENGINE/TYPE")
    if type_el is None:
        return ""
    return type_el.get("model", "") or (type_el.text or "")


def _device_name(device: ET.Element) -> str:
    name_el = device.find("./ENGINE/NAME")
    return (name_el.text or "") if name_el is not None else ""


def _pc_network_settings(device: ET.Element) -> list[dict[str, str]]:
    settings = []
    for port in device.findall(".//PORT"):
        if port.findtext("TYPE") != "eCopperFastEthernet":
            continue
        settings.append({
            "ip": (port.findtext("IP") or "").strip(),
            "mask": (port.findtext("SUBNET") or "").strip(),
            "gateway": (port.findtext("PORT_GATEWAY") or "").strip(),
            "dhcp": (port.findtext("PORT_DHCP_ENABLE") or "").strip().lower(),
        })
    return settings


def parse_topology(xml_bytes: bytes) -> dict[str, Any]:
    """
    Enhanced .pkt parser — extracts routers, switches, PCs with richer info.
    Supports more models and extracts interfaces + basic security data.
    """
    root = ET.fromstring(xml_bytes)
    devices = root.find("./NETWORK/DEVICES")
    parsed = {"routers": [], "switches": [], "pcs": [], "other": []}

    if devices is None:
        return parsed

    for device in devices.findall("DEVICE"):
        model = _device_model(device)
        name = _device_name(device)
        config = _running_config_text(device)

        device_data = {
            "name": name,
            "model": model,
            "config": config,
            "interfaces": _extract_interfaces(config),
            "security": _extract_security_info(config),
        }

        if any(x in model for x in ["1941", "2901", "2911", "4331", "ISR"]):
            parsed["routers"].append(device_data)
        elif any(x in model for x in ["2960", "3560", "3750", "Switch"]):
            parsed["switches"].append(device_data)
        elif "PC" in model or "PC-PT" in model:
            nets = _pc_network_settings(device)
            device_data["networks"] = nets
            parsed["pcs"].append(device_data)
        else:
            parsed["other"].append(device_data)

    return parsed


def _extract_interfaces(config: str) -> list[dict]:
    """Extract interface + IP information from running config."""
    interfaces = []
    current = None
    for line in config.splitlines():
        line = line.strip()
        if line.startswith("interface "):
            if current:
                interfaces.append(current)
            current = {"name": line.replace("interface ", ""), "ip": None, "mask": None}
        elif current and line.startswith("ip address"):
            parts = line.split()
            if len(parts) >= 3:
                current["ip"] = parts[2]
                current["mask"] = parts[3] if len(parts) > 3 else None
    if current:
        interfaces.append(current)
    return interfaces


def _extract_security_info(config: str) -> dict:
    """Basic security posture extraction."""
    return {
        "has_enable_secret": bool(re.search(r"enable secret", config, re.I)),
        "has_ssh": bool(re.search(r"transport input ssh|ssh version", config, re.I)),
        "has_telnet": bool(re.search(r"transport input telnet", config, re.I)),
        "has_aaa": bool(re.search(r"aaa new-model", config, re.I)),
        "has_acl": bool(re.search(r"access-list|ip access-group", config, re.I)),
    }


def _find_result(expected_results: list[dict], department: str | None = None, index: int = 0) -> dict | None:
    if department:
        for r in expected_results:
            if r["department"] == department:
                return r
    if 0 <= index < len(expected_results):
        return expected_results[index]
    return None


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


def _check_hostname(topology: dict, expected: str) -> tuple[bool, str]:
    routers = topology["routers"]
    if not routers:
        return False, "No router found in topology."
    config = routers[0]["config"].lower()
    pattern = rf"hostname\s+{re.escape(expected.lower())}\b"
    if re.search(pattern, config):
        return True, f"Hostname set to {expected}."
    return False, f"Expected hostname '{expected}' in router running-config."


def _check_router_gateway(topology: dict, expected_results: list[dict]) -> tuple[bool, str]:
    if len(expected_results) != 1:
        return False, "This check applies to single-subnet challenges only."
    r = expected_results[0]
    expected_ip = r["gateway"]
    expected_mask = r["subnet_mask"]

    routers = topology["routers"]
    if not routers:
        return False, "No router found."

    config = routers[0]["config"]
    ip_pattern = rf"ip address\s+{re.escape(expected_ip)}\s+{re.escape(expected_mask)}"
    if re.search(ip_pattern, config, re.IGNORECASE):
        return True, f"Router has gateway {expected_ip}/{expected_mask}."

    device = routers[0]["element"]
    for port in device.findall(".//PORT"):
        if port.findtext("TYPE") == "eCopperGigabitEthernet":
            ip = (port.findtext("IP") or "").strip()
            mask = (port.findtext("SUBNET") or "").strip()
            if ip == expected_ip and _mask_matches(mask, expected_mask):
                return True, f"Router interface shows {expected_ip}."

    return False, f"Expected router IP {expected_ip} with mask {expected_mask}."


def _check_subinterface(topology: dict, task: dict, expected_results: list[dict]) -> tuple[bool, str]:
    dept = task.get("department")
    vlan = task.get("vlan")
    r = _find_result(expected_results, department=dept)
    if not r:
        return False, f"No expected result for {dept}."

    expected_ip = r["gateway"]
    expected_mask = r["subnet_mask"]
    routers = topology["routers"]
    if not routers:
        return False, "No router found."

    config = routers[0]["config"]
    subif = f"GigabitEthernet0/0.{vlan}" if vlan else "GigabitEthernet0/0"

    has_subif = subif.lower() in config.lower()
    has_dot1q = vlan and re.search(rf"encapsulation\s+dot1Q\s+{vlan}\b", config, re.IGNORECASE)
    has_ip = re.search(
        rf"ip address\s+{re.escape(expected_ip)}\s+{re.escape(expected_mask)}",
        config,
        re.IGNORECASE,
    )

    if len(expected_results) == 1:
        has_ip = has_ip or _check_router_gateway(topology, expected_results)[0]
        if has_ip:
            return True, f"Gateway {expected_ip} configured on router."

    if has_subif and has_dot1q and has_ip:
        return True, f"{subif} configured with VLAN {vlan} and IP {expected_ip}."

    missing = []
    if vlan and not has_dot1q:
        missing.append(f"dot1Q {vlan}")
    if not has_ip:
        missing.append(f"IP {expected_ip}")
    if vlan and not has_subif:
        missing.append(subif)
    return False, "Missing: " + ", ".join(missing) + "."


def _check_switch_vlans(topology: dict, vlans: list[int]) -> tuple[bool, str]:
    switches = topology["switches"]
    if not switches:
        return False, "No switch found in topology."
    config = switches[0]["config"]
    missing = [v for v in vlans if not re.search(rf"^vlan\s+{v}\b", config, re.MULTILINE | re.IGNORECASE)]
    if not missing:
        return True, f"VLANs {vlans} present on switch."
    return False, f"Missing VLANs: {missing}."


def _check_pc_network(
    topology: dict,
    task: dict,
    expected_results: list[dict],
) -> tuple[bool, str]:
    pc_index = task.get("pc_index", 0)
    dept = task.get("department")
    pcs = topology["pcs"]
    if pc_index >= len(pcs):
        return False, f"PC{pc_index} not found in topology."

    r = _find_result(expected_results, department=dept, index=pc_index)
    if not r:
        return False, "No expected subnet for this PC."

    pc = pcs[pc_index]
    if not pc["networks"]:
        return False, f"{pc['name']} has no network configuration."

    net = pc["networks"][0]
    ip = net["ip"]
    mask = net["mask"]
    gw = net["gateway"]

    if net.get("dhcp") == "true":
        return False, f"{pc['name']} still uses DHCP — set static IP."

    if not ip or ip == "0.0.0.0":
        return False, f"{pc['name']} has no IP address."

    if not _ip_in_subnet(ip, r["network_id"], r["prefix"]):
        return False, f"{pc['name']} IP {ip} not in subnet {r['network_id']}/{r['prefix']}."

    if gw and gw != r["gateway"]:
        return False, f"{pc['name']} gateway should be {r['gateway']}, got {gw}."

    if mask and not _mask_matches(mask, r["subnet_mask"]):
        return False, f"{pc['name']} mask should be {r['subnet_mask']}."

    return True, f"{pc['name']} correctly configured in {r['department']} subnet."


def _check_all_pcs(topology: dict, expected_results: list[dict]) -> tuple[bool, str]:
    pcs = topology["pcs"]
    needed = min(len(expected_results), 3)
    if len(pcs) < needed:
        return False, f"Expected {needed} PCs, found {len(pcs)}."

    passed = 0
    details = []
    for i in range(needed):
        ok, msg = _check_pc_network(topology, {"pc_index": i}, expected_results)
        details.append(msg)
        if ok:
            passed += 1

    if passed == needed:
        return True, f"All {needed} PCs configured correctly."
    return False, "; ".join(details)


def _check_vlsm_answer(task: dict, expected_results: list[dict], form_answers: dict) -> tuple[bool, str]:
    dept = task.get("department", "")
    r = _find_result(expected_results, department=dept)
    if not r:
        return False, "Unknown department."

    net_key = f"{task['id']}_network"
    prefix_key = f"{task['id']}_prefix"
    user_net = (form_answers.get(net_key) or "").strip()
    user_prefix = (form_answers.get(prefix_key) or "").strip().lstrip("/")

    if not user_net or not user_prefix:
        return False, "Enter network ID and prefix."

    try:
        user_prefix_int = int(user_prefix)
    except ValueError:
        return False, "Prefix must be a number."

    if user_net == r["network_id"] and user_prefix_int == r["prefix"]:
        return True, f"Correct: {r['network_id']}/{r['prefix']} for {dept}."
    return False, f"Expected {r['network_id']}/{r['prefix']} for {dept}."


def _check_vlsm_prefixes(task: dict, expected_results: list[dict], form_answers: dict) -> tuple[bool, str]:
    departments = task.get("departments", [])
    correct = 0
    for dept in departments:
        r = _find_result(expected_results, department=dept)
        if not r:
            continue
        key = f"{task['id']}_{dept}_prefix"
        val = (form_answers.get(key) or "").strip().lstrip("/")
        try:
            if int(val) == r["prefix"]:
                correct += 1
        except ValueError:
            pass

    if correct == len(departments):
        return True, "All prefix lengths correct."
    return False, f"Got {correct}/{len(departments)} prefixes correct."


def _check_vlsm_all_prefixes(task: dict, expected_results: list[dict], form_answers: dict) -> tuple[bool, str]:
    correct = 0
    for r in expected_results:
        dept = r["department"]
        key = f"{task['id']}_{dept}_prefix"
        val = (form_answers.get(key) or "").strip().lstrip("/")
        try:
            if int(val) == r["prefix"]:
                correct += 1
        except ValueError:
            pass

    if correct == len(expected_results):
        return True, "All department prefixes correct."
    return False, f"Got {correct}/{len(expected_results)} prefixes correct."


def grade_task(
    task: dict,
    topology: dict,
    expected_results: list[dict],
    form_answers: dict | None = None,
) -> dict[str, Any]:
    form_answers = form_answers or {}
    check = task["check"]
    passed = False
    message = "Unknown check type."

    if check == "hostname":
        passed, message = _check_hostname(topology, task.get("expected", "Challenge-R1"))
    elif check == "router_gateway":
        passed, message = _check_router_gateway(topology, expected_results)
    elif check == "subinterface":
        passed, message = _check_subinterface(topology, task, expected_results)
    elif check == "switch_vlans":
        passed, message = _check_switch_vlans(topology, task.get("vlans", []))
    elif check == "pc_network":
        passed, message = _check_pc_network(topology, task, expected_results)
    elif check == "all_pcs":
        passed, message = _check_all_pcs(topology, expected_results)
    elif check == "vlsm_answer":
        passed, message = _check_vlsm_answer(task, expected_results, form_answers)
    elif check == "vlsm_prefixes":
        passed, message = _check_vlsm_prefixes(task, expected_results, form_answers)
    elif check == "vlsm_all_prefixes":
        passed, message = _check_vlsm_all_prefixes(task, expected_results, form_answers)

    earned = task["points"] if passed else 0
    return {
        "task_id": task["id"],
        "title": task["title"],
        "passed": passed,
        "earned": earned,
        "max_points": task["points"],
        "message": message,
    }


def grade_pkt_submission(
    pkt_bytes: bytes,
    challenge: dict[str, Any],
    form_answers: dict | None = None,
) -> dict[str, Any]:
    form_answers = form_answers or {}
    try:
        xml_bytes = decrypt_pkt_bytes(pkt_bytes)
        topology = parse_topology(xml_bytes)
    except Exception as exc:
        return {
            "success": False,
            "error": f"Could not read .pkt file: {exc}",
            "task_results": [],
            "round_score": 0,
        }

    task_results = []
    for task in challenge["tasks"]:
        if task["check"] in ("vlsm_answer", "vlsm_prefixes", "vlsm_all_prefixes"):
            result = grade_task(task, topology, challenge["expected_results"], form_answers)
        else:
            result = grade_task(task, topology, challenge["expected_results"], form_answers)
        task_results.append(result)

    round_score = sum(r["earned"] for r in task_results)
    passed_count = sum(1 for r in task_results if r["passed"])

    return {
        "success": True,
        "task_results": task_results,
        "round_score": round_score,
        "max_score": challenge["total_points"],
        "passed_count": passed_count,
        "total_tasks": len(task_results),
        "topology_summary": {
            "routers": len(topology["routers"]),
            "switches": len(topology["switches"]),
            "pcs": len(topology["pcs"]),
        },
    }


def grade_form_only(
    challenge: dict[str, Any],
    form_answers: dict,
) -> dict[str, Any]:
    """Grade VLSM quiz tasks without a .pkt upload."""
    empty_topology = {"routers": [], "switches": [], "pcs": []}
    task_results = []

    for task in challenge["tasks"]:
        if task["check"] in ("vlsm_answer", "vlsm_prefixes", "vlsm_all_prefixes"):
            task_results.append(
                grade_task(task, empty_topology, challenge["expected_results"], form_answers)
            )

    if not task_results:
        return {"success": False, "error": "No quiz tasks in this challenge."}

    return {
        "success": True,
        "task_results": task_results,
        "round_score": sum(r["earned"] for r in task_results),
        "max_score": sum(r["max_points"] for r in task_results),
    }