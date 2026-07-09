"""
Generate real Cisco Packet Tracer .pkt files from SubnetMaster AI plans.

Uses the Unpacket crypto pipeline (PT 7.x–9.x) and a bundled topology template.
"""
from __future__ import annotations

import os
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent
UNPACKET_DIR = PROJECT_ROOT / "vendor" / "Unpacket"
TEMPLATE_PKT = PROJECT_ROOT / "templates" / "packet_tracer" / "base_lab.pkt"

if str(UNPACKET_DIR) not in sys.path:
    sys.path.insert(0, str(UNPACKET_DIR))

from Decipher.pt_crypto import decrypt_pkt  # noqa: E402
from repacket import compress_qt, obf_stage1, obf_stage2, encrypt_pkt  # noqa: E402


def _encode_pkt(xml_bytes: bytes) -> bytes:
    stage2_input = compress_qt(xml_bytes)
    decrypted_blob = obf_stage2(stage2_input)
    stage1_input = encrypt_pkt(decrypted_blob)
    return obf_stage1(stage1_input)


def _config_lines_to_xml(parent: ET.Element, lines: list[str]) -> None:
    for child in list(parent):
        if child.tag == "LINE":
            parent.remove(child)
    for line in lines:
        el = ET.SubElement(parent, "LINE")
        el.text = line


def generate_pt_router_config(results: list[dict], hostname: str = "SubnetMaster-R1") -> list[str]:
    """Packet Tracer 1941-compatible IOS 15.1 style config."""
    lines = [
        "!",
        "version 15.1",
        "no service timestamps log datetime msec",
        "no service timestamps debug datetime msec",
        "no service password-encryption",
        "!",
        f"hostname {hostname}",
        "!",
        "ip cef",
        "no ipv6 cef",
        "!",
    ]

    if len(results) == 1:
        r = results[0]
        lines += [
            "interface GigabitEthernet0/0",
            f" ip address {r['gateway']} {r['subnet_mask']}",
            " duplex auto",
            " speed auto",
            " no shutdown",
            "!",
        ]
    else:
        lines += [
            "interface GigabitEthernet0/0",
            " no ip address",
            " duplex auto",
            " speed auto",
            " no shutdown",
            "!",
        ]
        for idx, r in enumerate(results[:8]):
            vlan = 10 * (idx + 1)
            lines += [
                f"interface GigabitEthernet0/0.{vlan}",
                f" encapsulation dot1Q {vlan}",
                f" ip address {r['gateway']} {r['subnet_mask']}",
                "!",
            ]

    lines += [
        "interface GigabitEthernet0/1",
        " no ip address",
        " duplex auto",
        " speed auto",
        " shutdown",
        "!",
        "interface Vlan1",
        " no ip address",
        " shutdown",
        "!",
        "ip classless",
        "!",
        "line con 0",
        "line aux 0",
        "line vty 0 4",
        " login",
        "!",
        "end",
    ]
    return lines


def generate_pt_switch_config(results: list[dict], hostname: str = "SubnetMaster-SW1") -> list[str]:
    lines = [
        "!",
        "version 15.0",
        "no service password-encryption",
        "!",
        f"hostname {hostname}",
        "!",
        "no ip routing",
        "!",
    ]

    if len(results) > 1:
        for idx, _r in enumerate(results[:8]):
            vlan = 10 * (idx + 1)
            lines += [f"vlan {vlan}", f" name VLAN{vlan}", "!"]
        lines += [
            "interface GigabitEthernet0/1",
            " switchport mode trunk",
            " switchport trunk encapsulation dot1q",
            "!",
        ]
        for idx in range(min(len(results), 3)):
            vlan = 10 * (idx + 1)
            port = idx + 2
            lines += [
                f"interface FastEthernet0/{port}",
                " switchport mode access",
                f" switchport access vlan {vlan}",
                "!",
            ]

    lines += ["line con 0", "line vty 0 4", " login", "!", "end"]
    return lines


def _find_devices(root: ET.Element) -> list[ET.Element]:
    devices = root.find("./NETWORK/DEVICES")
    if devices is None:
        return []
    return list(devices.findall("DEVICE"))


def _device_model(device: ET.Element) -> str:
    type_el = device.find("./ENGINE/TYPE")
    if type_el is None:
        return ""
    return type_el.get("model", "") or (type_el.text or "")


def _device_name(device: ET.Element) -> str:
    name_el = device.find("./ENGINE/NAME")
    return (name_el.text or "") if name_el is not None else ""


def _set_device_name(device: ET.Element, name: str) -> None:
    name_el = device.find("./ENGINE/NAME")
    if name_el is not None:
        name_el.text = name


def _set_running_config(device: ET.Element, lines: list[str]) -> None:
    engine = device.find("ENGINE")
    if engine is None:
        return
    for tag in ("RUNNINGCONFIG", "STARTUPCONFIG"):
        cfg = engine.find(tag)
        if cfg is not None:
            _config_lines_to_xml(cfg, lines)
    sys_name = engine.find("SYS_NAME")
    if sys_name is not None and lines:
        host_line = next((l for l in lines if l.startswith("hostname ")), None)
        if host_line:
            sys_name.text = host_line.split(" ", 1)[1]


def _set_pc_network(device: ET.Element, ip: str, mask: str, gateway: str) -> None:
    for port in device.findall(".//PORT"):
        if port.findtext("TYPE") == "eCopperFastEthernet":
            ip_el = port.find("IP")
            sub_el = port.find("SUBNET")
            gw_el = port.find("PORT_GATEWAY")
            dhcp_el = port.find("PORT_DHCP_ENABLE")
            if ip_el is not None:
                ip_el.text = ip
            if sub_el is not None:
                sub_el.text = mask
            if gw_el is not None:
                gw_el.text = gateway
            if dhcp_el is not None:
                dhcp_el.text = "false"
            dhcp_srv = port.find("DHCP_SERVER_IP")
            if dhcp_srv is not None:
                dhcp_srv.text = "0.0.0.0"
            break


def _set_router_interface_ip(device: ET.Element, ip: str, mask: str) -> None:
    for port in device.findall(".//PORT"):
        if port.findtext("TYPE") == "eCopperGigabitEthernet":
            ip_el = port.find("IP")
            sub_el = port.find("SUBNET")
            if ip_el is not None:
                ip_el.text = ip
            if sub_el is not None:
                sub_el.text = mask
            break


def _minimal_router_config(hostname: str = "Router") -> list[str]:
    return [
        "!",
        "version 15.1",
        "no service timestamps log datetime msec",
        "no service timestamps debug datetime msec",
        "no service password-encryption",
        "!",
        f"hostname {hostname}",
        "!",
        "ip cef",
        "no ipv6 cef",
        "!",
        "interface GigabitEthernet0/0",
        " no ip address",
        " duplex auto",
        " speed auto",
        " no shutdown",
        "!",
        "interface GigabitEthernet0/1",
        " no ip address",
        " shutdown",
        "!",
        "line con 0",
        "line vty 0 4",
        " login",
        "!",
        "end",
    ]


def _minimal_switch_config(hostname: str = "Switch") -> list[str]:
    return [
        "!",
        "version 15.0",
        "no service password-encryption",
        "!",
        f"hostname {hostname}",
        "!",
        "no ip routing",
        "!",
        "interface GigabitEthernet0/1",
        " switchport mode trunk",
        " switchport trunk encapsulation dot1q",
        "!",
        "line con 0",
        "line vty 0 4",
        " login",
        "!",
        "end",
    ]


def _clear_pc_network(device: ET.Element) -> None:
    for port in device.findall(".//PORT"):
        if port.findtext("TYPE") == "eCopperFastEthernet":
            for tag, val in (
                ("IP", "0.0.0.0"),
                ("SUBNET", "255.255.255.0"),
                ("PORT_GATEWAY", "0.0.0.0"),
                ("PORT_DHCP_ENABLE", "true"),
            ):
                el = port.find(tag)
                if el is not None:
                    el.text = val
            break


def customize_challenge_starter_xml(
    xml_bytes: bytes,
    results: list[dict],
    challenge_title: str = "Challenge Lab",
) -> bytes:
    """Blank starter topology — user must configure per challenge tasks."""
    root = ET.fromstring(xml_bytes)

    version = root.find("VERSION")
    if version is not None:
        version.text = "9.0.0.0700"

    router_cfg = _minimal_router_config("Router")
    switch_cfg = _minimal_switch_config("Switch")
    pc_idx = 0

    for device in _find_devices(root):
        model = _device_model(device)
        if model == "1941":
            _set_device_name(device, "Router")
            _set_running_config(device, router_cfg)
        elif model == "2960-24TT":
            _set_device_name(device, "Switch")
            _set_running_config(device, switch_cfg)
        elif model == "PC-PT":
            if pc_idx < len(results) and pc_idx < 3:
                r = results[pc_idx]
                dept = re.sub(r"[^\w\-]", "_", r["department"])[:20]
                _set_device_name(device, f"{dept}-PC")
                _clear_pc_network(device)
                pc_idx += 1

    xml_str = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    return xml_str


def generate_challenge_starter_pkt(
    results: list[dict],
    challenge_id: str,
    template_path: str | Path | None = None,
) -> dict[str, Any]:
    template = Path(template_path) if template_path else TEMPLATE_PKT
    if not template.exists():
        return {"success": False, "error": f"Template not found: {template}"}

    try:
        with open(template, "rb") as f:
            template_bytes = f.read()
        xml_bytes = decrypt_pkt(template_bytes)
        customized = customize_challenge_starter_xml(xml_bytes, results, challenge_id)
        pkt_bytes = _encode_pkt(customized)
        filename = f"Challenge_{challenge_id}_starter.pkt"
        return {
            "success": True,
            "pkt_bytes": pkt_bytes,
            "filename": filename,
        }
    except Exception as exc:
        return {"success": False, "error": str(exc)}


def customize_topology_xml(
    xml_bytes: bytes,
    results: list[dict],
    base_network: str,
    design_notes: str = "",
) -> bytes:
    root = ET.fromstring(xml_bytes)

    version = root.find("VERSION")
    if version is not None:
        version.text = "9.0.0.0700"

    router_cfg = generate_pt_router_config(results)
    switch_cfg = generate_pt_switch_config(results)

    pc_names = ["PC0", "PC1", "PC2"]
    pc_idx = 0

    for device in _find_devices(root):
        model = _device_model(device)
        if model == "1941":
            _set_device_name(device, "SubnetMaster-R1")
            _set_running_config(device, router_cfg)
            if len(results) == 1:
                _set_router_interface_ip(device, results[0]["gateway"], results[0]["subnet_mask"])
        elif model == "2960-24TT":
            _set_device_name(device, "SubnetMaster-SW1")
            _set_running_config(device, switch_cfg)
        elif model == "PC-PT":
            if pc_idx < len(results) and pc_idx < len(pc_names):
                r = results[pc_idx]
                dept = re.sub(r"[^\w\-]", "_", r["department"])[:20]
                _set_device_name(device, f"{dept}-PC")
                _set_pc_network(
                    device,
                    r.get("first_host", r["gateway"]),
                    r["subnet_mask"],
                    r["gateway"],
                )
                pc_idx += 1

    xml_str = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    return xml_str


def generate_pkt_file(
    results: list[dict],
    base_network: str,
    design_notes: str = "",
    template_path: str | Path | None = None,
) -> dict[str, Any]:
    template = Path(template_path) if template_path else TEMPLATE_PKT
    if not template.exists():
        return {
            "success": False,
            "error": f"Packet Tracer template not found: {template}",
        }

    if not results:
        return {"success": False, "error": "No subnet results to build lab from."}

    try:
        with open(template, "rb") as f:
            template_bytes = f.read()

        xml_bytes = decrypt_pkt(template_bytes)
        customized = customize_topology_xml(xml_bytes, results, base_network, design_notes)
        pkt_bytes = _encode_pkt(customized)

        safe_base = base_network.replace("/", "_")
        filename = f"SubnetMaster_Lab_{safe_base}.pkt"

        return {
            "success": True,
            "pkt_bytes": pkt_bytes,
            "filename": filename,
            "subnets_included": min(len(results), 3),
            "total_subnets": len(results),
            "note": (
                f"Open in Cisco Packet Tracer 9.x. "
                f"Topology includes router + switch + up to 3 PCs "
                f"({min(len(results), 3)}/{len(results)} subnets wired)."
            ),
        }
    except Exception as exc:
        return {"success": False, "error": str(exc)}


def verify_roundtrip(template_path: str | Path | None = None) -> bool:
    """Decode template and re-encode without changes — sanity check."""
    template = Path(template_path) if template_path else TEMPLATE_PKT
    raw = template.read_bytes()
    xml = decrypt_pkt(raw)
    repacked = _encode_pkt(xml)
    xml2 = decrypt_pkt(repacked)
    return xml == xml2