"""Transparent static diagnostics and criterion-based Packet Tracer grading.

This reads configuration facts; it does not execute Packet Tracer simulations.
"""
import ipaddress
import math
import re

from challenge_grader import decrypt_pkt_bytes, parse_topology

RULE_TYPES = {"device", "endpoint_ipv4", "interface_ipv4", "vlans", "config_contains"}


def read_lab(data):
    topology = parse_topology(decrypt_pkt_bytes(data))
    devices = [{**device, "kind": kind} for key, kind in (("routers", "router"), ("switches", "switch"), ("pcs", "endpoint"), ("other", "other")) for device in topology[key]]
    if not devices:
        raise ValueError("Lab contains no devices.")
    return devices


def _normal(line):
    return " ".join(line.split()).casefold()


def _usable(ip, mask):
    address = ipaddress.IPv4Address(ip)
    interface = ipaddress.IPv4Interface(f"{ip}/{mask}")
    if address.is_unspecified or address.is_multicast or address.is_loopback:
        return False
    return interface.network.prefixlen >= 31 or address not in (interface.network.network_address, interface.network.broadcast_address)


def _address_ok(ip, mask):
    try:
        return _usable(ip, mask)
    except (ValueError, TypeError):
        return False


def diagnose(devices):
    checks, addresses = [], []
    def add(device, title, status, detail, points=1):
        checks.append({"device": device, "title": title, "status": status, "detail": detail, "points": points})
    for device in devices:
        name = device["name"] or "Unnamed"
        for interface in device.get("interfaces", []):
            ip, mask = interface.get("ip"), interface.get("mask")
            if not ip or ip in ("dhcp", "unnumbered"):
                continue
            ok = _address_ok(ip, mask)
            add(name, f'{interface["name"]}: IPv4', "pass" if ok else "fail", f"{ip} / {mask or 'missing mask'}", 2)
            if ok:
                addresses.append((ip, name, interface["name"]))
                add(name, f'{interface["name"]}: admin state', "warning" if interface["shutdown"] else "pass", "shutdown; confirm this is intentional" if interface["shutdown"] else "No shutdown command found", 0)
        for index, net in enumerate(device.get("networks", [])):
            ip, mask, gateway = net.get("ip", ""), net.get("mask", ""), net.get("gateway", "")
            if not ip or ip == "0.0.0.0":
                add(name, f"NIC {index + 1}: IPv4", "skipped", "No saved IPv4 lease/address; intent and DHCP runtime cannot be inferred.", 0)
                continue
            ok = _address_ok(ip, mask)
            add(name, f"NIC {index + 1}: IPv4", "pass" if ok else "fail", f"{ip} / {mask or 'missing mask'}", 2)
            if ok:
                addresses.append((ip, name, f"NIC {index + 1}"))
            if gateway and gateway != "0.0.0.0" and ok:
                try:
                    gw_ok = _address_ok(gateway, mask) and ipaddress.IPv4Address(gateway) in ipaddress.IPv4Interface(f"{ip}/{mask}").network and gateway != ip
                except ValueError:
                    gw_ok = False
                add(name, f"NIC {index + 1}: gateway", "pass" if gw_ok else "fail", f"IP {ip}; gateway {gateway}", 2)
        if device["kind"] in ("router", "switch"):
            for line in device.get("config", "").splitlines():
                parts = line.split()
                if parts[:2] == ["ip", "route"] and len(parts) >= 5 and parts[2] != "vrf":
                    try:
                        ipaddress.IPv4Network(f"{parts[2]}/{parts[3]}", strict=False)
                        valid = True
                    except ValueError:
                        valid = False
                    add(name, "Static route prefix", "pass" if valid else "fail", f"{parts[2]} / {parts[3]}")
        if device["kind"] == "other":
            add(name, "Device coverage", "skipped", f'{device["model"]}: device-specific behavior is not supported.', 0)
    for ip in sorted({entry[0] for entry in addresses}):
        owners = [(name, port) for address, name, port in addresses if address == ip]
        unique = sorted(set(owners))
        if len(unique) > 1:
            # Reused addressing can be intentional across isolated networks / VRFs.
            add(", ".join(name for name, _ in unique), "Repeated IP: review", "warning", f"{ip}: verify VLAN/VRF isolation; repetition alone is not proof of a fault.", 0)
    return checks


def validate_rules(rules):
    if not isinstance(rules, list) or not 1 <= len(rules) <= 200:
        raise ValueError("Rubric must contain 1–200 rules.")
    for rule in rules:
        if not isinstance(rule, dict) or rule.get("type") not in RULE_TYPES:
            raise ValueError("Unsupported rubric rule type.")
        if not isinstance(rule.get("device"), str) or not rule["device"].strip():
            raise ValueError("Each rule needs a device name.")
        points = rule.get("points", 1)
        if isinstance(points, bool) or not isinstance(points, (int, float)) or not math.isfinite(points) or not 0 < points <= 100:
            raise ValueError("Rule points must be a finite number from 1 to 100.")
        if rule["type"] in ("interface_ipv4", "endpoint_ipv4"):
            if not _address_ok(rule.get("ip"), rule.get("mask")):
                raise ValueError("IPv4 rules need a usable IP and valid subnet mask.")
        if rule["type"] == "interface_ipv4" and not isinstance(rule.get("interface"), str):
            raise ValueError("Interface rule needs an interface name.")
        if rule["type"] == "endpoint_ipv4":
            nic = rule.get("nic", 0)
            if isinstance(nic, bool) or not isinstance(nic, int) or not 0 <= nic <= 64:
                raise ValueError("NIC index must be an integer from 0 to 64.")
        if rule["type"] == "config_contains":
            if not isinstance(rule.get("commands"), list) or not 1 <= len(rule["commands"]) <= 100 or any(not isinstance(c, str) or not c.strip() or len(c) > 500 for c in rule["commands"]):
                raise ValueError("Config rule needs 1–100 command lines (maximum 500 characters each).")
        if rule["type"] == "vlans" and (not isinstance(rule.get("vlans"), list) or not rule["vlans"] or any(type(v) is not int or not 1 <= v <= 4094 for v in rule["vlans"])):
            raise ValueError("VLAN rule needs valid VLAN IDs (1–4094).")
    return rules


def rules_from_reference(devices):
    rules = []
    names = [device["name"] for device in devices if device["kind"] != "other"]
    if not all(names) or len(set(names)) != len(names):
        raise ValueError("Reference devices need unique, nonempty names.")
    for device in devices:
        if device["kind"] == "other":
            continue
        name = device["name"]
        rules.append({"type": "device", "device": name, "kind": device["kind"], "points": 1})
        for iface in device.get("interfaces", []):
            if _address_ok(iface.get("ip"), iface.get("mask")):
                rules.append({"type": "interface_ipv4", "device": name, "interface": iface["name"], "ip": iface["ip"], "mask": iface["mask"], "shutdown": iface["shutdown"], "vlan": iface["vlan"], "points": 3})
        for index, net in enumerate(device.get("networks", [])):
            if _address_ok(net.get("ip"), net.get("mask")):
                rules.append({"type": "endpoint_ipv4", "device": name, "nic": index, "ip": net["ip"], "mask": net["mask"], "gateway": net.get("gateway", ""), "points": 3})
        vlans = [int(v) for v in re.findall(r"^vlan\s+(\d+)\s*$", device.get("config", ""), re.M)]
        if vlans:
            rules.append({"type": "vlans", "device": name, "vlans": vlans, "points": 2})
    if not any(rule["type"] != "device" for rule in rules):
        raise ValueError("Reference has no assessable IPv4/VLAN requirements. Provide an explicit JSON rubric instead.")
    return validate_rules(rules)


def grade_rules(devices, rules):
    validate_rules(rules)
    checks = []
    for rule in rules:
        matches = [d for d in devices if d["name"] == rule["device"]]
        device = matches[0] if len(matches) == 1 else None
        passed, detail = False, "Device missing or name is ambiguous."
        if device:
            kind = rule["type"]
            if kind == "device":
                passed = not rule.get("kind") or device["kind"] == rule["kind"]
                detail = f'{device["model"]} ({device["kind"]})'
            elif kind in ("endpoint_ipv4", "interface_ipv4"):
                if kind == "endpoint_ipv4":
                    nets = device.get("networks", [])
                    found = nets[rule.get("nic", 0)] if len(nets) > rule.get("nic", 0) else None
                else:
                    found = next((i for i in device["interfaces"] if _normal(i["name"]) == _normal(rule["interface"])), None)
                if found:
                    try:
                        passed = ipaddress.IPv4Interface(f'{found.get("ip")}/{found.get("mask")}') == ipaddress.IPv4Interface(f'{rule["ip"]}/{rule["mask"]}')
                    except ValueError:
                        passed = False
                    for field in ("gateway", "shutdown", "vlan"):
                        if field in rule:
                            passed = passed and str(found.get(field) or "") == str(rule[field] or "")
                    detail = f'{found.get("ip") or "—"} / {found.get("mask") or "—"}; expected {rule["ip"]} / {rule["mask"]}'
                else:
                    detail = "Required interface / NIC not found."
            elif kind == "vlans":
                present = {int(v) for v in re.findall(r"^vlan\s+(\d+)\s*$", device["config"], re.M)}
                passed = set(rule["vlans"]).issubset(present)
                detail = f'Required VLANs: {rule["vlans"]}; present: {sorted(present)}'
            elif kind == "config_contains":
                config = device["config"]
                if rule.get("interface"):
                    iface = next((i for i in device["interfaces"] if _normal(i["name"]) == _normal(rule["interface"])), None)
                    config = "\n".join(iface["commands"]) if iface else ""
                present = {_normal(line) for line in config.splitlines()}
                matched = sum(_normal(command) in present for command in rule["commands"])
                passed = matched == len(rule["commands"])
                detail = f'{matched}/{len(rule["commands"])} required command lines found. Equivalent alternative commands are not inferred.'
        checks.append({"device": rule["device"], "title": str(rule.get("title") or rule["type"])[:120], "status": "pass" if passed else "fail", "detail": detail, "points": rule.get("points", 1)})
    return checks


def score_checks(checks):
    measured = [check for check in checks if check["status"] in ("pass", "fail") and check["points"] > 0]
    total = sum(check["points"] for check in measured)
    earned = sum(check["points"] for check in measured if check["status"] == "pass")
    return {"percent": round(earned / total * 100, 1) if total else None, "earned": earned, "possible": total,
            "passed": sum(c["status"] == "pass" for c in measured), "failed": sum(c["status"] == "fail" for c in measured), "evaluated": len(measured)}


def analyze_lab(data, reference=None, rubric=None):
    devices = read_lab(data)
    diagnostics = diagnose(devices)
    reference_devices = read_lab(reference) if reference is not None else None
    rules = rules_from_reference(reference_devices) if reference_devices is not None else rubric
    checks = grade_rules(devices, rules) if rules is not None else diagnostics
    unknown = [d for d in devices if d["kind"] == "other"]
    assessed_names = {c["device"] for c in checks if c["points"] > 0 and c["status"] in ("pass", "fail")}
    assessed = sum(d["name"] in assessed_names for d in devices)
    return {"success": True, "mode": "reference" if reference_devices is not None else "rubric" if rubric is not None else "diagnostic",
            "score": score_checks(checks), "checks": checks, "diagnostics": diagnostics,
            "coverage": {"total_devices": len(devices), "recognized_devices": len(devices) - len(unknown), "assessed_devices": assessed, "partial": assessed < len(devices), "unsupported": [{"name": d["name"], "model": d["model"]} for d in unknown]},
            "devices": [{"name": d["name"], "model": d["model"], "kind": d["kind"], "interfaces": [{k: v for k, v in i.items() if k != "commands"} for i in d["interfaces"]], "networks": d.get("networks", [])} for d in devices],
            "reference_scope": "Named devices, IPv4 addresses/masks, saved gateway values, interface admin commands, dot1Q VLANs and VLAN definitions." if reference_devices is not None else None,
            "limitations": ["Static file analysis only: ping, packet delivery, DHCP leases and protocol convergence are not simulated.", "The percentage applies only to the displayed checks; it is not an official Packet Tracer activity score.", "IPv6 behavior, physical links, services and unrecognized models require additional/manual validation.", "Reference mode compares named configuration facts, not every feature of the reference lab. Use a rubric for explicit tasks."]}
