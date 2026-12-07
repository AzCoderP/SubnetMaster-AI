"""Live subnet conflict analysis for SubnetMaster AI."""
from __future__ import annotations

import ipaddress
import re
from typing import Any

from app_engine import calculate_vlsm


CIDR_PATTERN = re.compile(
    r"\b(\d{1,3}(?:\.\d{1,3}){3}\s*/\s*\d{1,2})\b"
)


def _normalize_cidr(value: str) -> str | None:
    value = value.strip()
    if not value:
        return None
    try:
        return str(ipaddress.ip_network(value, strict=False))
    except ValueError:
        return None


def _result_cidr(result: dict) -> str:
    prefix = result.get("prefix", "")
    if isinstance(prefix, int):
        return f"{result['network_id']}/{prefix}"
    prefix_str = str(prefix).lstrip("/")
    return f"{result['network_id']}/{prefix_str}"


def parse_existing_subnets(raw_text: str) -> tuple[list[dict], list[str]]:
    entries: list[dict] = []
    errors: list[str] = []

    for line_no, line in enumerate(raw_text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        match = CIDR_PATTERN.search(stripped)
        if not match:
            errors.append(f"Line {line_no}: invalid CIDR — '{stripped[:40]}'")
            continue

        cidr = _normalize_cidr(match.group(1).replace(" ", ""))
        if not cidr:
            errors.append(f"Line {line_no}: invalid network — '{stripped[:40]}'")
            continue

        label = stripped.replace(match.group(1), "").strip(" -–—:|")
        entries.append({
            "cidr": cidr,
            "label": label or f"Existing #{line_no}",
        })

    return entries, errors


def _find_overlaps(networks: list[tuple[str, str, str]]) -> list[dict]:
    """networks: [(cidr, source_a, source_b_label), ...]"""
    conflicts: list[dict] = []
    parsed = []
    for cidr, source, label in networks:
        try:
            parsed.append((ipaddress.ip_network(cidr, strict=False), cidr, source, label))
        except ValueError:
            continue

    for i, (net_a, cidr_a, src_a, lbl_a) in enumerate(parsed):
        for net_b, cidr_b, src_b, lbl_b in parsed[i + 1:]:
            if net_a.overlaps(net_b):
                conflicts.append({
                    "subnet_a": cidr_a,
                    "subnet_b": cidr_b,
                    "source_a": src_a,
                    "source_b": src_b,
                    "label_a": lbl_a,
                    "label_b": lbl_b,
                    "severity": "critical",
                    "message": f"{cidr_a} ({lbl_a}) overlaps {cidr_b} ({lbl_b})",
                })
    return conflicts


def analyze_conflict_radar(
    base_network: str,
    departments: dict[str, int],
    existing_raw: str = "",
    planned_results: list[dict] | None = None,
) -> dict[str, Any]:
    warnings: list[str] = []
    conflicts: list[dict] = []
    preview: list[dict] = []

    base = base_network.strip()
    if not base:
        return {
            "status": "idle",
            "status_label": "Awaiting Input",
            "message": "Enter a base network to start the radar.",
            "conflicts": [],
            "warnings": [],
            "preview": [],
            "base_valid": False,
            "capacity_ok": True,
            "can_calculate": False,
        }

    base_cidr = _normalize_cidr(base)
    if not base_cidr:
        return {
            "status": "invalid",
            "status_label": "Invalid Base Network",
            "message": "Base network format is invalid. Use CIDR like 10.0.0.0/16.",
            "conflicts": [],
            "warnings": [],
            "preview": [],
            "base_valid": False,
            "capacity_ok": False,
            "can_calculate": False,
        }

    if not departments:
        return {
            "status": "warning",
            "status_label": "No Departments",
            "message": "Base network is valid. Add at least one department.",
            "conflicts": [],
            "warnings": ["Add department names and host counts."],
            "preview": [],
            "base_valid": True,
            "capacity_ok": True,
            "can_calculate": False,
        }

    existing_entries, parse_errors = parse_existing_subnets(existing_raw)
    warnings.extend(parse_errors)

    if parse_errors:
        for err in parse_errors:
            conflicts.append({
                "subnet_a": "—",
                "subnet_b": "—",
                "source_a": "input",
                "source_b": "parse",
                "label_a": err,
                "label_b": "",
                "severity": "warning",
                "message": err,
            })

    existing_networks = [(e["cidr"], "existing", e["label"]) for e in existing_entries]
    conflicts.extend(_find_overlaps(existing_networks))

    # Saved/demo plans can use deliberate allocations; check those exact CIDRs.
    if planned_results is not None:
        results, vlsm_error = planned_results, None
    else:
        results, vlsm_error = calculate_vlsm(base_cidr, departments)
    if vlsm_error:
        return {
            "status": "critical",
            "status_label": "Capacity Exceeded",
            "message": vlsm_error,
            "conflicts": conflicts,
            "warnings": warnings,
            "preview": preview,
            "base_valid": True,
            "capacity_ok": False,
            "can_calculate": False,
        }

    for r in results:
        cidr = _result_cidr(r)
        preview.append({
            "department": r["department"],
            "cidr": cidr,
            "gateway": r.get("gateway", ""),
            "hosts": r.get("required", 0),
        })

    planned_networks = [(p["cidr"], "planned", p["department"]) for p in preview]
    conflicts.extend(_find_overlaps(planned_networks))

    cross_checks = []
    for p in preview:
        cross_checks.append((p["cidr"], "planned", p["department"]))
    for e in existing_entries:
        cross_checks.append((e["cidr"], "existing", e["label"]))

    for i, (cidr_a, src_a, lbl_a) in enumerate(cross_checks):
        try:
            net_a = ipaddress.ip_network(cidr_a, strict=False)
        except ValueError:
            continue
        for cidr_b, src_b, lbl_b in cross_checks[i + 1:]:
            if src_a == src_b == "planned":
                continue
            try:
                net_b = ipaddress.ip_network(cidr_b, strict=False)
            except ValueError:
                continue
            if net_a.overlaps(net_b):
                key = tuple(sorted([f"{cidr_a}|{lbl_a}", f"{cidr_b}|{lbl_b}"]))
                already = any(
                    c.get("subnet_a") == cidr_a and c.get("subnet_b") == cidr_b
                    or c.get("subnet_a") == cidr_b and c.get("subnet_b") == cidr_a
                    for c in conflicts
                )
                if not already:
                    conflicts.append({
                        "subnet_a": cidr_a,
                        "subnet_b": cidr_b,
                        "source_a": src_a,
                        "source_b": src_b,
                        "label_a": lbl_a,
                        "label_b": lbl_b,
                        "severity": "critical",
                        "message": f"Planned {cidr_a} ({lbl_a}) conflicts with {cidr_b} ({lbl_b})",
                    })

    try:
        base_net = ipaddress.ip_network(base_cidr, strict=False)
        for e in existing_entries:
            exist_net = ipaddress.ip_network(e["cidr"], strict=False)
            if not exist_net.subnet_of(base_net) and not base_net.subnet_of(exist_net):
                if not exist_net.overlaps(base_net):
                    warnings.append(
                        f"{e['cidr']} ({e['label']}) is outside base network {base_cidr}."
                    )
    except ValueError:
        pass

    critical = [c for c in conflicts if c.get("severity") == "critical"]
    warn_only = [c for c in conflicts if c.get("severity") == "warning"]

    if critical:
        status = "critical"
        status_label = "Conflict Detected"
        message = f"{len(critical)} overlap(s) found. Fix before deploying."
        can_calculate = False
    elif warn_only or warnings:
        status = "warning"
        status_label = "Warnings Present"
        message = "Review warnings — plan may still be calculated."
        can_calculate = True
    else:
        status = "clear"
        status_label = "All Clear"
        message = f"Plan is clean — {len(preview)} subnet(s) ready with no overlaps."
        can_calculate = True

    return {
        "status": status,
        "status_label": status_label,
        "message": message,
        "conflicts": conflicts,
        "warnings": warnings,
        "preview": preview,
        "base_valid": True,
        "capacity_ok": True,
        "can_calculate": can_calculate,
        "existing_count": len(existing_entries),
    }
