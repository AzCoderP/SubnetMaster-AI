"""
Policy-as-Code for addressing designs.

Evaluates a VLSM plan against enterprise-style governance rules.
Returns PASS / FAIL / WARN with machine-readable findings.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple


def _prefix(r: dict) -> int:
    try:
        return int(str(r.get("prefix", 24)).lstrip("/"))
    except Exception:
        return 24


def _name(r: dict) -> str:
    return str(r.get("department") or r.get("name") or "")


def _name_l(r: dict) -> str:
    return _name(r).lower()


def _cidr(r: dict) -> str:
    return f"{r.get('network_id')}/{_prefix(r)}"


def _util(r: dict) -> float:
    usable = float(r.get("usable") or 0)
    required = float(r.get("required") or 0)
    if usable <= 0:
        return 0.0
    return round((required / usable) * 100.0, 1)


def _is_zone(r: dict, keys: Tuple[str, ...]) -> bool:
    n = _name_l(r)
    return any(k in n for k in keys)


GUEST_KEYS = ("guest", "wifi", "byod", "visitor", "hotspot")
DMZ_KEYS = ("dmz", "extranet", "public")
MGMT_KEYS = ("mgmt", "management", "oob", "ilo", "idrac")
SERVER_KEYS = ("server", "dc", "prod", "data center", "datacenter")
INTERNAL_KEYS = ("hq", "head", "branch", "lan", "office", "sales", "hr", "finance", "it", "eng")


DEFAULT_POLICY_PROFILE = {
    "id": "enterprise_default_v1",
    "name": "Enterprise Addressing Policy (Default)",
    "description": "Sensible defaults for corporate LAN + guest + DMZ designs.",
    "rules": {
        # Headroom: required/usable should leave growth room
        "min_headroom_pct": 15,          # fail if util > 85%
        "warn_headroom_pct": 25,        # warn if util > 75%
        # Guest must not share identical CIDR with HQ-like names (already separate subnets in VLSM)
        "guest_must_be_isolated": True,
        "dmz_must_be_isolated": True,
        # Prefer guest not larger than needed wastefully — soft
        "guest_max_prefix_len": 22,     # guest should not be wider than /22 (too big) — warn if prefix < 22
        "require_unique_gateways": True,
        "require_no_overlap": True,
        "max_subnets": 64,
        "min_subnets_if_multi_zone": 2,
        "mgmt_should_exist_if_servers": False,  # optional strict mode
        "private_rfc1918_only": True,   # base should be private for enterprise LAN designs
    },
}


def _finding(
    rule_id: str,
    severity: str,
    title: str,
    detail: str,
    *,
    subnet: Optional[str] = None,
    remediation: str = "",
) -> Dict[str, Any]:
    return {
        "rule_id": rule_id,
        "severity": severity,  # pass | info | warn | fail
        "title": title,
        "detail": detail,
        "subnet": subnet,
        "remediation": remediation,
    }


def evaluate_policies(
    base_network: str,
    results: List[dict],
    *,
    profile: Optional[dict] = None,
    design_notes: str = "",
) -> Dict[str, Any]:
    """
    Run policy pack against a plan.
    """
    profile = profile or DEFAULT_POLICY_PROFILE
    rules = dict(profile.get("rules") or {})
    results = results or []
    findings: List[Dict[str, Any]] = []

    # --- Base network ---
    base_ok = True
    base_net = None
    try:
        base_net = ipaddress.ip_network(base_network, strict=False)
    except Exception as e:
        base_ok = False
        findings.append(_finding(
            "POL-BASE-001", "fail", "Invalid base network",
            f"Cannot parse base network '{base_network}': {e}",
            remediation="Provide a valid CIDR such as 10.0.0.0/16.",
        ))

    if base_ok and rules.get("private_rfc1918_only") and base_net and base_net.version == 4:
        if not (base_net.is_private):
            findings.append(_finding(
                "POL-BASE-002", "warn", "Non-private supernet",
                f"{base_network} is not RFC1918 private space.",
                remediation="For internal enterprise LAN, prefer 10/8, 172.16/12, or 192.168/16.",
            ))
        else:
            findings.append(_finding(
                "POL-BASE-002", "pass", "Private supernet",
                f"{base_network} is private address space (good for internal design).",
            ))

    # --- Count / structure ---
    if len(results) > int(rules.get("max_subnets", 64)):
        findings.append(_finding(
            "POL-STR-001", "fail", "Too many subnets",
            f"Plan has {len(results)} subnets (max {rules.get('max_subnets')}).",
            remediation="Split into multiple supernets or sites.",
        ))

    has_guest = any(_is_zone(r, GUEST_KEYS) for r in results)
    has_dmz = any(_is_zone(r, DMZ_KEYS) for r in results)
    has_mgmt = any(_is_zone(r, MGMT_KEYS) for r in results)
    has_servers = any(_is_zone(r, SERVER_KEYS) for r in results)
    has_internal = any(_is_zone(r, INTERNAL_KEYS) for r in results)

    zone_count = sum([has_guest, has_dmz, has_mgmt, has_servers, has_internal])
    if zone_count >= 2 and len(results) < int(rules.get("min_subnets_if_multi_zone", 2)):
        findings.append(_finding(
            "POL-STR-002", "warn", "Multi-zone naming but few subnets",
            "Names suggest multiple security zones but subnet count is low.",
            remediation="Ensure each security zone has its own subnet.",
        ))

    # --- Overlaps ---
    if rules.get("require_no_overlap"):
        nets = []
        for r in results:
            try:
                nets.append((_name(r), ipaddress.ip_network(_cidr(r), strict=False)))
            except Exception:
                findings.append(_finding(
                    "POL-OV-001", "fail", "Unparseable subnet",
                    f"Cannot parse {_cidr(r)} for {_name(r)}.",
                    subnet=_cidr(r),
                    remediation="Fix network_id/prefix fields.",
                ))
        for i in range(len(nets)):
            for j in range(i + 1, len(nets)):
                n1, net1 = nets[i]
                n2, net2 = nets[j]
                if net1.overlaps(net2):
                    findings.append(_finding(
                        "POL-OV-002", "fail", "Subnet overlap",
                        f"{n1} ({net1}) overlaps {n2} ({net2}).",
                        subnet=str(net1),
                        remediation="Re-run VLSM; overlapping CIDRs are not production-safe.",
                    ))
        if nets and not any(f["rule_id"] == "POL-OV-002" for f in findings):
            findings.append(_finding(
                "POL-OV-002", "pass", "No overlaps detected",
                f"Checked {len(nets)} subnet pairs — no overlaps.",
            ))

    # --- Unique gateways ---
    if rules.get("require_unique_gateways"):
        gws = {}
        for r in results:
            gw = str(r.get("gateway") or "").strip()
            if not gw:
                continue
            gws.setdefault(gw, []).append(_name(r))
        dups = {g: names for g, names in gws.items() if len(names) > 1}
        if dups:
            for g, names in dups.items():
                findings.append(_finding(
                    "POL-GW-001", "fail", "Duplicate gateway IP",
                    f"Gateway {g} used by: {', '.join(names)}.",
                    subnet=g,
                    remediation="Each L3 subnet needs a unique gateway address.",
                ))
        elif gws:
            findings.append(_finding(
                "POL-GW-001", "pass", "Unique gateways",
                f"{len(gws)} distinct gateway addresses.",
            ))

    # --- Headroom / utilization ---
    min_head = float(rules.get("min_headroom_pct", 15))  # fail if free% < this → util > 100-min
    warn_head = float(rules.get("warn_headroom_pct", 25))
    for r in results:
        util = _util(r)
        free_pct = max(0.0, 100.0 - util)
        cidr = _cidr(r)
        nm = _name(r)
        if free_pct < min_head:
            findings.append(_finding(
                "POL-CAP-001", "fail", "Insufficient growth headroom",
                f"{nm} ({cidr}) utilization {util}% — only {free_pct:.1f}% free "
                f"(policy requires ≥{min_head}% free).",
                subnet=cidr,
                remediation="Allocate a larger block (smaller prefix length) or reduce host demand.",
            ))
        elif free_pct < warn_head:
            findings.append(_finding(
                "POL-CAP-002", "warn", "Low growth headroom",
                f"{nm} ({cidr}) utilization {util}% — free {free_pct:.1f}% "
                f"(warn threshold {warn_head}%).",
                subnet=cidr,
                remediation="Plan expansion path before go-live.",
            ))

    # --- Guest isolation ---
    if rules.get("guest_must_be_isolated") and has_guest:
        guest_rows = [r for r in results if _is_zone(r, GUEST_KEYS)]
        other_rows = [r for r in results if not _is_zone(r, GUEST_KEYS)]
        if guest_rows and other_rows:
            findings.append(_finding(
                "POL-SEC-001", "pass", "Guest on dedicated subnet(s)",
                f"Found {len(guest_rows)} guest-related subnet(s) separate from other departments.",
                remediation="Enforce ACL: guest → no lateral to corporate VLANs.",
            ))
        # Guest too large (prefix too small number means bigger network)
        max_guest_prefix = int(rules.get("guest_max_prefix_len", 22))
        for r in guest_rows:
            p = _prefix(r)
            if p < max_guest_prefix:
                findings.append(_finding(
                    "POL-SEC-002", "warn", "Guest segment unusually large",
                    f"{_name(r)} is /{p} (policy prefers guest prefix ≥ /{max_guest_prefix}).",
                    subnet=_cidr(r),
                    remediation="Shrink guest pool or split sites to reduce blast radius.",
                ))

    # --- DMZ isolation ---
    if rules.get("dmz_must_be_isolated") and has_dmz:
        dmz_rows = [r for r in results if _is_zone(r, DMZ_KEYS)]
        if dmz_rows and len(results) > len(dmz_rows):
            findings.append(_finding(
                "POL-SEC-010", "pass", "DMZ on dedicated subnet(s)",
                f"Found {len(dmz_rows)} DMZ subnet(s). Keep firewall policy default-deny from DMZ to LAN.",
            ))
        elif dmz_rows and len(results) == len(dmz_rows):
            findings.append(_finding(
                "POL-SEC-011", "info", "DMZ-only plan",
                "Plan only contains DMZ-named subnets.",
            ))

    # --- Mgmt when servers exist ---
    if rules.get("mgmt_should_exist_if_servers") and has_servers and not has_mgmt:
        findings.append(_finding(
            "POL-SEC-020", "warn", "Servers without management segment",
            "Server-like subnets present but no management/OOB segment named.",
            remediation="Add a dedicated management subnet for infra access.",
        ))

    # --- Nesting inside base ---
    if base_net:
        for r in results:
            try:
                sn = ipaddress.ip_network(_cidr(r), strict=False)
                if not sn.subnet_of(base_net) and sn != base_net:
                    # subnet_of fails if different version
                    if sn.version == base_net.version and not (
                        sn.network_address >= base_net.network_address
                        and sn.broadcast_address <= base_net.broadcast_address
                    ):
                        findings.append(_finding(
                            "POL-BASE-010", "fail", "Subnet outside supernet",
                            f"{_name(r)} {_cidr(r)} is not inside {base_network}.",
                            subnet=_cidr(r),
                            remediation="Re-allocate from the chosen base pool.",
                        ))
            except Exception:
                pass

    # Score
    fails = sum(1 for f in findings if f["severity"] == "fail")
    warns = sum(1 for f in findings if f["severity"] == "warn")
    passes = sum(1 for f in findings if f["severity"] == "pass")

    if fails:
        status = "FAIL"
    elif warns:
        status = "WARN"
    else:
        status = "PASS"

    # Simple score 0-100
    score = 100
    score -= fails * 18
    score -= warns * 6
    score = max(0, min(100, score))

    return {
        "schema": "subnetmaster.policy_report.v1",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "profile": {
            "id": profile.get("id"),
            "name": profile.get("name"),
            "description": profile.get("description"),
        },
        "base_network": base_network,
        "status": status,
        "score": score,
        "counts": {
            "fail": fails,
            "warn": warns,
            "pass": passes,
            "info": sum(1 for f in findings if f["severity"] == "info"),
            "total": len(findings),
        },
        "zones_detected": {
            "guest": has_guest,
            "dmz": has_dmz,
            "management": has_mgmt,
            "servers": has_servers,
            "internal": has_internal,
        },
        "findings": findings,
        "rules_applied": rules,
        "disclaimer": (
            "Policy-as-Code assists governance; it does not replace security architecture review."
        ),
    }


def policy_report_to_markdown(report: Dict[str, Any]) -> str:
    lines = [
        "# Policy Compliance Report — SubnetMaster AI",
        "",
        f"- **Status:** **{report.get('status')}** (score {report.get('score')}/100)",
        f"- **Profile:** {((report.get('profile') or {}).get('name'))}",
        f"- **Base:** `{report.get('base_network')}`",
        f"- **Generated:** {report.get('generated_at')}",
        "",
        "## Counts",
        f"- FAIL: {report.get('counts', {}).get('fail', 0)}",
        f"- WARN: {report.get('counts', {}).get('warn', 0)}",
        f"- PASS: {report.get('counts', {}).get('pass', 0)}",
        "",
        "## Findings",
        "",
    ]
    for f in report.get("findings") or []:
        lines.append(f"### [{f.get('severity', '').upper()}] {f.get('rule_id')}: {f.get('title')}")
        lines.append(f"{f.get('detail')}")
        if f.get("subnet"):
            lines.append(f"- Subnet: `{f.get('subnet')}`")
        if f.get("remediation"):
            lines.append(f"- Remediation: {f.get('remediation')}")
        lines.append("")
    lines.append("---")
    lines.append(report.get("disclaimer") or "")
    lines.append("")
    return "\n".join(lines)
