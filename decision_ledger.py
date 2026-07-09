"""
Decision Ledger — audit trail for every VLSM design choice.

Answers "why this prefix / order / zone?" for engineers, auditors, and hiring managers.
"""
from __future__ import annotations

import ipaddress
import math
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


def _prefix_int(r: dict) -> int:
    try:
        return int(str(r.get("prefix", 24)).lstrip("/"))
    except Exception:
        return 24


def _cidr(r: dict) -> str:
    nid = r.get("network_id") or r.get("network") or "?"
    return f"{nid}/{_prefix_int(r)}"


def _zone_hint(name: str) -> Optional[str]:
    n = (name or "").lower()
    rules = [
        (("dmz", "extranet"), "Security zone: untrusted / semi-trusted services — keep ACLs strict, no direct access to internal LANs."),
        (("guest", "wifi", "byod", "visitor"), "Security zone: guest isolation — no lateral movement into corporate VLANs."),
        (("cctv", "camera", "iot", "ot"), "IoT/OT segment — limit outbound internet; management path separate if possible."),
        (("voip", "voice", "phone"), "Voice segment — prioritize QoS; separate from data where possible."),
        (("server", "dc", "data center", "prod"), "Server farm — tighter access control; only required east-west ports."),
        (("mgmt", "management", "oob"), "Management plane — restricted admin access only."),
        (("hr", "finance", "legal"), "Sensitive department — least privilege, audit logging recommended."),
        (("branch", "remote", "wan"), "Branch/remote site — clean summarization boundary for routing."),
        (("hq", "head", "campus", "main"), "Core/HQ scale segment — size for growth; keep summarizable."),
    ]
    for keys, hint in rules:
        if any(k in n for k in keys):
            return hint
    return None


def _why_prefix(required: int, prefix: int, usable: int, version: int = 4) -> str:
    if version == 6:
        return (
            f"IPv6 prefix /{prefix} allocated for hierarchical planning "
            f"(usable space is effectively unlimited for hosts; structure matters more than host count)."
        )
    needed_with_net_bcast = max(int(required or 0) + 2, 4)
    host_bits = max(2, math.ceil(math.log2(needed_with_net_bcast)))
    ideal = 32 - host_bits
    waste = max(int(usable or 0) - int(required or 0), 0)
    growth_pct = round((waste / usable) * 100, 1) if usable else 0
    parts = [
        f"Required hosts={required} → need ≥{needed_with_net_bcast} addresses (incl. network + broadcast).",
        f"Smallest fitting IPv4 prefix is /{ideal} (2^{host_bits}-2 = {2**host_bits - 2} usable).",
        f"Allocated /{prefix} with {usable} usable ({waste} spare ≈ {growth_pct}% headroom).",
    ]
    if prefix != ideal:
        parts.append(f"Note: allocated /{prefix} differs from minimal /{ideal} — check engine/AI sizing or growth policy.")
    return " ".join(parts)


def build_decision_ledger(
    base_network: str,
    results: List[dict],
    *,
    design_notes: str = "",
    design_description: str = "",
    source: str = "manual",
) -> Dict[str, Any]:
    """
    Build a full decision ledger from a VLSM plan.

    source: manual | ai | demo
    """
    results = results or []
    version = 4
    try:
        version = ipaddress.ip_network(base_network, strict=False).version
    except Exception:
        pass

    # Allocation order decision (VLSM largest-first)
    ordered_names = [r.get("department", f"net-{i}") for i, r in enumerate(results)]
    required_sorted = sorted(
        [(r.get("department"), int(r.get("required") or 0)) for r in results],
        key=lambda x: x[1],
        reverse=True,
    )
    order_matches_vlsm = [n for n, _ in required_sorted] == ordered_names

    global_decisions: List[Dict[str, Any]] = [
        {
            "id": "G1",
            "category": "scope",
            "title": "Base supernet selection",
            "decision": f"Use {base_network} as the address pool for this design.",
            "rationale": (
                design_description
                and f"Derived from requirements: “{(design_description[:220] + ('…' if len(design_description) > 220 else ''))}”"
            )
            or "Base network provided by engineer / calculator input.",
            "impact": "All subnets must nest inside this block; routing summaries should align to this boundary when possible.",
        },
        {
            "id": "G2",
            "category": "method",
            "title": "Addressing method",
            "decision": "VLSM (variable-length subnet masking) — largest departments first."
            if version == 4
            else "Hierarchical IPv6 prefix allocation.",
            "rationale": "Minimizes wasted addresses and produces cleaner growth boundaries than fixed-length /24-for-all designs."
            if version == 4
            else "IPv6 favors hierarchical structure over host-count packing.",
            "impact": "Order of allocation affects which block each department receives; reordering can change every CIDR.",
        },
        {
            "id": "G3",
            "category": "process",
            "title": "Allocation order check",
            "decision": "Largest host demand first." if order_matches_vlsm else "Custom/engine order (not pure largest-first).",
            "rationale": "Classic VLSM places largest requirements first to reduce fragmentation."
            if order_matches_vlsm
            else "Order may come from AI designer or fixed department list.",
            "impact": f"Current order: {' → '.join(ordered_names) if ordered_names else 'n/a'}.",
        },
    ]

    if design_notes:
        global_decisions.append(
            {
                "id": "G4",
                "category": "design_notes",
                "title": "Architect / AI design notes",
                "decision": design_notes.strip()[:2000],
                "rationale": "High-level intent captured at design time (security zones, growth, routing).",
                "impact": "Use as the narrative for handover and portfolio case study.",
            }
        )

    if source == "ai":
        global_decisions.append(
            {
                "id": "G5",
                "category": "source",
                "title": "Design source",
                "decision": "AI Designer (natural language → department map → VLSM engine).",
                "rationale": "Human requirements were structured by LLM; final math is deterministic VLSM.",
                "impact": "Engineer must validate sizing, zones, and summarization before production.",
            }
        )
    elif source == "demo":
        global_decisions.append(
            {
                "id": "G5",
                "category": "source",
                "title": "Design source",
                "decision": "Built-in company demo plan.",
                "rationale": "Showcases multi-zone design for interviews and product demos.",
                "impact": "Not a live customer network — replace with real requirements for production.",
            }
        )
    else:
        global_decisions.append(
            {
                "id": "G5",
                "category": "source",
                "title": "Design source",
                "decision": "Manual VLSM calculator.",
                "rationale": "Engineer entered base network and department host counts directly.",
                "impact": "Full control over inputs; ledger still explains prefix math per subnet.",
            }
        )

    subnet_entries: List[Dict[str, Any]] = []
    for i, r in enumerate(results):
        required = int(r.get("required") or 0)
        usable = int(r.get("usable") or 0)
        prefix = _prefix_int(r)
        waste = int(r.get("wasted_ips") if r.get("wasted_ips") is not None else max(usable - required, 0))
        util = round((required / usable) * 100, 1) if usable else 0.0
        zone = _zone_hint(str(r.get("department", "")))
        entry = {
            "id": f"S{i+1}",
            "department": r.get("department", f"Subnet {i+1}"),
            "cidr": _cidr(r),
            "network_id": r.get("network_id"),
            "prefix": prefix,
            "gateway": r.get("gateway"),
            "broadcast": r.get("broadcast"),
            "first_host": r.get("first_host"),
            "last_host": r.get("last_host"),
            "required": required,
            "usable": usable,
            "wasted_ips": waste,
            "utilization_pct": util,
            "why_prefix": _why_prefix(required, prefix, usable, version),
            "why_placement": (
                f"Allocated as block #{i+1} in the VLSM sequence from remaining free space inside {base_network}."
            ),
            "zone_guidance": zone,
            "risk_flags": [],
        }
        if version == 4 and util > 90:
            entry["risk_flags"].append("High utilization — limited growth headroom.")
        if version == 4 and waste > 100 and required < 50:
            entry["risk_flags"].append("Large waste relative to demand — consider tighter prefix if policy allows.")
        if zone and any(k in (r.get("department") or "").lower() for k in ("guest", "dmz")):
            entry["risk_flags"].append("Cross-zone routing must be ACL-controlled.")
        subnet_entries.append(entry)

    total_required = sum(int(r.get("required") or 0) for r in results)
    total_usable = sum(int(r.get("usable") or 0) for r in results)
    total_waste = sum(int(e["wasted_ips"]) for e in subnet_entries)

    ledger = {
        "schema": "subnetmaster.decision_ledger.v1",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": source,
        "base_network": base_network,
        "ip_version": version,
        "summary": {
            "subnet_count": len(results),
            "total_required_hosts": total_required,
            "total_usable_hosts": total_usable,
            "total_wasted_ips": total_waste,
            "overall_efficiency_pct": round((total_required / total_usable) * 100, 1) if total_usable else 0,
        },
        "global_decisions": global_decisions,
        "subnet_decisions": subnet_entries,
        "design_description": (design_description or "")[:4000],
        "design_notes": (design_notes or "")[:4000],
        "disclaimer": (
            "Decision Ledger explains design rationale for review. "
            "Always validate before production deployment. AI-assisted plans require engineer sign-off."
        ),
    }
    return ledger


def ledger_to_markdown(ledger: Dict[str, Any]) -> str:
    """Human-readable Decision Ledger for handover / portfolio."""
    lines: List[str] = []
    lines.append("# Decision Ledger — SubnetMaster AI")
    lines.append("")
    lines.append(f"- **Generated:** {ledger.get('generated_at')}")
    lines.append(f"- **Base network:** `{ledger.get('base_network')}`")
    lines.append(f"- **Source:** {ledger.get('source')}")
    lines.append(f"- **Schema:** {ledger.get('schema')}")
    lines.append("")
    s = ledger.get("summary") or {}
    lines.append("## Summary")
    lines.append(f"- Subnets: **{s.get('subnet_count')}**")
    lines.append(f"- Required hosts: **{s.get('total_required_hosts')}**")
    lines.append(f"- Usable allocated: **{s.get('total_usable_hosts')}**")
    lines.append(f"- Wasted IPs: **{s.get('total_wasted_ips')}**")
    lines.append(f"- Efficiency: **{s.get('overall_efficiency_pct')}%**")
    lines.append("")
    lines.append("## Global decisions")
    for d in ledger.get("global_decisions") or []:
        lines.append(f"### {d.get('id')}: {d.get('title')}")
        lines.append(f"- **Decision:** {d.get('decision')}")
        lines.append(f"- **Rationale:** {d.get('rationale')}")
        lines.append(f"- **Impact:** {d.get('impact')}")
        lines.append("")
    lines.append("## Per-subnet decisions")
    for e in ledger.get("subnet_decisions") or []:
        lines.append(f"### {e.get('id')}: {e.get('department')} — `{e.get('cidr')}`")
        lines.append(f"- Gateway: `{e.get('gateway')}`")
        lines.append(f"- Demand: {e.get('required')} required / {e.get('usable')} usable "
                     f"(waste {e.get('wasted_ips')}, util {e.get('utilization_pct')}%)")
        lines.append(f"- **Why this prefix:** {e.get('why_prefix')}")
        lines.append(f"- **Why this block:** {e.get('why_placement')}")
        if e.get("zone_guidance"):
            lines.append(f"- **Zone guidance:** {e.get('zone_guidance')}")
        if e.get("risk_flags"):
            lines.append("- **Risk flags:**")
            for rf in e["risk_flags"]:
                lines.append(f"  - {rf}")
        lines.append("")
    lines.append("---")
    lines.append(ledger.get("disclaimer") or "")
    lines.append("")
    return "\n".join(lines)


def store_ledger_in_session_dict(ledger: Dict[str, Any]) -> Dict[str, Any]:
    """Return a JSON-serializable copy safe for Flask session."""
    # Already plain dicts/lists/scalars
    return ledger
