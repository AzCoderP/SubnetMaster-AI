"""
ITIL-style Change Ticket generator from a VLSM / addressing plan.
"""
from __future__ import annotations

from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional
import hashlib


def _prefix(r: dict) -> int:
    try:
        return int(str(r.get("prefix", 24)).lstrip("/"))
    except Exception:
        return 24


def _cidr(r: dict) -> str:
    return f"{r.get('network_id')}/{_prefix(r)}"


def _ticket_id(base_network: str, results: List[dict]) -> str:
    raw = f"{base_network}|{len(results)}|{datetime.now(timezone.utc).strftime('%Y%m%d')}"
    h = hashlib.sha1(raw.encode("utf-8")).hexdigest()[:6].upper()
    return f"CHG-SMAI-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{h}"


def _risk_level(policy_status: str, subnet_count: int) -> str:
    if policy_status == "FAIL":
        return "HIGH"
    if policy_status == "WARN" or subnet_count >= 8:
        return "MEDIUM"
    return "LOW"


def build_change_ticket(
    base_network: str,
    results: List[dict],
    *,
    summary: Optional[dict] = None,
    policy_report: Optional[dict] = None,
    design_notes: str = "",
    design_description: str = "",
    source: str = "manual",
    requester: str = "Network Engineer",
) -> Dict[str, Any]:
    results = results or []
    summary = summary or {}
    policy_status = (policy_report or {}).get("status", "UNKNOWN")
    policy_score = (policy_report or {}).get("score")
    risk = _risk_level(policy_status, len(results))
    tid = _ticket_id(base_network, results)
    now = datetime.now(timezone.utc)
    window_start = now + timedelta(days=1)
    window_end = window_start + timedelta(hours=2)

    affected = [
        {
            "department": r.get("department"),
            "cidr": _cidr(r),
            "gateway": r.get("gateway"),
            "required": r.get("required"),
            "usable": r.get("usable"),
        }
        for r in results
    ]

    implementation_steps = [
        "Confirm change window and freeze unrelated network changes.",
        "Backup current router/switch/firewall configurations.",
        "Verify supernet and proposed CIDRs against IPAM (no conflicts).",
        "Create / update L3 interfaces or SVIs with planned gateway addresses.",
        "Apply VLAN / ACL / firewall policy for Guest and DMZ isolation if applicable.",
        "Update DHCP scopes or static IP documentation as required.",
        "Run Day-1 verification checklist (gateway pings, sample host tests).",
        "Update IPAM status from planned → allocated.",
        "Attach Handover ZIP + Policy report + this ticket to the change record.",
    ]

    test_plan = [
        "Ping each subnet gateway from management station.",
        "Verify host in one internal subnet can reach its gateway.",
        "If Guest exists: confirm Guest cannot reach corporate LAN (ACL test).",
        "If DMZ exists: confirm DMZ path matches security policy.",
        "Confirm no unexpected routing blackholes for summarized prefixes.",
    ]

    rollback = [
        "Stop further implementation steps.",
        "Restore pre-change device configs from backup.",
        "Re-verify management access first, then user VLANs.",
        "Mark IPAM allocations for this change as rolled back.",
        "Document root cause and re-submit after redesign if needed.",
    ]

    approvers = [
        {"role": "Network Engineer (implementer)", "status": "pending"},
        {"role": "NOC / Operations", "status": "pending"},
        {"role": "Security (if Guest/DMZ present)", "status": "required" if policy_report and (
            (policy_report.get("zones_detected") or {}).get("guest")
            or (policy_report.get("zones_detected") or {}).get("dmz")
        ) else "optional"},
        {"role": "Change Manager / CAB", "status": "pending" if risk in ("MEDIUM", "HIGH") else "inform"},
    ]

    ticket = {
        "schema": "subnetmaster.change_ticket.v1",
        "ticket_id": tid,
        "title": f"Addressing design implementation — {base_network}",
        "type": "Normal Change" if risk != "HIGH" else "Normal Change (elevated risk)",
        "category": "Network / IP Addressing",
        "status": "DRAFT",
        "risk": risk,
        "priority": "P2" if risk == "HIGH" else "P3",
        "created_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "requested_by": requester,
        "source_design": source,
        "policy_gate": {
            "status": policy_status,
            "score": policy_score,
            "block_implementation": policy_status == "FAIL",
            "note": (
                "FAIL status should block production implementation until remediated."
                if policy_status == "FAIL"
                else "Policy gate cleared or warnings only — engineer judgment still required."
            ),
        },
        "business_justification": design_description
        or "Implement planned IP addressing to support department growth and segmentation.",
        "design_notes": design_notes,
        "scope": {
            "supernet": base_network,
            "subnet_count": len(results),
            "total_required_hosts": summary.get("total_allocated") or sum(int(r.get("required") or 0) for r in results),
            "affected_subnets": affected,
        },
        "proposed_window_utc": {
            "start": window_start.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "end": window_end.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "note": "Suggested +1 day / 2h window — adjust to local CAB calendar.",
        },
        "implementation_steps": implementation_steps,
        "test_plan": test_plan,
        "rollback_plan": rollback,
        "approvers": approvers,
        "artifacts": [
            "Handover ZIP (HLD, configs, Day-1 checklist, IPAM JSON)",
            "Decision Ledger",
            "Policy Compliance Report",
            "This Change Ticket",
        ],
        "communication_plan": [
            "Notify NOC 24h before window.",
            "Announce short risk of routing/ACL changes to service owners of affected VLANs.",
            "Post-change: success/failure note in ticket + IPAM update.",
        ],
        "disclaimer": (
            "Generated by SubnetMaster AI as a draft ITIL-style ticket. "
            "Adapt to your organization's change process before execution."
        ),
    }
    return ticket


def change_ticket_to_markdown(ticket: Dict[str, Any]) -> str:
    scope = ticket.get("scope") or {}
    pg = ticket.get("policy_gate") or {}
    win = ticket.get("proposed_window_utc") or {}
    lines = [
        f"# Change Ticket — {ticket.get('ticket_id')}",
        "",
        f"**Title:** {ticket.get('title')}  ",
        f"**Type:** {ticket.get('type')} · **Risk:** {ticket.get('risk')} · **Priority:** {ticket.get('priority')}  ",
        f"**Status:** {ticket.get('status')}  ",
        f"**Created (UTC):** {ticket.get('created_at')}  ",
        f"**Requester:** {ticket.get('requested_by')}  ",
        f"**Design source:** {ticket.get('source_design')}  ",
        "",
        "## Policy gate",
        f"- Status: **{pg.get('status')}** (score {pg.get('score')})",
        f"- Block implementation: **{pg.get('block_implementation')}**",
        f"- Note: {pg.get('note')}",
        "",
        "## Business justification",
        ticket.get("business_justification") or "—",
        "",
    ]
    if ticket.get("design_notes"):
        lines += ["## Design notes", str(ticket.get("design_notes")), ""]
    lines += [
        "## Scope",
        f"- Supernet: `{scope.get('supernet')}`",
        f"- Subnet count: {scope.get('subnet_count')}",
        "",
        "| Department | CIDR | Gateway | Req / Usable |",
        "|------------|------|---------|--------------|",
    ]
    for a in scope.get("affected_subnets") or []:
        lines.append(
            f"| {a.get('department')} | `{a.get('cidr')}` | `{a.get('gateway')}` | "
            f"{a.get('required')} / {a.get('usable')} |"
        )
    lines += [
        "",
        "## Proposed change window (UTC)",
        f"- Start: {win.get('start')}",
        f"- End: {win.get('end')}",
        f"- {win.get('note')}",
        "",
        "## Implementation steps",
    ]
    for i, step in enumerate(ticket.get("implementation_steps") or [], 1):
        lines.append(f"{i}. {step}")
    lines += ["", "## Test plan"]
    for i, step in enumerate(ticket.get("test_plan") or [], 1):
        lines.append(f"{i}. {step}")
    lines += ["", "## Rollback plan"]
    for i, step in enumerate(ticket.get("rollback_plan") or [], 1):
        lines.append(f"{i}. {step}")
    lines += ["", "## Approvers"]
    for a in ticket.get("approvers") or []:
        lines.append(f"- **{a.get('role')}** — {a.get('status')}")
    lines += ["", "## Artifacts"]
    for a in ticket.get("artifacts") or []:
        lines.append(f"- {a}")
    lines += ["", "## Communications"]
    for c in ticket.get("communication_plan") or []:
        lines.append(f"- {c}")
    lines += ["", "---", ticket.get("disclaimer") or "", ""]
    return "\n".join(lines)
