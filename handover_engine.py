"""
NOC Handover Capsule — one ZIP with everything needed for client / NOC handoff.
"""
from __future__ import annotations

import csv
import io
import json
import zipfile
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from decision_ledger import build_decision_ledger, ledger_to_markdown


def _prefix(r: dict) -> int:
    try:
        return int(str(r.get("prefix", 24)).lstrip("/"))
    except Exception:
        return 24


def _safe_name(base: str) -> str:
    s = (base or "network").replace("/", "_").replace("\\", "_").replace(" ", "_")
    return "".join(c for c in s if c.isalnum() or c in "._-")[:48] or "network"


def build_addressing_csv(results: List[dict]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([
        "Department", "CIDR", "Network", "Prefix", "Mask", "Gateway",
        "First_Host", "Last_Host", "Broadcast", "Required", "Usable", "Wasted",
    ])
    for r in results:
        p = _prefix(r)
        w.writerow([
            r.get("department", ""),
            f"{r.get('network_id')}/{p}",
            r.get("network_id", ""),
            p,
            r.get("subnet_mask", ""),
            r.get("gateway", ""),
            r.get("first_host", ""),
            r.get("last_host", ""),
            r.get("broadcast", ""),
            r.get("required", ""),
            r.get("usable", ""),
            r.get("wasted_ips", ""),
        ])
    return buf.getvalue()


def build_ipam_json(base_network: str, results: List[dict], ledger: dict) -> str:
    payload = {
        "schema": "subnetmaster.ipam_export.v1",
        "exported_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "supernet": base_network,
        "allocations": [
            {
                "name": r.get("department"),
                "cidr": f"{r.get('network_id')}/{_prefix(r)}",
                "gateway": r.get("gateway"),
                "required": r.get("required"),
                "usable": r.get("usable"),
                "status": "planned",
            }
            for r in results
        ],
        "decision_ledger_ref": "03_DECISION_LEDGER.json",
        "efficiency_pct": (ledger.get("summary") or {}).get("overall_efficiency_pct"),
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def build_hld_markdown(
    base_network: str,
    results: List[dict],
    summary: dict,
    health: Optional[dict],
    design_notes: str,
    design_description: str,
) -> str:
    lines = [
        "# High-Level Design (HLD) — Network Addressing",
        "",
        f"**Supernet:** `{base_network}`  ",
        f"**Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}  ",
        f"**Tool:** SubnetMaster AI Handover Capsule",
        "",
        "## 1. Purpose",
        "This package documents the planned IP addressing design for implementation by NOC / network engineering.",
        "",
    ]
    if design_description:
        lines += ["## 2. Business / technical requirements", design_description.strip(), ""]
    if design_notes:
        lines += ["## 3. Design notes", design_notes.strip(), ""]
    lines += [
        "## 4. Capacity summary",
        f"- Available addresses in pool: **{summary.get('total_available', 'n/a')}**",
        f"- Allocated: **{summary.get('total_allocated', 'n/a')}**",
        f"- Remaining: **{summary.get('remaining_ips', 'n/a')}**",
        f"- Utilization: **{summary.get('used_percent', 'n/a')}%**",
        "",
    ]
    if health:
        lines += [
            "## 5. Design health",
            f"- Score: **{health.get('score')}** (grade {health.get('grade')}, status {health.get('status')})",
        ]
        for tip in (health.get("tips") or [])[:6]:
            lines.append(f"- {tip}")
        lines.append("")
    lines += [
        "## 6. Addressing plan",
        "",
        "| Department | CIDR | Gateway | Required / Usable |",
        "|------------|------|---------|-------------------|",
    ]
    for r in results:
        p = _prefix(r)
        lines.append(
            f"| {r.get('department')} | `{r.get('network_id')}/{p}` | `{r.get('gateway')}` | "
            f"{r.get('required')} / {r.get('usable')} |"
        )
    lines += [
        "",
        "## 7. Security zoning (guidance)",
        "- Isolate Guest / DMZ from internal LAN with ACLs or firewalls.",
        "- Prefer separate management path for infrastructure devices.",
        "- Document allow-lists before go-live.",
        "",
        "## 8. Related artifacts in this ZIP",
        "- `02_ADDRESSING_TABLE.csv` — full table",
        "- `03_DECISION_LEDGER.*` — why each prefix was chosen",
        "- `04_DAY1_CHECKLIST.md` — go-live steps",
        "- `05_ROLLBACK_NOTES.md` — failback",
        "- `06_IPAM.json` — import into IPAM tools",
        "- `configs/` — multi-vendor starter configs",
        "",
        "> Engineer validation required before production.",
        "",
    ]
    return "\n".join(lines)


def build_day1_checklist(base_network: str, results: List[dict]) -> str:
    lines = [
        "# Day-1 Implementation Checklist",
        "",
        f"Supernet: `{base_network}`",
        "",
        "## Before change window",
        "- [ ] Backup existing router/switch configs",
        "- [ ] Confirm supernet not overlapping production IPAM",
        "- [ ] Change ticket / CAB approved",
        "- [ ] Out-of-band access to core devices verified",
        "",
        "## Addressing & interfaces",
    ]
    for r in results:
        p = _prefix(r)
        lines.append(
            f"- [ ] **{r.get('department')}**: configure `{r.get('network_id')}/{p}` "
            f"GW `{r.get('gateway')}` on L3 interface / SVI"
        )
    lines += [
        "",
        "## Verification",
        "- [ ] Ping each gateway from management station",
        "- [ ] Hosts receive correct mask + gateway (DHCP or static)",
        "- [ ] Inter-VLAN / inter-subnet policy matches design (ACL)",
        "- [ ] Update IPAM with *allocated* status",
        "- [ ] Attach this ZIP to the change ticket",
        "",
        "## Sign-off",
        "- [ ] Network engineer: _______________ date ______",
        "- [ ] NOC / ops: _______________ date ______",
        "",
    ]
    return "\n".join(lines)


def build_rollback_notes(base_network: str, results: List[dict]) -> str:
    lines = [
        "# Rollback Notes",
        "",
        "## Trigger conditions",
        "- Critical service outage after addressing change",
        "- Routing blackhole / summarization break",
        "- ACL lockout of management access",
        "",
        "## Immediate actions",
        "1. Stop further VLAN/IP changes.",
        "2. Restore pre-change configs from backup (TFTP/SCP/local).",
        "3. Verify management reachability first, then user VLANs.",
        "4. Re-check IPAM — mark new plan as *rolled back / cancelled*.",
        "",
        "## Addresses introduced by this plan (remove if rolling back)",
    ]
    for r in results:
        p = _prefix(r)
        lines.append(f"- {r.get('department')}: `{r.get('network_id')}/{p}` (GW {r.get('gateway')})")
    lines += [
        "",
        f"## Supernet context",
        f"All new subnets were carved from `{base_network}`.",
        "",
        "## Post-rollback",
        "- Document root cause",
        "- Re-run design with Decision Ledger review",
        "- Schedule new change window",
        "",
    ]
    return "\n".join(lines)


def build_readme(base_network: str, file_list: List[str]) -> str:
    return "\n".join([
        "SubnetMaster AI — NOC Handover Capsule",
        "=" * 50,
        f"Supernet: {base_network}",
        f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
        "",
        "Contents:",
        *[f"  - {f}" for f in file_list],
        "",
        "How to use:",
        "  1. Read 01_HLD.md for the story.",
        "  2. Review 03_DECISION_LEDGER.md (audit trail).",
        "  3. Check 07_POLICY_REPORT.md (PASS/WARN/FAIL gate).",
        "  4. Open 08_CHANGE_TICKET.md for CAB / NOC workflow.",
        "  5. Apply configs/ under change control.",
        "  6. Execute 04_DAY1_CHECKLIST.md.",
        "  7. Keep 05_ROLLBACK_NOTES.md with the ticket.",
        "",
        "Disclaimer: Starter configs are templates. Validate in lab before production.",
        "",
    ])


def build_handover_zip(
    base_network: str,
    results: List[dict],
    *,
    summary: Optional[dict] = None,
    health: Optional[dict] = None,
    design_notes: str = "",
    design_description: str = "",
    source: str = "manual",
    cisco: str = "",
    juniper: str = "",
    mikrotik: str = "",
    acl: str = "",
    ledger: Optional[dict] = None,
    policy_report: Optional[dict] = None,
    policy_md: str = "",
    change_ticket: Optional[dict] = None,
    change_ticket_md: str = "",
) -> Tuple[bytes, str]:
    """
    Returns (zip_bytes, download_filename).
    """
    summary = summary or {}
    results = results or []
    if ledger is None:
        ledger = build_decision_ledger(
            base_network,
            results,
            design_notes=design_notes,
            design_description=design_description,
            source=source,
        )

    files: Dict[str, str] = {}
    files["01_HLD.md"] = build_hld_markdown(
        base_network, results, summary, health, design_notes, design_description
    )
    files["02_ADDRESSING_TABLE.csv"] = build_addressing_csv(results)
    files["03_DECISION_LEDGER.md"] = ledger_to_markdown(ledger)
    files["03_DECISION_LEDGER.json"] = json.dumps(ledger, indent=2, ensure_ascii=False)
    files["04_DAY1_CHECKLIST.md"] = build_day1_checklist(base_network, results)
    files["05_ROLLBACK_NOTES.md"] = build_rollback_notes(base_network, results)
    files["06_IPAM.json"] = build_ipam_json(base_network, results, ledger)
    if policy_report is not None:
        files["07_POLICY_REPORT.md"] = policy_md or json.dumps(policy_report, indent=2)
        files["07_POLICY_REPORT.json"] = json.dumps(policy_report, indent=2, ensure_ascii=False)
    if change_ticket is not None:
        files["08_CHANGE_TICKET.md"] = change_ticket_md or json.dumps(change_ticket, indent=2)
        files["08_CHANGE_TICKET.json"] = json.dumps(change_ticket, indent=2, ensure_ascii=False)
    files["configs/cisco_ios.txt"] = cisco or "! No Cisco config generated\n"
    files["configs/juniper_junos.txt"] = juniper or "# No Juniper config generated\n"
    files["configs/mikrotik_routeros.txt"] = mikrotik or "# No MikroTik config generated\n"
    files["configs/acl_recommendations.txt"] = acl or "! No ACL recommendations\n"

    ordered_names = [
        "00_README.txt",
        "01_HLD.md",
        "02_ADDRESSING_TABLE.csv",
        "03_DECISION_LEDGER.md",
        "03_DECISION_LEDGER.json",
        "04_DAY1_CHECKLIST.md",
        "05_ROLLBACK_NOTES.md",
        "06_IPAM.json",
    ]
    if policy_report is not None:
        ordered_names += ["07_POLICY_REPORT.md", "07_POLICY_REPORT.json"]
    if change_ticket is not None:
        ordered_names += ["08_CHANGE_TICKET.md", "08_CHANGE_TICKET.json"]
    ordered_names += [
        "configs/cisco_ios.txt",
        "configs/juniper_junos.txt",
        "configs/mikrotik_routeros.txt",
        "configs/acl_recommendations.txt",
    ]
    files["00_README.txt"] = build_readme(base_network, ordered_names)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name in ordered_names:
            content = files.get(name, "")
            zf.writestr(name, content.encode("utf-8"))

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M")
    fname = f"SubnetMaster_Handover_{_safe_name(base_network)}_{stamp}.zip"
    return buf.getvalue(), fname
