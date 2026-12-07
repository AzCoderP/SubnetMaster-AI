"""
Lightweight IP Address Management (IPAM) for SubnetMaster AI.

Real IT problem it solves:
- "I have 15 different projects and designs, which subnets are already used?"
- Fast conflict detection across the entire organization.
- Utilization visibility so you don't run out of space unexpectedly.
- Simple registry that can be exported for documentation or hand-off.

This is the kind of tool a network engineer actually uses daily to move faster and avoid costly mistakes.
"""

from __future__ import annotations
import ipaddress
import json
from datetime import datetime
from pathlib import Path
from typing import Any

IPAM_FILE = Path(__file__).resolve().parent / "data" / "ipam.json"


def _load_ipam() -> list[dict]:
    from flask import has_request_context
    if has_request_context():
        from portal_store import get_document
        return get_document('ipam', 'registry') or []
    if not IPAM_FILE.exists():
        return []
    try:
        with open(IPAM_FILE, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return []


def _save_ipam(entries: list[dict]) -> None:
    from flask import has_request_context
    if has_request_context():
        from portal_store import put_document
        put_document('ipam', 'registry', entries)
        return
    IPAM_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(IPAM_FILE, "w", encoding="utf-8") as f:
        json.dump(entries, f, indent=2, ensure_ascii=False)


def register_subnet(
    cidr: str,
    description: str = "",
    owner: str = "",
    source: str = "manual",
    tags: list[str] | None = None,
) -> dict[str, Any]:
    """Register a new subnet in IPAM. Returns the entry or error dict."""
    try:
        net = ipaddress.ip_network(cidr, strict=False)
        cidr_str = str(net)
    except ValueError:
        return {"success": False, "error": f"Invalid CIDR: {cidr}"}

    entries = _load_ipam()

    # Conflict check
    for existing in entries:
        try:
            existing_net = ipaddress.ip_network(existing["cidr"], strict=False)
            if net.overlaps(existing_net):
                return {
                    "success": False,
                    "error": f"Conflict with existing {existing['cidr']} ({existing.get('description', 'no desc')})"
                }
        except:
            continue

    entry = {
        "id": int(datetime.now().timestamp() * 1000),
        "cidr": cidr_str,
        "network": str(net.network_address),
        "prefix": net.prefixlen,
        "description": description.strip(),
        "owner": owner.strip(),
        "source": source,
        "tags": tags or [],
        "registered_at": datetime.now().isoformat(),
        "utilization": 0,  # can be updated later
    }
    entries.append(entry)
    _save_ipam(entries)
    return {"success": True, "entry": entry}


def get_all_subnets() -> list[dict]:
    return _load_ipam()


def search_subnets(query: str) -> list[dict]:
    query = query.lower().strip()
    if not query:
        return get_all_subnets()

    results = []
    for e in _load_ipam():
        if (
            query in e["cidr"].lower()
            or query in e.get("description", "").lower()
            or query in e.get("owner", "").lower()
            or any(query in t.lower() for t in e.get("tags", []))
        ):
            results.append(e)
    return results


def remove_subnet(entry_id: int) -> bool:
    entries = _load_ipam()
    new_entries = [e for e in entries if e.get("id") != entry_id]
    if len(new_entries) == len(entries):
        return False
    _save_ipam(new_entries)
    return True


def get_utilization_summary() -> dict[str, Any]:
    """Simple high-level stats. In a real job this would be gold for capacity planning."""
    entries = _load_ipam()
    total_networks = len(entries)

    # Very rough: count /16 and /24 equivalents for illustration
    ipv4_space = 0
    for e in entries:
        try:
            net = ipaddress.ip_network(e["cidr"])
            if net.version == 4:
                ipv4_space += 2 ** (32 - net.prefixlen)
        except:
            pass

    # Rough "used" estimate (in real life this would come from ping sweeps or IPAM agents)
    return {
        "total_networks": total_networks,
        "ipv4_addresses_tracked": ipv4_space,
        "note": "This is tracked allocation only. Real utilization requires scanning."
    }


def add_plan_to_ipam(results: list[dict], base_description: str = "") -> dict[str, Any]:
    """Convenience: register all subnets from a VLSM/IPv6 plan result."""
    added = []
    errors = []
    for r in results:
        try:
            cidr = f"{r['network_id']}/{r['prefix']}" if isinstance(r.get('prefix'), int) else f"{r['network_id']}/{str(r.get('prefix','')).lstrip('/')}"
            res = register_subnet(
                cidr=cidr,
                description=f"{base_description} - {r.get('department', 'subnet')}",
                source="vlsm_plan",
                tags=["auto-from-plan"]
            )
            if res.get("success"):
                added.append(cidr)
            else:
                errors.append(f"{cidr}: {res.get('error')}")
        except Exception as ex:
            errors.append(str(ex))
    return {"added": added, "errors": errors, "count": len(added)}