"""
Packet Tracer Challenge Generator — predefined labs with scored tasks.
"""
from __future__ import annotations

import copy
from typing import Any

from vlsm_engine import calculate_vlsm


def _build_challenge(
    challenge_id: str,
    title: str,
    description: str,
    difficulty: str,
    base_network: str,
    departments: dict[str, int],
    tasks: list[dict],
    icon: str = "fa-network-wired",
    color: str = "#0061a4",
) -> dict[str, Any]:
    results, error = calculate_vlsm(base_network, departments)
    if error:
        raise ValueError(f"Challenge {challenge_id} invalid: {error}")

    total_points = sum(t.get("points", 0) for t in tasks)
    return {
        "id": challenge_id,
        "title": title,
        "description": description,
        "difficulty": difficulty,
        "icon": icon,
        "color": color,
        "base_network": base_network,
        "departments": departments,
        "expected_results": results,
        "tasks": tasks,
        "total_points": total_points,
    }


CHALLENGE_CATALOG: list[dict[str, Any]] = [
    _build_challenge(
        "single-subnet-basics",
        "Single Subnet Basics",
        "Configure a router gateway and one PC on a /26 network. Perfect first lab.",
        "beginner",
        "192.168.10.0/24",
        {"IT": 50},
        [
            {
                "id": "hostname",
                "title": "Router Hostname",
                "description": "Set the router hostname to Challenge-R1",
                "points": 10,
                "check": "hostname",
                "expected": "Challenge-R1",
            },
            {
                "id": "router_ip",
                "title": "Router Interface IP",
                "description": "Assign the correct gateway IP to GigabitEthernet0/0",
                "points": 25,
                "check": "router_gateway",
                "device": "router",
            },
            {
                "id": "pc_ip",
                "title": "PC Static IP",
                "description": "Configure PC0 with a valid host IP, subnet mask, and default gateway",
                "points": 25,
                "check": "pc_network",
                "pc_index": 0,
            },
            {
                "id": "vlsm_quiz",
                "title": "VLSM Knowledge",
                "description": "Enter the correct Network ID and prefix for the IT department",
                "points": 20,
                "check": "vlsm_answer",
                "department": "IT",
            },
        ],
        icon="fa-laptop",
        color="#059669",
    ),
    _build_challenge(
        "dual-vlan-trunk",
        "Dual VLAN Router-on-a-Stick",
        "Two departments, one trunk link. Configure sub-interfaces, VLANs, and two PCs.",
        "intermediate",
        "10.20.0.0/24",
        {"Sales": 30, "HR": 20},
        [
            {
                "id": "hostname",
                "title": "Router Hostname",
                "description": "Set hostname to Challenge-R1",
                "points": 10,
                "check": "hostname",
                "expected": "Challenge-R1",
            },
            {
                "id": "subif_sales",
                "title": "Sales Sub-interface",
                "description": "Create Gi0/0.10 with dot1Q 10 and the Sales gateway IP",
                "points": 20,
                "check": "subinterface",
                "vlan": 10,
                "department": "Sales",
            },
            {
                "id": "subif_hr",
                "title": "HR Sub-interface",
                "description": "Create Gi0/0.20 with dot1Q 20 and the HR gateway IP",
                "points": 20,
                "check": "subinterface",
                "vlan": 20,
                "department": "HR",
            },
            {
                "id": "switch_vlan",
                "title": "Switch VLANs",
                "description": "Create VLAN 10 and VLAN 20 on the switch",
                "points": 15,
                "check": "switch_vlans",
                "vlans": [10, 20],
            },
            {
                "id": "pc_sales",
                "title": "Sales PC",
                "description": "Configure Sales PC with static IP in the Sales subnet",
                "points": 15,
                "check": "pc_network",
                "pc_index": 0,
                "department": "Sales",
            },
            {
                "id": "pc_hr",
                "title": "HR PC",
                "description": "Configure HR PC with static IP in the HR subnet",
                "points": 20,
                "check": "pc_network",
                "pc_index": 1,
                "department": "HR",
            },
        ],
        icon="fa-sitemap",
        color="#7c3aed",
    ),
    _build_challenge(
        "triple-vlsm-lab",
        "Triple Department VLSM",
        "Three subnets from one block — full router-on-a-stick with three PCs.",
        "advanced",
        "172.16.0.0/22",
        {"Engineering": 100, "Finance": 50, "Guest": 25},
        [
            {
                "id": "hostname",
                "title": "Router Hostname",
                "description": "Set hostname to Challenge-R1",
                "points": 10,
                "check": "hostname",
                "expected": "Challenge-R1",
            },
            {
                "id": "subif_eng",
                "title": "Engineering Gateway",
                "description": "Sub-interface VLAN 10 with Engineering gateway IP",
                "points": 15,
                "check": "subinterface",
                "vlan": 10,
                "department": "Engineering",
            },
            {
                "id": "subif_fin",
                "title": "Finance Gateway",
                "description": "Sub-interface VLAN 20 with Finance gateway IP",
                "points": 15,
                "check": "subinterface",
                "vlan": 20,
                "department": "Finance",
            },
            {
                "id": "subif_guest",
                "title": "Guest Gateway",
                "description": "Sub-interface VLAN 30 with Guest gateway IP",
                "points": 15,
                "check": "subinterface",
                "vlan": 30,
                "department": "Guest",
            },
            {
                "id": "all_pcs",
                "title": "All PC Configurations",
                "description": "Configure all three PCs with correct static IPs and gateways",
                "points": 30,
                "check": "all_pcs",
            },
            {
                "id": "vlsm_plan",
                "title": "VLSM Plan Check",
                "description": "Submit correct prefix lengths for Engineering and Finance",
                "points": 15,
                "check": "vlsm_prefixes",
                "departments": ["Engineering", "Finance"],
            },
        ],
        icon="fa-layer-group",
        color="#dc2626",
    ),
    _build_challenge(
        "ccna-exam-prep",
        "CCNA Exam Prep — VLSM Sprint",
        "Fast-paced VLSM drill: four departments, one /23 block. Speed matters!",
        "expert",
        "192.168.0.0/23",
        {"Servers": 60, "Users": 40, "VoIP": 20, "Mgmt": 10},
        [
            {
                "id": "hostname",
                "title": "Router Hostname",
                "description": "Set hostname to CCNA-R1",
                "points": 5,
                "check": "hostname",
                "expected": "CCNA-R1",
            },
            {
                "id": "servers_gw",
                "title": "Servers Gateway",
                "description": "Configure Servers department gateway on router",
                "points": 20,
                "check": "subinterface",
                "vlan": 10,
                "department": "Servers",
            },
            {
                "id": "users_gw",
                "title": "Users Gateway",
                "description": "Configure Users department gateway",
                "points": 20,
                "check": "subinterface",
                "vlan": 20,
                "department": "Users",
            },
            {
                "id": "voip_gw",
                "title": "VoIP Gateway",
                "description": "Configure VoIP department gateway",
                "points": 20,
                "check": "subinterface",
                "vlan": 30,
                "department": "VoIP",
            },
            {
                "id": "mgmt_gw",
                "title": "Management Gateway",
                "description": "Configure Management department gateway",
                "points": 20,
                "check": "subinterface",
                "vlan": 40,
                "department": "Mgmt",
            },
            {
                "id": "vlsm_all",
                "title": "Complete VLSM Table",
                "description": "Answer all four subnet prefixes correctly",
                "points": 15,
                "check": "vlsm_all_prefixes",
            },
        ],
        icon="fa-graduation-cap",
        color="#ea580c",
    ),
]


def get_all_challenges() -> list[dict[str, Any]]:
    return [
        {
            "id": c["id"],
            "title": c["title"],
            "description": c["description"],
            "difficulty": c["difficulty"],
            "icon": c["icon"],
            "color": c["color"],
            "total_points": c["total_points"],
            "task_count": len(c["tasks"]),
            "base_network": c["base_network"],
            "departments": c["departments"],
        }
        for c in CHALLENGE_CATALOG
    ]


def get_challenge(challenge_id: str) -> dict[str, Any] | None:
    for c in CHALLENGE_CATALOG:
        if c["id"] == challenge_id:
            return copy.deepcopy(c)
    return None


def get_public_tasks(challenge: dict[str, Any]) -> list[dict[str, Any]]:
    """Tasks shown to user — hide expected answers for VLSM quiz tasks."""
    public = []
    for task in challenge["tasks"]:
        item = {
            "id": task["id"],
            "title": task["title"],
            "description": task["description"],
            "points": task["points"],
            "check": task["check"],
        }
        if task["check"] in ("vlsm_answer", "vlsm_prefixes", "vlsm_all_prefixes"):
            item["requires_form"] = True
        if task.get("department"):
            item["department"] = task["department"]
        if task.get("departments"):
            item["departments"] = task["departments"]
        public.append(item)
    return public


def get_expected_subnet(challenge: dict[str, Any], department: str) -> dict | None:
    for r in challenge["expected_results"]:
        if r["department"] == department:
            return r
    return None


def init_session_progress(session: dict, challenge_id: str) -> dict:
    progress = session.setdefault("challenge_progress", {})
    if challenge_id not in progress:
        progress[challenge_id] = {
            "tasks_done": {},
            "best_score": 0,
            "attempts": 0,
        }
    session["active_challenge"] = challenge_id
    return progress[challenge_id]


def add_points(session: dict, earned: int, task_results: list[dict], challenge_id: str) -> dict:
    session.setdefault("challenge_points", 0)
    session.setdefault("challenge_progress", {})

    progress = session["challenge_progress"].setdefault(
        challenge_id,
        {"tasks_done": {}, "best_score": 0, "attempts": 0},
    )
    progress["attempts"] += 1

    round_score = sum(t["earned"] for t in task_results)
    for t in task_results:
        if t["passed"]:
            prev = progress["tasks_done"].get(t["task_id"], 0)
            if t["earned"] > prev:
                delta = t["earned"] - prev
                session["challenge_points"] += delta
                progress["tasks_done"][t["task_id"]] = t["earned"]

    progress["best_score"] = max(progress["best_score"], round_score)
    progress["last_score"] = round_score
    progress["last_results"] = task_results

    return {
        "round_score": round_score,
        "total_points": session["challenge_points"],
        "best_score": progress["best_score"],
        "task_results": task_results,
    }


def get_leaderboard(session: dict) -> list[dict]:
    """Session-based leaderboard (single-user demo)."""
    points = session.get("challenge_points", 0)
    completed = len([
        cid for cid, p in session.get("challenge_progress", {}).items()
        if p.get("best_score", 0) > 0
    ])
    return [
        {
            "rank": 1,
            "name": "You",
            "points": points,
            "challenges": completed,
        }
    ]