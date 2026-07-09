"""Network design health scoring for SubnetMaster AI."""
from __future__ import annotations

import ipaddress
from typing import Any


def _grade(score: float) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _has_overlaps(results: list[dict]) -> bool:
    nets = []
    for r in results:
        prefix = r.get("prefix", "")
        if isinstance(prefix, int):
            cidr = f"{r['network_id']}/{prefix}"
        else:
            cidr = f"{r['network_id']}{prefix if str(prefix).startswith('/') else '/' + str(prefix)}"
        try:
            nets.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            continue

    for i, a in enumerate(nets):
        for b in nets[i + 1:]:
            if a.overlaps(b):
                return True
    return False


def compute_health_score(results: list[dict], base_network: str, summary: dict) -> dict[str, Any]:
    if not results:
        return {
            "score": 0,
            "grade": "N/A",
            "breakdown": {},
            "tips": ["Calculate a subnet plan first."],
            "status": "unknown",
        }

    total_waste = sum(r.get("wasted_ips", 0) for r in results)
    total_usable = max(sum(r.get("usable", 0) for r in results), 1)
    waste_pct = round((total_waste / total_usable) * 100, 1)

    if waste_pct <= 10:
        efficiency = 100
    elif waste_pct <= 25:
        efficiency = 85
    elif waste_pct <= 40:
        efficiency = 65
    else:
        efficiency = max(20, 100 - int(waste_pct * 1.5))

    util = summary.get("used_percent", 0)
    if 35 <= util <= 80:
        utilization = 100
    elif util < 35:
        utilization = 75 + int(util * 0.5)
    else:
        utilization = max(30, 100 - int((util - 80) * 2.5))

    isolation = 0 if _has_overlaps(results) else 100

    prefix_scores = []
    for r in results:
        required = r.get("required", 1)
        usable = max(r.get("usable", 1), 1)
        ratio = usable / required
        if 1.0 <= ratio <= 1.5:
            prefix_scores.append(100)
        elif ratio <= 2.0:
            prefix_scores.append(80)
        else:
            prefix_scores.append(55)
    sizing = round(sum(prefix_scores) / len(prefix_scores))

    score = round(
        efficiency * 0.35
        + utilization * 0.25
        + isolation * 0.25
        + sizing * 0.15
    )

    tips: list[str] = []
    if waste_pct > 25:
        tips.append(f"High IP waste ({waste_pct}%). Consider tighter prefix sizing.")
    if util > 85:
        tips.append(f"Base network is {util}% full — leave room for future growth.")
    if util < 25:
        tips.append("Low utilization — you may be able to use a smaller base network.")
    if isolation == 0:
        tips.append("Subnet overlap detected — fix addressing before deployment.")
    if not tips:
        tips.append("Solid design. Ready for config generation and Packet Tracer testing.")

    if score >= 85:
        status = "excellent"
    elif score >= 70:
        status = "good"
    elif score >= 55:
        status = "fair"
    else:
        status = "poor"

    return {
        "score": score,
        "grade": _grade(score),
        "status": status,
        "breakdown": {
            "efficiency": efficiency,
            "utilization": utilization,
            "isolation": isolation,
            "sizing": sizing,
            "waste_pct": waste_pct,
            "used_pct": util,
        },
        "tips": tips,
    }