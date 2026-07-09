"""
HR Portal & Verified Engineer Engine for SubnetMaster AI

Monetization feature:
- Users can mark themselves as "Open to Work" (İş axtarıram).
- HR / Companies can browse verified candidates.
- "Verified Engineer" badge based on real performance data.
- Shows practical stats that CVs can't fake: test accuracy, lab completion speed, etc.

Data sources used:
- global_leaderboard (CCNA scores + PT challenges)
- interview results (from session or future global)
- Portfolio / designs (simulated from existing data)
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Dict, List

from global_leaderboard import get_global_ccna, get_global_pt, _load as _load_global

DATA_FILE = Path(__file__).resolve().parent / "data" / "open_candidates.json"


def _load_candidates() -> dict:
    if not DATA_FILE.exists():
        return {}
    try:
        return json.loads(DATA_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _save_candidates(data: dict) -> None:
    DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
    DATA_FILE.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def set_open_to_work(username: str, open_to_work: bool = True) -> dict:
    """User enables/disables 'I'm looking for a job'."""
    candidates = _load_candidates()
    clean_name = username.strip()
    if clean_name not in candidates:
        candidates[clean_name] = {"open_to_work": False, "updated": int(time.time())}

    candidates[clean_name]["open_to_work"] = bool(open_to_work)
    candidates[clean_name]["updated"] = int(time.time())
    _save_candidates(candidates)
    return candidates[clean_name]


def get_open_candidates(limit: int = 50) -> list[dict]:
    """Return list of users who have enabled 'open to work' with verified stats."""
    candidates = _load_candidates()
    open_users = [
        name for name, data in candidates.items()
        if data.get("open_to_work")
    ]

    results = []
    for username in open_users[:limit]:
        stats = get_verified_candidate_stats(username)
        if stats:
            results.append(stats)

    # Sort by verified score desc
    results.sort(key=lambda x: x.get("verified_score", 0), reverse=True)
    return results


def get_verified_candidate_stats(username: str) -> dict | None:
    """
    Build rich verified stats for a candidate.
    Pulls real performance data from leaderboards.
    """
    # CCNA performance
    ccna_entries = [e for e in _load_global() if e.get("type") == "ccna" and e.get("username") == username]
    best_ccna = max((e.get("score_pct", 0) for e in ccna_entries), default=0)
    ccna_attempts = len(ccna_entries)
    avg_time = (
        sum(e.get("elapsed_sec", 0) for e in ccna_entries) / max(1, ccna_attempts)
        if ccna_attempts else None
    )

    # PT Challenges
    pt_entries = [e for e in _load_global() if e.get("type") == "pt_challenge" and e.get("username") == username]
    pt_completed = len(pt_entries)
    pt_avg_score = sum(e.get("round_score", 0) for e in pt_entries) / max(1, pt_completed) if pt_completed else 0
    pt_perfect = sum(1 for e in pt_entries if e.get("perfect"))

    # Interview (pull from any stored data - for demo we simulate if not present)
    # In real implementation this would come from a global interview store.
    interview_score = 0  # placeholder - in future pull from persistent store

    # Simple verified score calculation
    verified_score = calculate_verified_score(
        ccna_best=best_ccna,
        ccna_attempts=ccna_attempts,
        pt_completed=pt_completed,
        pt_avg=pt_avg_score,
        pt_perfect=pt_perfect,
        interview_score=interview_score,
    )

    is_verified = verified_score >= 65

    candidates = _load_candidates()
    profile = candidates.get(username, {})

    return {
        "username": username,
        "open_to_work": profile.get("open_to_work", False),
        "verified": is_verified,
        "verified_score": round(verified_score),
        "verified_badge": "Verified Engineer" if is_verified else None,
        "stats": {
            "ccna_best_pct": round(best_ccna),
            "ccna_attempts": ccna_attempts,
            "avg_ccna_time_sec": int(avg_time) if avg_time else None,
            "pt_challenges_completed": pt_completed,
            "pt_avg_score": round(pt_avg_score),
            "pt_perfect_runs": pt_perfect,
            "interview_best": interview_score or "N/A",
        },
        "last_updated": profile.get("updated"),
        "summary": _generate_summary(username, best_ccna, pt_completed, verified_score),
    }


def calculate_verified_score(
    ccna_best: float,
    ccna_attempts: int,
    pt_completed: int,
    pt_avg: float,
    pt_perfect: int,
    interview_score: float,
) -> float:
    """Compute a trust/verification score (0-100)."""
    score = 0.0

    # CCNA weight (40%)
    if ccna_best >= 80:
        score += 40
    elif ccna_best >= 70:
        score += 30
    elif ccna_best >= 60:
        score += 20
    elif ccna_best > 0:
        score += 10

    # Practice volume (10%)
    if ccna_attempts >= 5:
        score += 10
    elif ccna_attempts >= 2:
        score += 5

    # Packet Tracer practical (35%)
    if pt_completed >= 5:
        score += 25
    elif pt_completed >= 3:
        score += 18
    elif pt_completed >= 1:
        score += 10

    if pt_perfect >= 2:
        score += 10
    elif pt_perfect == 1:
        score += 5

    # Interview (15%)
    if interview_score >= 80:
        score += 15
    elif interview_score >= 60:
        score += 10
    elif interview_score > 0:
        score += 5

    return min(100.0, max(0.0, score))


def _generate_summary(username: str, ccna: float, pt: int, verified: float) -> str:
    parts = []
    if ccna >= 80:
        parts.append("strong CCNA performer")
    if pt >= 4:
        parts.append("experienced with Packet Tracer labs")
    if verified >= 80:
        parts.append("highly verified practical engineer")

    base = f"{username} is a "
    if parts:
        return base + ", ".join(parts) + "."
    return base + "practicing network engineer."


def get_candidate_full_report(username: str) -> dict:
    """More detailed view for HRs (can be expanded)."""
    base = get_verified_candidate_stats(username) or {"username": username}
    # In future we can attach full history of attempts, designs, etc.
    base["recent_activity"] = "Active in last 7 days"  # placeholder
    base["recommended_for"] = ["Junior Network Engineer", "CCNA-level roles", "Lab-heavy positions"]
    return base


# Demo seeding helper (for development)
def seed_demo_candidates():
    """Seed a few example users as open to work (for demo purposes)."""
    demos = ["Ali", "Cavid", "Rembo", "NetworkNinja", "SubnetMaster"]
    candidates = _load_candidates()
    for name in demos:
        if name not in candidates:
            candidates[name] = {"open_to_work": True, "updated": int(time.time())}
    _save_candidates(candidates)
    return list(candidates.keys())
