"""
File-based global leaderboard — all usernames and scores on this server.
"""
from __future__ import annotations

import json
import time
import uuid
from pathlib import Path
from typing import Any

DATA_FILE = Path(__file__).resolve().parent / "data" / "global_leaderboard.json"
MAX_ENTRIES = 300


def _load() -> list[dict]:
    if not DATA_FILE.exists():
        return []
    try:
        data = json.loads(DATA_FILE.read_text(encoding="utf-8"))
        return list(data.get("entries", []))
    except (json.JSONDecodeError, OSError):
        return []


def _save(entries: list[dict]) -> None:
    DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
    DATA_FILE.write_text(
        json.dumps({"entries": entries[:MAX_ENTRIES]}, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def post_ccna_score(username: str, attempt: dict) -> dict:
    entry = {
        "id": str(uuid.uuid4())[:10],
        "type": "ccna",
        "username": username,
        "timestamp": attempt.get("timestamp") or int(time.time()),
        "mode": attempt.get("mode", "practice"),
        "score_pct": attempt.get("score_pct", 0),
        "grade": attempt.get("grade", "F"),
        "correct": attempt.get("correct", 0),
        "total": attempt.get("total", 0),
        "elapsed_sec": attempt.get("elapsed_sec", 0),
        "elapsed_display": attempt.get("elapsed_display"),
        "beat_the_clock": attempt.get("beat_the_clock", False),
    }
    entries = _load()
    entries.insert(0, entry)
    _save(entries)
    return entry


def post_pt_score(username: str, challenge: dict, grade_result: dict) -> dict:
    task_results = grade_result.get("task_results", [])
    passed = sum(1 for t in task_results if t.get("passed"))
    entry = {
        "id": str(uuid.uuid4())[:10],
        "type": "pt_challenge",
        "username": username,
        "timestamp": int(time.time()),
        "challenge_id": challenge.get("id"),
        "challenge_title": challenge.get("title"),
        "difficulty": challenge.get("difficulty"),
        "color": challenge.get("color", "#0061a4"),
        "round_score": grade_result.get("round_score", 0),
        "max_score": grade_result.get("max_score", challenge.get("total_points", 0)),
        "tasks_passed": passed,
        "tasks_total": grade_result.get("total_tasks", len(task_results)),
        "perfect": grade_result.get("round_score", 0) >= grade_result.get("max_score", 1),
    }
    entries = _load()
    entries.insert(0, entry)
    _save(entries)
    return entry


def _ccna_rank_key(e: dict) -> tuple:
    return (-e.get("score_pct", 0), e.get("elapsed_sec", 999999))


def _pt_rank_key(e: dict) -> tuple:
    return (-e.get("round_score", 0), -e.get("tasks_passed", 0))


def get_global_ccna(mode: str | None = None, limit: int = 30) -> list[dict]:
    entries = [e for e in _load() if e.get("type") == "ccna"]
    if mode:
        entries = [e for e in entries if e.get("mode") == mode]
    ranked = sorted(entries, key=_ccna_rank_key)
    return [{**e, "rank": i} for i, e in enumerate(ranked[:limit], start=1)]


def get_global_pt(limit: int = 30) -> list[dict]:
    entries = [e for e in _load() if e.get("type") == "pt_challenge"]
    ranked = sorted(entries, key=_pt_rank_key)
    return [{**e, "rank": i} for i, e in enumerate(ranked[:limit], start=1)]


def get_all_players_summary() -> list[dict]:
    """Best CCNA + best PT per username."""
    entries = _load()
    by_user: dict[str, dict] = {}
    for e in entries:
        user = e.get("username", "Guest")
        slot = by_user.setdefault(user, {"username": user, "ccna_best": None, "pt_best": None})
        if e.get("type") == "ccna":
            cur = slot["ccna_best"]
            if not cur or _ccna_rank_key(e) < _ccna_rank_key(cur):
                slot["ccna_best"] = e
        elif e.get("type") == "pt_challenge":
            cur = slot["pt_best"]
            if not cur or _pt_rank_key(e) < _pt_rank_key(cur):
                slot["pt_best"] = e
    return sorted(by_user.values(), key=lambda x: x["username"].lower())