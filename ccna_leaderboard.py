"""
CCNA attempt leaderboard — ranked by score (desc) then time (asc).
Per-attempt analysis compares each try vs the previous one.
"""
from __future__ import annotations

import time
import uuid
from typing import Any

from session_utils import save_session_key

MAX_ATTEMPTS = 50


def _format_duration(seconds: int | None) -> str:
    if seconds is None:
        return "—"
    seconds = max(0, int(seconds))
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f"{h}:{m:02d}:{s:02d}"
    return f"{m:02d}:{s:02d}"


def _rank_key(attempt: dict) -> tuple:
    return (-attempt.get("score_pct", 0), attempt.get("elapsed_sec", 999999))


def _compare_attempts(current: dict, previous: dict | None) -> dict[str, Any]:
    if not previous:
        return {
            "score_delta": 0,
            "time_delta_sec": 0,
            "time_delta_display": "—",
            "score_better": None,
            "time_better": None,
            "overall_better": None,
            "verdict": "first",
            "verdict_label": "First attempt",
        }

    score_delta = current.get("score_pct", 0) - previous.get("score_pct", 0)
    time_delta = current.get("elapsed_sec", 0) - previous.get("elapsed_sec", 0)

    score_better = score_delta > 0
    score_worse = score_delta < 0
    time_better = time_delta < 0
    time_worse = time_delta > 0

    if score_better or (score_delta == 0 and time_better):
        verdict = "better"
        verdict_label = "Better than last try"
    elif score_worse or (score_delta == 0 and time_worse):
        verdict = "worse"
        verdict_label = "Worse than last try"
    else:
        verdict = "same"
        verdict_label = "Same as last try"

    time_sign = "+" if time_delta > 0 else ""
    return {
        "score_delta": score_delta,
        "time_delta_sec": time_delta,
        "time_delta_display": f"{time_sign}{_format_duration(abs(time_delta))}",
        "score_better": score_better,
        "time_better": time_better,
        "overall_better": verdict == "better",
        "verdict": verdict,
        "verdict_label": verdict_label,
    }


def attempt_from_quiz_summary(summary: dict) -> dict[str, Any]:
    return {
        "id": str(uuid.uuid4())[:8],
        "timestamp": int(time.time()),
        "mode": summary.get("mode", "practice"),
        "topic": summary.get("topic"),
        "correct": summary.get("correct", 0),
        "total": summary.get("total", 0),
        "score_pct": summary.get("score_pct", 0),
        "grade": summary.get("grade", "F"),
        "elapsed_sec": summary.get("elapsed_sec", 0),
        "elapsed_display": summary.get("elapsed_display") or _format_duration(summary.get("elapsed_sec")),
        "time_limit_sec": summary.get("time_limit_sec"),
        "time_limit_display": summary.get("time_limit_display"),
        "beat_the_clock": summary.get("beat_the_clock", False),
    }


def attempt_from_adaptive(state: dict) -> dict[str, Any] | None:
    total = state.get("total_answered", 0)
    if total < 1:
        return None

    correct = state.get("total_correct", 0)
    started = state.get("started_at")
    elapsed = (int(time.time()) - started) if started else state.get("elapsed_sec", 0)
    score_pct = round(correct / total * 100) if total else 0
    grade = "A" if score_pct >= 90 else "B" if score_pct >= 80 else "C" if score_pct >= 70 else "D" if score_pct >= 60 else "F"

    return {
        "id": str(uuid.uuid4())[:8],
        "timestamp": int(time.time()),
        "mode": "adaptive",
        "topic": state.get("topic"),
        "correct": correct,
        "total": total,
        "score_pct": score_pct,
        "grade": grade,
        "elapsed_sec": elapsed,
        "elapsed_display": _format_duration(elapsed),
        "time_limit_sec": None,
        "time_limit_display": None,
        "beat_the_clock": False,
        "level": state.get("level", 3),
        "unique_questions": len(state.get("seen_fingerprints", [])),
    }


def record_attempt(session: dict, attempt: dict, username: str = "") -> dict:
    if username:
        attempt["username"] = username
    attempts = list(session.get("ccna_all_attempts", []))
    attempts.insert(0, attempt)
    save_session_key(session, "ccna_all_attempts", attempts[:MAX_ATTEMPTS])
    return attempt


def get_all_attempts(session: dict) -> list[dict]:
    return list(session.get("ccna_all_attempts", []))


def get_leaderboard(session: dict, mode: str | None = None, limit: int = 20) -> list[dict]:
    attempts = get_all_attempts(session)
    if mode:
        attempts = [a for a in attempts if a.get("mode") == mode]

    ranked = sorted(attempts, key=_rank_key)
    board = []
    for i, att in enumerate(ranked[:limit], start=1):
        board.append({**att, "rank": i})
    return board


def analyze_attempts(session: dict) -> dict[str, Any]:
    attempts = get_all_attempts(session)
    if not attempts:
        return {
            "total_attempts": 0,
            "best_attempt": None,
            "latest_attempt": None,
            "vs_last": None,
            "attempts": [],
            "trend": "none",
            "avg_score": 0,
            "avg_elapsed_sec": 0,
            "avg_elapsed_display": "—",
        }

    chronological = list(reversed(attempts))
    analyzed = []
    for i, att in enumerate(chronological):
        prev = chronological[i - 1] if i > 0 else None
        analyzed.append({**att, "vs_previous": _compare_attempts(att, prev)})

    analyzed.reverse()

    latest = attempts[0]
    previous = attempts[1] if len(attempts) > 1 else None
    vs_last = _compare_attempts(latest, previous)

    ranked = sorted(attempts, key=_rank_key)
    best = ranked[0] if ranked else None

    recent = analyzed[:5]
    better_count = sum(1 for a in recent if a.get("vs_previous", {}).get("verdict") == "better")
    worse_count = sum(1 for a in recent if a.get("vs_previous", {}).get("verdict") == "worse")
    if better_count > worse_count:
        trend = "improving"
    elif worse_count > better_count:
        trend = "declining"
    else:
        trend = "stable"

    avg_score = round(sum(a.get("score_pct", 0) for a in attempts) / len(attempts))
    avg_elapsed = round(sum(a.get("elapsed_sec", 0) for a in attempts) / len(attempts))

    return {
        "total_attempts": len(attempts),
        "best_attempt": best,
        "latest_attempt": latest,
        "vs_last": vs_last,
        "attempts": analyzed,
        "trend": trend,
        "avg_score": avg_score,
        "avg_elapsed_sec": avg_elapsed,
        "avg_elapsed_display": _format_duration(avg_elapsed),
    }