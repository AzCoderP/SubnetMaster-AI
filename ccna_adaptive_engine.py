"""
Adaptive CCNA engine — difficulty scaling, semantic dedup, question variants.
Correct → harder | Wrong → easier + re-teach
"""
from __future__ import annotations

import hashlib
import json
import random
import re
import time
from pathlib import Path
from typing import Any

from ccna_ai_tutor import build_explanation, generate_question_variant
from ccna_curriculum import get_reteach_snippet
from ccna_quiz_engine import (
    TOPIC_LABELS,
    load_question_bank,
    _public_question as _public_question_full,
    get_shuffled_correct_answer,
    shuffle_options,
    _shuffle_seed,
)
from ccna_leaderboard import attempt_from_adaptive, analyze_attempts, record_attempt
from global_leaderboard import post_ccna_score
from user_profile import get_username
from session_utils import save_session_key

FULL_BANK = Path(__file__).resolve().parent / "data" / "ccna_full_bank.json"
DIFFICULTY_LEVELS = {1: "easy", 2: "easy", 3: "medium", 4: "hard", 5: "hard"}


def concept_fingerprint(text: str) -> str:
    """Normalize meaning — strip IPs, numbers, exhibit refs."""
    t = (text or "").lower()
    t = re.sub(r"\d+\.\d+\.\d+\.\d+(?:/\d+)?", "<NET>", t)
    t = re.sub(r"/\d+", "/<P>", t)
    t = re.sub(r"\b\d+\b", "<N>", t)
    t = re.sub(r"refer to the exhibit\.?", "", t)
    t = re.sub(r"choose two\.?", "", t)
    t = re.sub(r"[^\w\s]", " ", t)
    t = re.sub(r"\s+", " ", t).strip()
    return hashlib.md5(t[:180].encode()).hexdigest()[:16]


def assign_difficulty(q: dict) -> int:
    text = q.get("question", "")
    score = 2
    if re.search(r"\d+\.\d+\.\d+\.\d+", text):
        score += 1
    if "choose two" in text.lower() or "choose three" in text.lower():
        score += 1
    if "refer to" in text.lower():
        score += 1
    if len(text) > 120:
        score += 1
    return min(5, max(1, score))


def load_full_bank() -> list[dict]:
    bank = load_question_bank()
    questions = list(bank.get("questions", []))
    if FULL_BANK.exists():
        with open(FULL_BANK, encoding="utf-8") as f:
            extra = json.load(f).get("questions", [])
            seen_ids = {q.get("id") for q in questions}
            for q in extra:
                if q.get("id") not in seen_ids:
                    questions.append(q)
    for q in questions:
        q.setdefault("fingerprint", concept_fingerprint(q.get("question", "")))
        q.setdefault("difficulty", assign_difficulty(q))
    return questions


def init_adaptive_session(session: dict, topic: str | None = None, reset: bool = False) -> dict:
    if reset or "ccna_adaptive" not in session:
        state = {
            "level": 3,
            "topic": topic,
            "seen_fingerprints": [],
            "seen_ids": [],
            "streak": 0,
            "total_answered": 0,
            "total_correct": 0,
            "current_question": None,
            "history": [],
            "awaiting_next": False,
            "started_at": int(time.time()),
            "shuffle_seed": random.randint(1, 2_000_000_000),
            "elapsed_sec": 0,
        }
        save_session_key(session, "ccna_adaptive", state)
        return state
    state = session["ccna_adaptive"]
    if topic is not None:
        state["topic"] = topic
    if not state.get("started_at"):
        state["started_at"] = int(time.time())
    save_session_key(session, "ccna_adaptive", state)
    return state


def _format_public_question(q: dict, session: dict | None = None) -> dict:
    if q.get("quiz_id") or (q.get("options") and q.get("question")):
        try:
            pub = _public_question_full(q, session, context="ccna_adaptive")
            pub["difficulty"] = q.get("difficulty", 3)
            pub["difficulty_label"] = DIFFICULTY_LEVELS.get(q.get("difficulty", 3), "medium")
            return pub
        except Exception:
            pass

    options = dict(q["options"])
    if session is not None:
        key = q.get("quiz_id") or q.get("id")
        options, _ = shuffle_options(q, _shuffle_seed(session, key, "ccna_adaptive"))

    pub = {
        "quiz_id": q.get("quiz_id") or q.get("id"),
        "id": q.get("id"),
        "question": q["question"],
        "options": options,
        "topic": q.get("topic", "general"),
        "topic_label": TOPIC_LABELS.get(q.get("topic", "general"), "General"),
        "difficulty": q.get("difficulty", 3),
        "difficulty_label": DIFFICULTY_LEVELS.get(q.get("difficulty", 3), "medium"),
    }
    if q.get("image"):
        pub["image"] = q["image"]
        pub["has_exhibit"] = True
    return pub


def get_current_adaptive_question(session: dict) -> dict | None:
    """Return active question without picking a new one."""
    state = session.get("ccna_adaptive", {})
    q = state.get("current_question")
    if q:
        return _format_public_question(q, session)
    return None


def _pick_question(session: dict, direction: str = "same") -> dict | None:
    state = session.get("ccna_adaptive", {})
    pool = load_full_bank()

    topic = state.get("topic")
    if topic:
        pool = [q for q in pool if q.get("topic") == topic]

    level = state.get("level", 3)
    if direction == "harder":
        level = min(5, level + 1)
    elif direction == "easier":
        level = max(1, level - 1)

    seen_fp = set(state.get("seen_fingerprints", []))
    seen_ids = set(state.get("seen_ids", []))

    # Prefer questions near current difficulty, unseen fingerprint
    candidates = [
        q for q in pool
        if q.get("fingerprint") not in seen_fp
        and q.get("id") not in seen_ids
        and abs(q.get("difficulty", 3) - level) <= 1
    ]
    if not candidates:
        candidates = [q for q in pool if q.get("fingerprint") not in seen_fp]
    if not candidates:
        # Generate variant from random seen question
        base = random.choice(pool) if pool else None
        if base:
            variant = generate_question_variant(base)
            if variant:
                variant["id"] = f"v_{base.get('id')}_{random.randint(1000, 9999)}"
                variant["fingerprint"] = concept_fingerprint(variant["question"])
                variant["difficulty"] = base.get("difficulty", 3)
                if variant["fingerprint"] not in seen_fp:
                    return variant
        candidates = [q for q in pool if q.get("id") not in seen_ids]
    if not candidates:
        return None

    return random.choice(candidates)


def get_next_adaptive_question(session: dict, direction: str = "same") -> dict | None:
    init_adaptive_session(session)
    q = _pick_question(session, direction)
    if not q:
        return None

    q = dict(q)
    q["quiz_id"] = q.get("quiz_id") or q.get("id")
    state = session["ccna_adaptive"]
    state["current_question"] = q
    state["awaiting_next"] = False
    save_session_key(session, "ccna_adaptive", state)
    return _format_public_question(q, session)


def submit_adaptive_answer(session: dict, answer: str) -> dict[str, Any]:
    state = session.get("ccna_adaptive")
    if not state or not state.get("current_question"):
        return {"success": False, "error": "No active question."}

    q = state["current_question"]
    answer = (answer or "").strip().upper()
    correct_letter = get_shuffled_correct_answer(
        session, q, q.get("quiz_id") or q.get("id"), context="ccna_adaptive"
    )
    correct = answer == correct_letter

    state["total_answered"] = state.get("total_answered", 0) + 1
    fp = q.get("fingerprint") or concept_fingerprint(q.get("question", ""))
    if fp not in state.setdefault("seen_fingerprints", []):
        state["seen_fingerprints"].append(fp)
    qid = q.get("id")
    if qid and qid not in state.setdefault("seen_ids", []):
        state["seen_ids"].append(qid)

    explanation = build_explanation(q, use_ai=True)
    reteach = None
    next_direction = "same"

    if correct:
        state["total_correct"] = state.get("total_correct", 0) + 1
        state["streak"] = state.get("streak", 0) + 1
        state["level"] = min(5, state.get("level", 3) + 1)
        next_direction = "harder"
    else:
        state["streak"] = 0
        state["level"] = max(1, state.get("level", 3) - 1)
        next_direction = "easier"
        reteach = get_reteach_snippet(q.get("topic", "general"))

    state.setdefault("history", []).insert(0, {
        "question": q.get("question", "")[:80],
        "correct": correct,
        "answer": answer,
        "level": state["level"],
    })
    state["history"] = state["history"][:20]
    state["last_result"] = {
        "correct": correct,
        "next_direction": next_direction,
    }
    state["awaiting_next"] = True
    save_session_key(session, "ccna_adaptive", state)

    return {
        "success": True,
        "correct": correct,
        "your_answer": answer,
        "correct_answer": correct_letter,
        "explanation": explanation,
        "reteach": reteach,
        "level": state["level"],
        "streak": state["streak"],
        "next_direction": next_direction,
        "score_pct": round(state["total_correct"] / state["total_answered"] * 100)
        if state["total_answered"] else 0,
    }


def _format_duration(seconds: int) -> str:
    seconds = max(0, int(seconds))
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f"{h}:{m:02d}:{s:02d}"
    return f"{m:02d}:{s:02d}"


def get_adaptive_timer(session: dict) -> dict:
    state = session.get("ccna_adaptive", {})
    started = state.get("started_at")
    elapsed = (int(time.time()) - started) if started else 0
    return {
        "timer_type": "stopwatch",
        "started_at": started,
        "elapsed_sec": elapsed,
        "formatted_elapsed": _format_duration(elapsed),
    }


def finish_adaptive_session(session: dict) -> dict[str, Any]:
    state = session.get("ccna_adaptive", {})
    attempt = attempt_from_adaptive(state)
    if not attempt:
        return {"success": False, "error": "Answer at least one question before ending."}

    state["elapsed_sec"] = attempt["elapsed_sec"]
    username = get_username(session)
    attempt["username"] = username
    record_attempt(session, attempt, username=username)
    post_ccna_score(username, attempt)
    analysis = analyze_attempts(session)

    save_session_key(session, "ccna_adaptive", {
        "level": 3,
        "topic": state.get("topic"),
        "seen_fingerprints": [],
        "seen_ids": [],
        "streak": 0,
        "total_answered": 0,
        "total_correct": 0,
        "current_question": None,
        "history": [],
        "awaiting_next": False,
        "started_at": int(time.time()),
        "elapsed_sec": 0,
    })

    return {
        "success": True,
        "attempt": attempt,
        "analysis": analysis.get("vs_last"),
        "redirect": "/ccna/leaderboard",
    }


def get_adaptive_stats(session: dict) -> dict:
    state = session.get("ccna_adaptive", {})
    total = state.get("total_answered", 0)
    correct = state.get("total_correct", 0)
    timer = get_adaptive_timer(session)
    return {
        "level": state.get("level", 3),
        "level_label": DIFFICULTY_LEVELS.get(state.get("level", 3), "medium"),
        "streak": state.get("streak", 0),
        "answered": total,
        "correct": correct,
        "accuracy": round(correct / total * 100) if total else 0,
        "unique_questions": len(state.get("seen_fingerprints", [])),
        **timer,
    }