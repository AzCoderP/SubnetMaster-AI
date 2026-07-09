"""
CCNA 200-301 quiz engine — loads questions from data/ccna_questions.json
"""
from __future__ import annotations

import json
import random
import time
from pathlib import Path
from typing import Any

EXAM_TIME_LIMIT_SEC = 40 * 60  # 40 min for 20-question exam (~2 min/question)

from ccna_ai_tutor import build_explanation
from ccna_leaderboard import attempt_from_quiz_summary, record_attempt
from global_leaderboard import post_ccna_score
from share_engine import share_from_ccna_summary
from session_utils import save_session_key
from user_profile import get_username

DATA_FILE = Path(__file__).resolve().parent / "data" / "ccna_questions.json"

TOPIC_LABELS = {
    "subnetting": "Subnetting & VLSM",
    "routing": "Routing",
    "switching": "Switching & VLANs",
    "ipv6": "IPv6",
    "wireless": "Wireless",
    "security": "Security & ACLs",
    "tcp_ip": "TCP/IP & Services",
    "wan": "WAN & NAT",
    "general": "General CCNA",
}


def load_question_bank() -> dict[str, Any]:
    if not DATA_FILE.exists():
        return {
            "title": "CCNA 200-301 Exam Prep",
            "exam_code": "200-301",
            "question_count": 0,
            "questions": [],
            "topics": [],
        }
    with open(DATA_FILE, encoding="utf-8") as f:
        return json.load(f)


def get_stats() -> dict[str, Any]:
    bank = load_question_bank()
    topics = {}
    for q in bank.get("questions", []):
        t = q.get("topic", "general")
        topics[t] = topics.get(t, 0) + 1
    return {
        "total_questions": bank.get("question_count", 0),
        "total_available": bank.get("total_available", 0),
        "exam_code": bank.get("exam_code", "200-301"),
        "topics": [
            {"id": k, "label": TOPIC_LABELS.get(k, k), "count": v}
            for k, v in sorted(topics.items())
        ],
    }


def get_questions_by_topic(topic: str | None = None) -> list[dict]:
    bank = load_question_bank()
    qs = bank.get("questions", [])
    if topic:
        qs = [q for q in qs if q.get("topic") == topic]
    return [_public_question(q) for q in qs]


def _shuffle_seed(session: dict, question_key: int, context: str = "ccna_quiz") -> int:
    container = session.get(context, {})
    base = container.get("shuffle_seed") or container.get("started_at") or 0
    return int((base * 100003) ^ (question_key * 1009)) & 0xFFFFFFFF


def shuffle_options(q: dict, seed: int) -> tuple[dict[str, str], str]:
    """Randomize A–D order; return new options and the new correct letter."""
    rng = random.Random(seed)
    items = [(letter, q["options"][letter]) for letter in "ABCD"]
    rng.shuffle(items)
    new_options = {letter: items[i][1] for i, letter in enumerate("ABCD")}
    correct_text = q["options"][q["answer"]]
    new_answer = next(letter for letter in "ABCD" if new_options[letter] == correct_text)
    return new_options, new_answer


def get_shuffled_correct_answer(
    session: dict,
    q: dict,
    question_key: int | None = None,
    context: str = "ccna_quiz",
) -> str:
    key = question_key if question_key is not None else q.get("quiz_id") or q.get("id")
    _, correct = shuffle_options(q, _shuffle_seed(session, key, context))
    return correct


def _public_question(q: dict, session: dict | None = None, context: str = "ccna_quiz") -> dict:
    options = dict(q["options"])
    if session is not None:
        key = q.get("quiz_id") or q.get("id")
        options, _ = shuffle_options(q, _shuffle_seed(session, key, context))

    pub = {
        "quiz_id": q["quiz_id"],
        "id": q["id"],
        "question": q["question"],
        "options": options,
        "topic": q.get("topic", "general"),
        "topic_label": TOPIC_LABELS.get(q.get("topic", "general"), "General"),
    }
    if q.get("image"):
        pub["image"] = q["image"]
        pub["has_exhibit"] = True
    return pub


def _find_question(quiz_id: int) -> dict | None:
    bank = load_question_bank()
    for q in bank.get("questions", []):
        if q.get("quiz_id") == quiz_id:
            return q
    return None


def start_quiz_session(
    session: dict,
    mode: str = "practice",
    topic: str | None = None,
    count: int = 20,
) -> dict[str, Any]:
    bank = load_question_bank()
    pool = bank.get("questions", [])
    if topic:
        pool = [q for q in pool if q.get("topic") == topic]

    if mode == "exam":
        count = min(20, len(pool))
    elif mode == "practice":
        count = len(pool)
    else:
        count = min(count, len(pool))

    ids = [q.get("quiz_id") or q.get("id") for q in pool if q.get("quiz_id") or q.get("id")]
    if mode == "exam":
        random.shuffle(ids)
        ids = ids[:count]
    else:
        ids = ids[:count]

    now = int(time.time())
    quiz = {
        "mode": mode,
        "topic": topic,
        "question_ids": ids,
        "current": 0,
        "answers": {},
        "finished": False,
        "started": True,
        "started_at": now,
        "shuffle_seed": random.randint(1, 2_000_000_000),
        "time_limit_sec": EXAM_TIME_LIMIT_SEC if mode == "exam" else None,
        "finished_at": None,
        "elapsed_sec": 0,
    }
    save_session_key(session, "ccna_quiz", quiz)
    return quiz


def get_quiz_timer_info(session: dict) -> dict:
    quiz = session.get("ccna_quiz", {})
    started_at = quiz.get("started_at")
    limit = quiz.get("time_limit_sec")
    now = int(time.time())
    elapsed = (now - started_at) if started_at else 0
    remaining = max(0, limit - elapsed) if limit else None
    return {
        "mode": quiz.get("mode", "practice"),
        "timer_type": "countdown" if limit else "stopwatch",
        "started_at": started_at,
        "time_limit_sec": limit,
        "elapsed_sec": elapsed,
        "remaining_sec": remaining,
        "formatted_elapsed": _format_duration(elapsed),
        "formatted_remaining": _format_duration(remaining) if remaining is not None else None,
    }


def _format_duration(seconds: int | None) -> str:
    if seconds is None:
        return "—"
    seconds = max(0, int(seconds))
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f"{h}:{m:02d}:{s:02d}"
    return f"{m:02d}:{s:02d}"


def record_quiz_finish_time(session: dict) -> int:
    quiz = session.get("ccna_quiz", {})
    started_at = quiz.get("started_at")
    now = int(time.time())
    elapsed = (now - started_at) if started_at else 0
    quiz["finished_at"] = now
    quiz["elapsed_sec"] = elapsed
    save_session_key(session, "ccna_quiz", quiz)
    return elapsed


def get_current_question(session: dict) -> dict | None:
    quiz = session.get("ccna_quiz")
    if not quiz or quiz.get("finished"):
        return None
    idx = quiz.get("current", 0)
    ids = quiz.get("question_ids", [])
    if idx >= len(ids):
        return None
    q = _find_question(ids[idx])
    return _public_question(q, session) if q else None


def submit_answer(session: dict, quiz_id: int, answer: str) -> dict[str, Any]:
    quiz = session.get("ccna_quiz")
    if not quiz:
        return {"success": False, "error": "No active quiz."}

    q = _find_question(quiz_id)
    if not q:
        return {"success": False, "error": "Question not found."}

    answer = (answer or "").strip().upper()
    correct_letter = get_shuffled_correct_answer(session, q, quiz_id)
    correct = answer == correct_letter
    quiz["answers"][str(quiz_id)] = answer
    save_session_key(session, "ccna_quiz", quiz)

    rich = build_explanation(q, use_ai=False)
    return {
        "success": True,
        "correct": correct,
        "correct_answer": correct_letter,
        "explanation": rich,
        "explanation_text": q.get("explanation", ""),
        "your_answer": answer,
    }


def next_question(session: dict) -> dict[str, Any]:
    quiz = session.get("ccna_quiz")
    if not quiz:
        return {"success": False, "error": "No active quiz."}

    quiz["current"] = quiz.get("current", 0) + 1
    if quiz["current"] >= len(quiz["question_ids"]):
        quiz["finished"] = True
        save_session_key(session, "ccna_quiz", quiz)
        return {"success": True, "finished": True, "results": finish_quiz(session)}

    save_session_key(session, "ccna_quiz", quiz)

    return {
        "success": True,
        "finished": False,
        "question": get_current_question(session),
        "progress": {
            "current": quiz["current"] + 1,
            "total": len(quiz["question_ids"]),
        },
    }


def finish_quiz(session: dict) -> dict[str, Any]:
    quiz = session.get("ccna_quiz")
    if not quiz:
        return {"success": False, "error": "No active quiz."}

    quiz["finished"] = True
    results = []
    correct_count = 0
    by_topic: dict[str, dict] = {}

    for qid in quiz["question_ids"]:
        q = _find_question(qid)
        if not q:
            continue
        user_ans = quiz["answers"].get(str(qid), "")
        correct_letter = get_shuffled_correct_answer(session, q, qid)
        is_correct = user_ans == correct_letter
        if is_correct:
            correct_count += 1
        topic = q.get("topic", "general")
        by_topic.setdefault(topic, {"correct": 0, "total": 0})
        by_topic[topic]["total"] += 1
        if is_correct:
            by_topic[topic]["correct"] += 1

        results.append({
            "quiz_id": qid,
            "question": q["question"][:120] + ("..." if len(q["question"]) > 120 else ""),
            "correct": is_correct,
            "your_answer": user_ans or "—",
            "correct_answer": correct_letter,
            "topic": TOPIC_LABELS.get(topic, topic),
        })

    total = len(quiz["question_ids"])
    score_pct = round((correct_count / total) * 100) if total else 0
    grade = "A" if score_pct >= 90 else "B" if score_pct >= 80 else "C" if score_pct >= 70 else "D" if score_pct >= 60 else "F"

    elapsed = record_quiz_finish_time(session)
    limit = quiz.get("time_limit_sec")
    history = session.get("ccna_history", [])
    summary = {
        "mode": quiz.get("mode"),
        "topic": quiz.get("topic"),
        "correct": correct_count,
        "total": total,
        "score_pct": score_pct,
        "grade": grade,
        "elapsed_sec": elapsed,
        "elapsed_display": _format_duration(elapsed),
        "time_limit_sec": limit,
        "time_limit_display": _format_duration(limit) if limit else None,
        "beat_the_clock": bool(limit and elapsed <= limit),
        "by_topic": {
            TOPIC_LABELS.get(k, k): v for k, v in by_topic.items()
        },
        "results": results,
    }
    history.insert(0, summary)
    save_session_key(session, "ccna_history", history[:10])
    save_session_key(session, "ccna_last_summary", summary)

    username = get_username(session)
    attempt = attempt_from_quiz_summary(summary)
    record_attempt(session, attempt, username=username)
    post_ccna_score(username, attempt)
    summary["attempt_analysis"] = _get_latest_analysis(session)

    share_record = share_from_ccna_summary(summary, username)
    summary["share_id"] = share_record["id"]
    save_session_key(session, "ccna_last_summary", summary)

    best = session.get("ccna_best_score", 0)
    if score_pct > best:
        save_session_key(session, "ccna_best_score", score_pct)

    save_session_key(session, "ccna_quiz", quiz)
    return summary


def _get_latest_analysis(session: dict) -> dict | None:
    from ccna_leaderboard import analyze_attempts
    analysis = analyze_attempts(session)
    return analysis.get("vs_last")


def get_quiz_progress(session: dict) -> dict:
    quiz = session.get("ccna_quiz", {})
    return {
        "current": quiz.get("current", 0) + 1,
        "total": len(quiz.get("question_ids", [])),
        "mode": quiz.get("mode"),
        "finished": quiz.get("finished", False),
    }


# =============================================================================
# NEW FUNCTIONS FOR BETTER LEARNING (CCNA Academy improvements)
# =============================================================================

# Real CCNA 200-301 domain weights (approximate)
CCNA_DOMAIN_WEIGHTS = {
    "subnetting": 0.12,   # IP Connectivity (heavy on subnetting)
    "routing": 0.18,
    "switching": 0.18,
    "ipv6": 0.10,
    "security": 0.15,
    "tcp_ip": 0.10,
    "wan": 0.07,
    "wireless": 0.05,
    "general": 0.05,
}

def get_exam_simulator_questions(count: int = 20) -> list[dict]:  # Fixed to 20 questions for realistic exam simulation
    """
    NEW FUNCTION: Returns a balanced set of questions that mimics a real CCNA exam.
    Uses domain weighting so students practice the right proportions.
    """
    bank = load_question_bank()
    all_questions = bank.get("questions", [])
    if not all_questions:
        return []

    selected = []
    by_topic = {}
    for q in all_questions:
        t = q.get("topic", "general")
        by_topic.setdefault(t, []).append(q)

    # Allocate slots according to domain weights
    for topic, weight in CCNA_DOMAIN_WEIGHTS.items():
        target = max(1, int(count * weight))
        pool = by_topic.get(topic, [])
        if pool:
            selected.extend(random.sample(pool, min(target, len(pool))))

    # Fill remaining randomly if needed
    remaining = count - len(selected)
    if remaining > 0:
        flat = [q for q in all_questions if q not in selected]
        selected.extend(random.sample(flat, min(remaining, len(flat))))

    random.shuffle(selected)
    return [_public_question(q) for q in selected[:count]]


def get_mistake_questions(session: dict, limit: int = 15) -> list[dict]:
    """
    NEW FUNCTION: Returns questions the student previously got wrong.
    Excellent for targeted learning and spaced repetition.
    """
    history = session.get("ccna_history", [])
    wrong_ids = set()
    for attempt in history:
        for item in attempt.get("results", []):
            if not item.get("correct"):
                wrong_ids.add(item.get("quiz_id"))

    if not wrong_ids:
        return []

    bank = load_question_bank()
    mistakes = [q for q in bank.get("questions", []) if q.get("quiz_id") in wrong_ids or q.get("id") in wrong_ids]
    random.shuffle(mistakes)
    return [_public_question(q) for q in mistakes[:limit]]


def calculate_domain_mastery(session: dict) -> list[dict]:
    """
    NEW FUNCTION: Returns mastery percentage per CCNA domain based on history.
    Used for personalized learning recommendations.
    """
    history = session.get("ccna_history", [])
    if not history:
        return []

    topic_stats = {}
    for attempt in history[-5:]:  # last 5 attempts for recency
        for r in attempt.get("results", []):
            t = r.get("topic", "general")
            topic_stats.setdefault(t, {"correct": 0, "total": 0})
            topic_stats[t]["total"] += 1
            if r.get("correct"):
                topic_stats[t]["correct"] += 1

    mastery = []
    for topic, stats in topic_stats.items():
        pct = round((stats["correct"] / stats["total"]) * 100) if stats["total"] > 0 else 0
        mastery.append({
            "topic": topic,
            "label": TOPIC_LABELS.get(topic, topic),
            "mastery_pct": pct,
            "attempts": stats["total"],
            "status": "strong" if pct >= 80 else ("needs_work" if pct < 60 else "ok")
        })

    return sorted(mastery, key=lambda x: x["mastery_pct"])


def generate_study_plan(session: dict) -> dict:
    """
    NEW FUNCTION: Creates a personalized study plan based on performance.
    Returns recommended topics + suggested next actions.
    Great for student learning experience.
    """
    mastery = calculate_domain_mastery(session)
    weak = [m for m in mastery if m["status"] == "needs_work"]
    strong = [m for m in mastery if m["status"] == "strong"]

    recommendations = []
    if weak:
        recommendations.append(f"Focus on: {', '.join([w['label'] for w in weak[:3]])}")
    if strong:
        recommendations.append(f"Maintain strength in: {', '.join([s['label'] for s in strong[:2]])}")

    plan = {
        "weak_areas": weak,
        "strong_areas": strong,
        "recommendations": recommendations or ["Complete a full mixed quiz to generate your personalized plan."],
        "suggested_mode": "topic" if weak else "exam",
        "next_action": "Start a targeted topic quiz on your weakest area." if weak else "Take a full Exam Simulator."
    }
    return plan


def _public_question_simple(q: dict) -> dict:
    """Helper to return safe question without internal fields (used by adaptive engine)."""
    return {
        "quiz_id": q.get("quiz_id") or q.get("id"),
        "question": q["question"],
        "options": q["options"],
        "topic": q.get("topic", "general"),
        "difficulty": q.get("difficulty", 3),
        "explanation": q.get("explanation", ""),
    }