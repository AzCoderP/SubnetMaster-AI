"""
Shareable result cards for CCNA quizzes and PT challenges.
Stores public share links in data/shares/ for viral "beat me" pages.
"""
from __future__ import annotations

import json
import time
import uuid
from pathlib import Path
from typing import Any

SHARES_DIR = Path(__file__).resolve().parent / "data" / "shares"
MAX_SHARES = 500


def _ensure_dir() -> None:
    SHARES_DIR.mkdir(parents=True, exist_ok=True)


def _prune_old_shares() -> None:
    files = sorted(SHARES_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    for old in files[MAX_SHARES:]:
        try:
            old.unlink()
        except OSError:
            pass


def create_share(
    share_type: str,
    payload: dict[str, Any],
    player_name: str = "",
) -> dict[str, Any]:
    _ensure_dir()
    token = uuid.uuid4().hex[:10]
    record = {
        "id": token,
        "type": share_type,
        "player_name": (player_name or "SubnetMaster Student").strip()[:40],
        "created_at": int(time.time()),
        "payload": payload,
    }
    path = SHARES_DIR / f"{token}.json"
    path.write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")
    _prune_old_shares()
    return record


def get_share(token: str) -> dict[str, Any] | None:
    if not token or not token.isalnum():
        return None
    path = SHARES_DIR / f"{token}.json"
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None


def list_recent_shares(share_type: str | None = None, limit: int = 12) -> list[dict]:
    _ensure_dir()
    files = sorted(SHARES_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    results = []
    for path in files:
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        if share_type and record.get("type") != share_type:
            continue
        results.append(record)
        if len(results) >= limit:
            break
    return results


def share_from_ccna_summary(summary: dict, player_name: str = "") -> dict[str, Any]:
    payload = {
        "mode": summary.get("mode", "practice"),
        "score_pct": summary.get("score_pct", 0),
        "grade": summary.get("grade", "F"),
        "correct": summary.get("correct", 0),
        "total": summary.get("total", 0),
        "elapsed_display": summary.get("elapsed_display"),
        "beat_the_clock": summary.get("beat_the_clock", False),
        "time_limit_display": summary.get("time_limit_display"),
        "topic": summary.get("topic"),
    }
    if summary.get("attempt_analysis"):
        vs = summary["attempt_analysis"]
        if vs.get("verdict") != "first":
            payload["vs_last"] = {
                "score_delta": vs.get("score_delta", 0),
                "time_better": vs.get("time_better"),
                "verdict": vs.get("verdict"),
            }
    return create_share("ccna", payload, player_name)


def share_from_challenge(
    challenge: dict,
    grade_result: dict,
    player_name: str = "",
) -> dict[str, Any]:
    task_results = grade_result.get("task_results", [])
    passed = sum(1 for t in task_results if t.get("passed"))
    payload = {
        "challenge_id": challenge["id"],
        "challenge_title": challenge["title"],
        "difficulty": challenge["difficulty"],
        "icon": challenge.get("icon", "fa-network-wired"),
        "color": challenge.get("color", "#0061a4"),
        "base_network": challenge.get("base_network"),
        "round_score": grade_result.get("round_score", 0),
        "max_score": grade_result.get("max_score", challenge.get("total_points", 0)),
        "tasks_passed": passed,
        "tasks_total": grade_result.get("total_tasks", len(task_results)),
        "total_points": grade_result.get("total_points", 0),
        "best_score": grade_result.get("best_score", 0),
        "perfect": grade_result.get("round_score", 0) >= grade_result.get("max_score", 1),
        "task_highlights": [
            {
                "title": t.get("title", t.get("task_id", "Task")),
                "passed": t.get("passed", False),
                "earned": t.get("earned", 0),
                "max_points": t.get("max_points", t.get("points", 0)),
            }
            for t in task_results[:8]
        ],
    }
    return create_share("pt_challenge", payload, player_name)


def share_og_meta(share: dict, base_url: str = "") -> dict[str, str]:
    p = share.get("payload", {})
    stype = share.get("type")
    name = share.get("player_name", "Someone")

    if stype == "ccna":
        title = f"{name} scored {p.get('score_pct', 0)}% on CCNA {p.get('mode', 'quiz').title()} — beat me!"
        desc = f"{p.get('correct', 0)}/{p.get('total', 0)} correct"
        if p.get("elapsed_display"):
            desc += f" in {p['elapsed_display']}"
        desc += " · SubnetMaster AI CCNA Academy"
    else:
        title = f"{name} scored {p.get('round_score', 0)}/{p.get('max_score', 0)} on PT Challenge — beat me!"
        desc = f"{p.get('challenge_title', 'Packet Tracer Lab')} ({p.get('difficulty', '')}) — auto-graded in Packet Tracer"
    base = base_url.rstrip("/") if base_url else ""
    sid = share["id"]
    link = f"{base}/share/{sid}" if base else f"/share/{sid}"
    image = f"{base}/share/{sid}/og.png" if base else f"/share/{sid}/og.png"
    return {
        "title": title,
        "description": desc,
        "url": link,
        "image": image,
        "site_name": "SubnetMaster AI",
    }


def ccna_beat_url(mode: str) -> str:
    if mode == "exam":
        return "/ccna/start?mode=exam"
    return "/ccna"


def generate_og_image_png(share: dict) -> bytes:
    """1200×630 Open Graph preview image."""
    from io import BytesIO

    from PIL import Image, ImageDraw, ImageFont

    p = share.get("payload", {})
    stype = share.get("type", "ccna")
    name = share.get("player_name", "Student")

    w, h = 1200, 630
    img = Image.new("RGB", (w, h), "#0f172a")
    draw = ImageDraw.Draw(img)

    for i in range(0, w, 4):
        shade = 15 + (i % 40)
        draw.line([(i, 0), (i, h)], fill=(shade, 23 + shade // 2, 42))

    draw.rounded_rectangle((40, 40, w - 40, h - 40), radius=24, fill="#1e293b", outline="#334155", width=2)

    try:
        font_lg = ImageFont.truetype("arial.ttf", 52)
        font_md = ImageFont.truetype("arial.ttf", 36)
        font_sm = ImageFont.truetype("arial.ttf", 28)
    except OSError:
        font_lg = ImageFont.load_default()
        font_md = font_lg
        font_sm = font_lg

    draw.text((70, 70), "SubnetMaster AI", fill="#60a5fa", font=font_md)
    badge = "CCNA 200-301" if stype == "ccna" else "PACKET TRACER CHALLENGE"
    draw.text((70, 115), badge, fill="#94a3b8", font=font_sm)

    if stype == "ccna":
        score = f"{p.get('score_pct', 0)}%"
        sub = f"Grade {p.get('grade', '-')} · {p.get('correct', 0)}/{p.get('total', 0)} correct"
        if p.get("elapsed_display"):
            sub += f" · {p['elapsed_display']}"
        accent = "#10b981"
    else:
        score = f"{p.get('round_score', 0)}/{p.get('max_score', 0)}"
        sub = f"{p.get('challenge_title', 'PT Lab')[:45]}"
        sub2 = f"{p.get('tasks_passed', 0)}/{p.get('tasks_total', 0)} tasks · {p.get('difficulty', '')}"
        accent = "#f59e0b" if p.get("perfect") else "#7c3aed"

    draw.text((70, 200), score, fill=accent, font=font_lg)
    draw.text((70, 280), sub, fill="#e2e8f0", font=font_md)
    if stype == "pt_challenge":
        draw.text((70, 330), sub2, fill="#94a3b8", font=font_sm)

    draw.text((70, 400), f"{name}", fill="#cbd5e1", font=font_md)
    draw.rounded_rectangle((70, 480, w - 70, 560), radius=16, fill="#0061a4")
    draw.text((90, 505), "Can you beat me?  →  subnetmaster.ai", fill="#ffffff", font=font_md)

    buf = BytesIO()
    img.save(buf, format="PNG", optimize=True)
    return buf.getvalue()