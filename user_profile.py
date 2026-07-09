"""Session username — used on scores, shares, and leaderboards."""
from __future__ import annotations

import re

from session_utils import save_session_key
from hr_engine import set_open_to_work as _set_open_to_work

DEFAULT_USERNAME = "Guest"
MAX_USERNAME_LEN = 24


def sanitize_username(name: str) -> str:
    name = (name or "").strip()
    name = re.sub(r"\s+", " ", name)
    name = re.sub(r"[^\w\s.\-]", "", name, flags=re.UNICODE)
    return name[:MAX_USERNAME_LEN] or DEFAULT_USERNAME


def get_username(session: dict) -> str:
    return sanitize_username(session.get("username") or DEFAULT_USERNAME)


def set_username(session: dict, name: str) -> str:
    clean = sanitize_username(name)
    save_session_key(session, "username", clean)
    return clean


def set_job_seeking(session: dict, open_to_work: bool) -> dict:
    """User enables 'İş axtarıram / Open to Work' flag (for HR portal)."""
    username = get_username(session)
    profile = _set_open_to_work(username, open_to_work)
    save_session_key(session, "open_to_work", open_to_work)
    return profile


def get_job_seeking_status(session: dict) -> bool:
    return bool(session.get("open_to_work", False))
