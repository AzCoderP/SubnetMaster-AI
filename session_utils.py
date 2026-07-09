"""Ensure Flask session changes to nested dicts are persisted."""


def save_session_key(session, key: str, value) -> None:
    session[key] = value
    session.modified = True


def touch_session(session) -> None:
    session.modified = True