"""Signed opaque session IDs; large plans and learning state stay on the server."""
import json
import secrets
import time
from flask.sessions import SessionInterface, SessionMixin
from itsdangerous import URLSafeTimedSerializer, BadSignature
from werkzeug.datastructures import CallbackDict
from portal_store import connection


class WorkspaceSession(CallbackDict, SessionMixin):
    def __init__(self, initial=None, sid=None):
        super().__init__(initial, lambda value: setattr(value, 'modified', True))
        self.sid = sid or secrets.token_urlsafe(32)
        self.modified = False


class SQLiteSessionInterface(SessionInterface):
    def __init__(self, previous):
        self.previous = previous

    def open_session(self, app, request):
        cookie = request.cookies.get(self.get_cookie_name(app))
        if cookie:
            try:
                sid = URLSafeTimedSerializer(app.secret_key, salt='workspace-session').loads(cookie, max_age=2592000)
                if isinstance(sid, str):
                    with connection() as db:
                        row = db.execute('SELECT payload FROM sessions WHERE id=? AND expires>?', (sid, time.time())).fetchone()
                    if row:
                        return WorkspaceSession(json.loads(row[0]), sid)
            except BadSignature:
                pass
            # Preserve legacy signed-cookie state on the first upgrade request.
            try:
                legacy = self.previous.get_signing_serializer(app).loads(cookie, max_age=2592000)
                if isinstance(legacy, dict):
                    return WorkspaceSession(legacy)
            except (BadSignature, AttributeError):
                pass
        return WorkspaceSession()

    def save_session(self, app, session, response):
        if not session:
            with connection() as db:
                db.execute('DELETE FROM sessions WHERE id=?', (session.sid,))
            response.delete_cookie(self.get_cookie_name(app), path=self.get_cookie_path(app))
            return
        if session.modified:
            with connection() as db:
                db.execute('DELETE FROM sessions WHERE expires<?', (time.time(),))
                db.execute('INSERT OR REPLACE INTO sessions VALUES(?,?,?)', (session.sid, json.dumps(dict(session)), time.time()+2592000))
            token = URLSafeTimedSerializer(app.secret_key, salt='workspace-session').dumps(session.sid)
            response.set_cookie(self.get_cookie_name(app), token, max_age=2592000, httponly=True,
                                secure=self.get_cookie_secure(app), samesite='Lax', path=self.get_cookie_path(app))
