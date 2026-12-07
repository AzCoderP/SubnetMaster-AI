"""Transactional storage for accounts, sessions and owner-scoped workspace data."""
import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

DATABASE = Path(__file__).parent / 'data' / 'workspace.sqlite3'


@contextmanager
def connection():
    from flask import current_app, has_app_context
    path = Path(current_app.config.get('WORKSPACE_DATABASE', DATABASE)) if has_app_context() else DATABASE
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=15)
    db.row_factory = sqlite3.Row
    try:
        db.executescript('''
        CREATE TABLE IF NOT EXISTS users (
          id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
          password_hash TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions (
          id TEXT PRIMARY KEY, payload TEXT NOT NULL, expires REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS documents (
          owner TEXT NOT NULL, kind TEXT NOT NULL, id TEXT NOT NULL,
          payload TEXT NOT NULL, PRIMARY KEY(owner,kind,id));
        CREATE TABLE IF NOT EXISTS login_attempts (
          key TEXT PRIMARY KEY, attempts INTEGER NOT NULL, reset_at REAL NOT NULL);
        ''')
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def owner_id():
    from flask import session
    import secrets
    if session.get('user_id'):
        return 'user_' + session['user_id']
    if not session.get('project_owner'):
        session['project_owner'] = secrets.token_hex(16)
    return session['project_owner']


def documents(kind):
    with connection() as db:
        rows = db.execute('SELECT payload FROM documents WHERE owner=? AND kind=? ORDER BY rowid DESC', (owner_id(), kind)).fetchall()
    return [json.loads(row[0]) for row in rows]


def get_document(kind, key):
    with connection() as db:
        row = db.execute('SELECT payload FROM documents WHERE owner=? AND kind=? AND id=?', (owner_id(), kind, key)).fetchone()
    return json.loads(row[0]) if row else None


def put_document(kind, key, value):
    with connection() as db:
        db.execute('INSERT OR REPLACE INTO documents VALUES(?,?,?,?)', (owner_id(), kind, key, json.dumps(value, ensure_ascii=False)))


def update_document(kind, key, transform, default=None):
    """Read and update a collection under one SQLite write transaction."""
    with connection() as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT payload FROM documents WHERE owner=? AND kind=? AND id=?', (owner_id(), kind, key)).fetchone()
        value = transform(json.loads(row[0]) if row else default)
        db.execute('INSERT OR REPLACE INTO documents VALUES(?,?,?,?)', (owner_id(), kind, key, json.dumps(value, ensure_ascii=False)))
    return value
