"""Owner-scoped SQLite projects, immutable revisions and legacy JSON migration."""
import json
import re
import secrets
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

PROJECTS_DIR = Path(__file__).resolve().parent / 'data' / 'projects'


@contextmanager
def _db():
    PROJECTS_DIR.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(PROJECTS_DIR / 'projects.sqlite3', timeout=15)) as db, db:
        db.row_factory = sqlite3.Row
        db.execute('CREATE TABLE IF NOT EXISTS projects(owner TEXT, id TEXT, payload TEXT, PRIMARY KEY(owner,id))')
        db.execute('CREATE TABLE IF NOT EXISTS revisions(owner TEXT, project TEXT, revision INTEGER, payload TEXT, PRIMARY KEY(owner,project,revision))')
        yield db


def _owner(owner):
    if not owner or not re.fullmatch(r'[a-zA-Z0-9_-]{1,100}', owner):
        raise ValueError('Invalid project owner')
    return owner


def list_projects(owner):
    owner = _owner(owner)
    with _db() as db:
        legacy = PROJECTS_DIR / f'{owner}.json'
        if legacy.exists():
            for project in json.loads(legacy.read_text(encoding='utf-8')):
                payload = json.dumps(project, ensure_ascii=False)
                db.execute('INSERT OR IGNORE INTO projects VALUES(?,?,?)', (owner, project['id'], payload))
                db.execute('INSERT OR IGNORE INTO revisions VALUES(?,?,?,?)', (owner, project['id'], 1, payload))
        rows = db.execute('SELECT payload FROM projects WHERE owner=? ORDER BY rowid DESC', (owner,)).fetchall()
    return [json.loads(row[0]) for row in rows]


def save_project(owner, name, plan, project_id=None):
    owner = _owner(owner)
    stamp = datetime.now(timezone.utc).isoformat(timespec='seconds')
    with _db() as db:
        db.execute('BEGIN IMMEDIATE')
        previous = db.execute('SELECT payload FROM projects WHERE owner=? AND id=?', (owner, project_id)).fetchone() if project_id else None
        if project_id and not previous:
            raise ValueError('Project not found')
        old = json.loads(previous[0]) if previous else {}
        revision = db.execute('SELECT COALESCE(MAX(revision),0)+1 FROM revisions WHERE owner=? AND project=?', (owner, project_id)).fetchone()[0] if project_id else 1
        project = {**plan, 'id': project_id or secrets.token_hex(8), 'name': (name or old.get('name') or 'Yeni layihə').strip()[:80],
                   'created_at': old.get('created_at', stamp), 'updated_at': stamp, 'revision': revision}
        payload = json.dumps(project, ensure_ascii=False)
        db.execute('INSERT OR REPLACE INTO projects VALUES(?,?,?)', (owner, project['id'], payload))
        db.execute('INSERT INTO revisions VALUES(?,?,?,?)', (owner, project['id'], revision, payload))
    return project


def get_project(owner, project_id):
    return next((p for p in list_projects(owner) if p['id'] == project_id), None)


def get_revisions(owner, project_id):
    with _db() as db:
        rows = db.execute('SELECT payload FROM revisions WHERE owner=? AND project=? ORDER BY revision DESC', (_owner(owner), project_id)).fetchall()
    return [json.loads(row[0]) for row in rows]


def claim_projects(guest, account):
    list_projects(guest)
    with _db() as db:
        db.execute('BEGIN IMMEDIATE')
        db.execute('UPDATE projects SET owner=? WHERE owner=?', (_owner(account), _owner(guest)))
        db.execute('UPDATE revisions SET owner=? WHERE owner=?', (account, guest))
    legacy = PROJECTS_DIR / f'{guest}.json'
    if legacy.exists():
        legacy.rename(legacy.with_suffix('.json.migrated'))
