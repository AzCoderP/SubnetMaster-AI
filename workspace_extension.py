"""Accounts, enforced Pro boundary, design revisions and learning history."""
import csv
import io
import json
import re
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from functools import wraps
from flask import Blueprint, abort, current_app, flash, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename
import portal_store as store
from lab_analyzer import analyze_lab, validate_rules
from plan_diff import compare_plans
from project_store import claim_projects, get_project, get_revisions, save_project
from server_session import SQLiteSessionInterface

bp = Blueprint('workspace', __name__)


def current_user():
    if not session.get('user_id'):
        return None
    with store.connection() as db:
        row = db.execute('SELECT id,email,name FROM users WHERE id=?', (session['user_id'],)).fetchone()
    return dict(row) if row else None


def has_pro():
    # Payments are not connected. Client flags must never activate access.
    # Replace only when a verified server-side billing entitlement exists.
    return False


def require_login(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not current_user():
            return redirect('/account') if not request.path.startswith('/api/') else (jsonify(error='login_required'), 401)
        return fn(*args, **kwargs)
    return wrapped


@bp.before_app_request
def protect_workspace():
    path = request.path
    teacher = path == '/teacher' or path.startswith(('/teacher/', '/api/teacher/', '/api/classes'))
    hr = path in ('/hr', '/hr-portal') or path.startswith(('/hr/', '/api/hr/'))
    if (teacher or hr) and not has_pro():
        if path.startswith('/api/') or request.method != 'GET':
            return jsonify(success=False, error='pro_required', billing_available=False, upgrade_url='/pro'), 403
        return render_template('pro.html', selected='teacher' if teacher else 'hr'), 403
    if request.method in ('POST', 'PUT', 'PATCH', 'DELETE') and path != '/api/soc/alerts/ingest':
        token = request.headers.get('X-CSRF-Token') or request.form.get('csrf_token', '')
        expected = session.get('csrf_token', '')
        if not expected or not secrets.compare_digest(str(token), expected):
            return jsonify(error='csrf_failed', message='Refresh this page and try again.'), 400


def csrf_token():
    if not session.get('csrf_token'):
        session['csrf_token'] = secrets.token_urlsafe(32)
    return session['csrf_token']


@bp.app_context_processor
def workspace_globals():
    return {'current_user': current_user(), 'is_pro': has_pro(), 'billing_available': False, 'csrf_token': csrf_token}


@bp.get('/pro')
def pro():
    return render_template('pro.html', selected=request.args.get('feature', ''))


@bp.route('/account', methods=['GET', 'POST'])
def account():
    error = None
    if request.method == 'POST':
        email = request.form.get('email', '').strip().casefold()
        password = request.form.get('password', '')
        action = request.form.get('action', 'login')
        key, now = request.remote_addr or 'local', time.time()
        with store.connection() as db:
            db.execute('BEGIN IMMEDIATE')
            attempt = db.execute('SELECT * FROM login_attempts WHERE key=?', (key,)).fetchone()
            if attempt and attempt['reset_at'] > now and attempt['attempts'] >= 15:
                return render_template('account.html', error='Çox cəhd edildi. 15 dəqiqə sonra yoxlayın. / Try again in 15 minutes.'), 429
            count = attempt['attempts'] if attempt and attempt['reset_at'] > now else 0
            db.execute('INSERT OR REPLACE INTO login_attempts VALUES(?,?,?)', (key, count+1, attempt['reset_at'] if count else now+900))
        if action == 'register':
            name = request.form.get('name', '').strip()[:80]
            if not name or not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', email) or len(email) > 254 or not 12 <= len(password) <= 256:
                error = 'Ad, düzgün email və 12–256 simvolluq şifrə daxil edin. / Enter a name, valid email and a 12–256 character password.'
            else:
                try:
                    with store.connection() as db:
                        db.execute('INSERT INTO users VALUES(?,?,?,?,?)', (secrets.token_hex(16), email, name, generate_password_hash(password), datetime.now(timezone.utc).isoformat()))
                except sqlite3.IntegrityError:
                    error = 'Bu email ilə hesab yaradıla bilmədi. / Unable to register this email.'
        elif action != 'login':
            abort(400)
        if not error:
            with store.connection() as db:
                user = db.execute('SELECT * FROM users WHERE email=?', (email,)).fetchone()
            if user and len(password) <= 256 and check_password_hash(user['password_hash'], password):
                guest, account_owner = store.owner_id(), 'user_' + user['id']
                if not session.get('user_id'):
                    claim_projects(guest, account_owner)
                    with store.connection() as db:
                        db.execute('UPDATE OR IGNORE documents SET owner=? WHERE owner=?', (account_owner, guest))
                old_sid = session.sid
                session.clear()
                session.sid = secrets.token_urlsafe(32)
                session.update(user_id=user['id'], username=user['name'])
                with store.connection() as db:
                    db.execute('DELETE FROM sessions WHERE id=?', (old_sid,))
                    db.execute('DELETE FROM login_attempts WHERE key=?', (key,))
                return redirect('/projects')
            error = 'Email və ya şifrə yanlışdır. / Incorrect email or password.'
    return render_template('account.html', error=error)


@bp.post('/account/logout')
def logout():
    with store.connection() as db:
        db.execute('DELETE FROM sessions WHERE id=?', (session.sid,))
    session.clear()
    session.sid = secrets.token_urlsafe(32)
    return redirect('/')


@bp.get('/projects/<project_id>/history')
def project_history(project_id):
    project = get_project(store.owner_id(), project_id)
    if not project:
        abort(404)
    revisions = get_revisions(store.owner_id(), project_id)
    diff = compare_plans(revisions[1], revisions[0]) if len(revisions) > 1 else None
    from policy_engine import evaluate_policies
    return render_template('project_history.html', project=project, revisions=revisions, diff=diff,
                           policy=evaluate_policies(project['base_network'], project['results']))


@bp.post('/projects/<project_id>/revision')
def project_revision(project_id):
    project = get_project(store.owner_id(), project_id)
    if not project:
        abort(404)
    if not session.get('results'):
        abort(400, 'Create or open a plan first.')
    plan = {key: session.get(key) for key in ('results', 'base_network', 'design_source', 'ai_design_description', 'ai_design_notes')}
    save_project(store.owner_id(), project['name'], plan, project_id)
    return redirect(url_for('workspace.project_history', project_id=project_id))


@bp.post('/projects/<project_id>/restore/<int:revision>')
def project_restore(project_id, revision):
    target = next((row for row in get_revisions(store.owner_id(), project_id) if row.get('revision', 1) == revision), None)
    if not target:
        abort(404)
    for key in ('results', 'base_network', 'design_source', 'ai_design_description', 'ai_design_notes'):
        session[key] = target.get(key)
    flash('Əvvəlki versiya iş sahəsinə açıldı. / Previous revision opened in workspace.', 'success')
    return redirect('/result')


def save_lab_report(report):
    report = {**report, 'id': secrets.token_hex(12), 'created_at': datetime.now(timezone.utc).isoformat(timespec='seconds')}
    store.put_document('lab', report['id'], report)
    return report


@bp.get('/labs/history')
def lab_history():
    return render_template('lab_history.html', reports=store.documents('lab')[:100],
                           previous=store.get_document('lab', request.args.get('before', '')),
                           selected=store.get_document('lab', request.args.get('report', '')))


@bp.get('/api/labs/history')
def lab_history_api():
    return jsonify(reports=[{key: row.get(key) for key in ('id', 'filename', 'created_at', 'score', 'mode')} for row in store.documents('lab')[:100]])


@bp.get('/api/labs/history/<report_id>')
def lab_report_api(report_id):
    report = store.get_document('lab', report_id)
    if not report:
        abort(404)
    return jsonify(report)


@bp.route('/teacher/classes', methods=['GET', 'POST'])
@require_login
def classes():
    error = None
    if request.method == 'POST':
        name = request.form.get('name', '').strip()[:100]
        if not name:
            error = 'Sinif adı tələb olunur. / Class name is required.'
        else:
            key = secrets.token_hex(12)
            store.put_document('class', key, {'id': key, 'name': name, 'assignments': []})
            return redirect('/teacher/classes')
    return render_template('teacher_classes.html', classes=store.documents('class'), error=error)


@bp.post('/teacher/classes/<class_id>/assignments')
@require_login
def create_assignment(class_id):
    if not store.get_document('class', class_id):
        abort(404)
    try:
        raw = request.form.get('rubric', '{}')
        if len(raw.encode()) > 65536:
            raise ValueError('Rubric maximum: 64 KB.')
        rules = validate_rules(json.loads(raw)['rules'])
        title = request.form.get('title', '').strip()[:120]
        if not title:
            raise ValueError('Assignment title required')
    except (ValueError, KeyError, TypeError) as exc:
        return jsonify(error=str(exc)), 400
    def add(value):
        value['assignments'].append({'id': secrets.token_hex(12), 'title': title, 'rules': rules})
        return value
    store.update_document('class', class_id, add)
    return redirect('/teacher/classes')


@bp.post('/teacher/classes/<class_id>/assignments/<assignment_id>/grade')
@require_login
def batch_grade(class_id, assignment_id):
    classroom = store.get_document('class', class_id)
    if not classroom:
        abort(404)
    assignment = next((row for row in classroom['assignments'] if row['id'] == assignment_id), None)
    if not assignment:
        abort(404)
    files = request.files.getlist('files')
    if not 1 <= len(files) <= 30:
        return jsonify(error='Upload 1–30 .pkt files (8 MB total).'), 400
    output = []
    for upload in files:
        name = secure_filename(upload.filename or '')
        if not name.lower().endswith('.pkt'):
            output.append({'filename': name, 'error': 'Only .pkt files are supported.'})
            continue
        try:
            report = analyze_lab(upload.read(), rubric=assignment['rules'])
            report.update(filename=name, class_id=class_id, assignment_id=assignment_id, teacher_review='pending')
            saved = save_lab_report(report)
            output.append({'id': saved['id'], 'filename': name, 'score': saved['score'], 'teacher_review': 'pending'})
        except ValueError as exc:
            output.append({'filename': name, 'error': str(exc)})
    return render_template('teacher_results.html', results=output, classroom=classroom, assignment=assignment)


@bp.post('/teacher/reports/<report_id>/approve')
@require_login
def approve_report(report_id):
    if not store.get_document('lab', report_id):
        abort(404)
    def approve(report):
        report['teacher_review'] = 'approved'
        return report
    store.update_document('lab', report_id, approve)
    return redirect('/labs/history?report=' + report_id)


@bp.get('/teacher/results.csv')
@require_login
def teacher_csv():
    stream = io.StringIO()
    writer = csv.writer(stream)
    writer.writerow(['Filename', 'Assignment', 'Score', 'Earned', 'Possible', 'Review'])
    for report in store.documents('lab'):
        if not report.get('assignment_id'):
            continue
        name = report.get('filename', '')
        if name.startswith(('=', '+', '-', '@')):
            name = "'" + name
        score = report['score']
        writer.writerow([name, report['assignment_id'], score.get('percentage'), score.get('earned'), score.get('possible'), report.get('teacher_review')])
    return current_app.response_class('\ufeff' + stream.getvalue(), mimetype='text/csv', headers={'Content-Disposition': 'attachment; filename=class-results.csv'})


@bp.get('/integrations')
def integrations():
    return render_template('integrations.html')


@bp.post('/integrations/netbox/import')
def import_netbox():
    from ipam_engine import register_subnet
    upload = request.files.get('file')
    try:
        payload = json.loads(upload.read()) if upload else None
        rows = payload.get('results') if isinstance(payload, dict) else payload
        if not isinstance(rows, list) or len(rows) > 1000:
            raise ValueError('Use a NetBox JSON export with at most 1,000 prefixes.')
        if any(not isinstance(row, dict) or not isinstance(row.get('prefix'), str) for row in rows):
            raise ValueError('Every row must contain a prefix string.')
        output = [register_subnet(row['prefix'], str(row.get('description', ''))[:200], source='netbox') for row in rows]
        return render_template('integrations.html', import_results=output)
    except (ValueError, TypeError) as exc:
        return render_template('integrations.html', error=str(exc)), 400


def init_workspace(app):
    app.config['SESSION_COOKIE_HTTPONLY'] = True
    app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
    app.session_interface = SQLiteSessionInterface(app.session_interface)
    app.register_blueprint(bp)
