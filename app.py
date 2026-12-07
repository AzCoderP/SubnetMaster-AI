from flask import Flask, render_template, request, session, jsonify, flash, redirect, url_for, send_file
import ipaddress
import os
import io
import requests
from dotenv import load_dotenv
load_dotenv()  # AI modules read their credentials during import.
import secrets
from project_store import list_projects, save_project, get_project
from ui_copy import get_ui_copy
from academy_view import build_academy_view
from lab_analyzer import analyze_lab

from werkzeug.utils import secure_filename
from vlsm_engine import (
    get_network_summary, calculate_subnet_plan, is_ipv6, get_ip_version,
    expand_ipv6, compress_ipv6, get_ipv6_address_type, recommend_ipv6_prefix,
    plan_ipv6_prefixes, get_ipv6_recommendations
)
from cisco_generator import generate_cisco_config, generate_juniper_config, generate_mikrotik_config, generate_acl_config
from cloud_generator import generate_aws_terraform, generate_aws_cloudformation, generate_azure_arm, generate_gcp_compute, generate_cloud_configs
from ai_assistant import ask_ai, format_context_for_ai, design_plan_from_description
from i18n import get_translations
from pdf_generator import generate_pdf
from app_engine import calculate_vlsm, generate_excel, generate_pdf as generate_engine_pdf, send_reports_to_telegram, generate_packet_tracer_pack, generate_god_tier_pt_lab
from network_health import compute_health_score
from ping_tester import ping_host, is_valid_ipv4
from conflict_radar import analyze_conflict_radar
from decision_ledger import build_decision_ledger, ledger_to_markdown
from handover_engine import build_handover_zip
from policy_engine import evaluate_policies, policy_report_to_markdown
from change_ticket_engine import build_change_ticket, change_ticket_to_markdown
from ipam_engine import (
    get_all_subnets, 
    register_subnet, 
    search_subnets, 
    remove_subnet, 
    get_utilization_summary,
    add_plan_to_ipam
)
from pkt_generator import generate_pkt_file, generate_challenge_starter_pkt
from challenge_engine import (
    get_all_challenges,
    get_challenge,
    get_public_tasks,
    init_session_progress,
    add_points,
    get_leaderboard,
)
from challenge_grader import grade_pkt_submission, grade_form_only, decrypt_pkt_bytes, parse_topology
from teacher_mode import analyze_teacher_mode
from soc_engine import (
    ingest_alert,
    get_alerts,
    get_alert,
    search_alerts,
    update_alert_status,
    get_incidents,
    create_incident,
    update_incident,
    run_playbook,
    get_dashboard_metrics,
    assets_from_vlsm,
    simulate_demo_alerts,
    verify_webhook_secret,
    seed_initial_data_if_empty,
    reset_soc_demo_data,
    PLAYBOOKS,
    DEFAULT_ASSETS,
)
from soc_ndr_report import generate_ndr_pdf
from soc_telegram import is_configured as soc_telegram_configured, send_test_notification
from soc_notifier import (
    send_soc_notification,
    get_notifications,
    mark_notification_read,
    get_configured_channels,
)
from soc_settings import get_settings as get_soc_settings, save_settings as save_soc_settings
from pkt_soc_scanner import scan_pkt_security
from pkt_scan_store import get_scan_history, get_scan, export_hardening_script
from pkt_scan_report import generate_pkt_scan_pdf
from pkt_red_team import simulate_red_team
from ccna_quiz_engine import (
    get_stats,
    start_quiz_session,
    get_current_question,
    submit_answer,
    next_question,
    finish_quiz,
    get_quiz_progress,
    get_quiz_timer_info,
    TOPIC_LABELS,
    EXAM_TIME_LIMIT_SEC,
    get_exam_simulator_questions,
    get_mistake_questions,
    calculate_domain_mastery,
    generate_study_plan,
)
import json
from datetime import datetime
from pathlib import Path
from ccna_curriculum import get_all_modules, get_module, get_progress as get_curriculum_progress, mark_step_complete
from ccna_adaptive_engine import (
    init_adaptive_session,
    get_next_adaptive_question,
    get_current_adaptive_question,
    submit_adaptive_answer,
    get_adaptive_stats,
    finish_adaptive_session,
)
from ccna_leaderboard import get_leaderboard as get_ccna_leaderboard, analyze_attempts
from share_engine import (
    create_share,
    get_share,
    list_recent_shares,
    share_from_ccna_summary,
    share_from_challenge,
    share_og_meta,
    generate_og_image_png,
    ccna_beat_url,
)
from user_profile import get_username, set_username, set_job_seeking, get_job_seeking_status
from hr_engine import (
    get_open_candidates,
    get_verified_candidate_stats,
    get_candidate_full_report,
    set_open_to_work as hr_set_open,
)
from global_leaderboard import get_global_ccna, get_global_pt, post_pt_score
from interview_engine import get_random_questions, grade_interview_attempt, get_categories, INTERVIEW_QUESTIONS
from portfolio_generator import build_portfolio_data_from_session, generate_portfolio_html, generate_portfolio_pdf
import os
import io

load_dotenv()

app = Flask(__name__)
app.config["TEMPLATES_AUTO_RELOAD"] = True
# SECURITY: Never hardcode secrets. Load from env or generate random.
def _persistent_secret():
    configured = os.getenv("FLASK_SECRET_KEY")
    if configured:
        return configured
    keyfile = Path(__file__).parent / 'data' / '.session-key'
    keyfile.parent.mkdir(parents=True, exist_ok=True)
    try:
        with keyfile.open('x', encoding='ascii') as handle:
            handle.write(secrets.token_hex(32))
    except FileExistsError:
        pass
    return keyfile.read_text(encoding='ascii').strip()

app.secret_key = _persistent_secret()

# SECURITY: Limit upload size (e.g. PKT files)
app.config['MAX_CONTENT_LENGTH'] = 8 * 1024 * 1024  # 8 MB

def _safe_export_name(base: str, suffix: str) -> str:
    """Generate safe filename for exports/downloads. Prevents path traversal."""
    safe = secure_filename((base or "net").replace("/", "_").replace("\\", "_").replace(" ", "_"))
    safe = safe[:64] or "network"
    return f"{suffix}_{safe}"


def _normalize_result(r: dict) -> dict:
    """Make subnet result dicts consistent and safe for all pages (topology, handover, etc.)."""
    nr = dict(r)  # copy
    try:
        nr['prefix'] = int(str(nr.get('prefix', 24)).lstrip('/'))
    except Exception:
        nr['prefix'] = 24
    nr.setdefault('usable', nr.get('hosts_needed', nr.get('required', 0)))
    nr.setdefault('required', nr.get('usable', 0))
    nr.setdefault('network_id', nr.get('network', '10.0.0.0'))
    nr.setdefault('gateway', nr.get('gw', ''))
    nr.setdefault('broadcast', '')
    nr.setdefault('department', nr.get('name', 'Unnamed'))
    nr.setdefault('subnet_mask', '')
    nr.setdefault('first_host', '')
    nr.setdefault('last_host', '')

    try:
        net = ipaddress.ip_network(f"{nr['network_id']}/{nr['prefix']}", strict=False)
        if not nr['subnet_mask']:
            nr['subnet_mask'] = str(net.netmask)
        if not nr['broadcast']:
            nr['broadcast'] = str(net.broadcast_address)
        first = net.network_address + (1 if net.prefixlen < (31 if net.version == 4 else 127) else 0)
        last = net.broadcast_address - (1 if net.version == 4 and net.prefixlen < 31 else 0)
        if not nr['first_host']:
            nr['first_host'] = str(first)
        if not nr['last_host']:
            nr['last_host'] = str(last)
    except Exception:
        pass

    return nr


def _subnet_utilization(res: dict) -> float:
    usable = float(res.get('usable') or 0)
    required = float(res.get('required') or 0)
    if usable <= 0:
        return 0.0
    return round((required / usable) * 100, 1)


def _build_subnet_graph_data(results: list[dict]) -> list[dict]:
    graph = []
    for idx, res in enumerate(results):
        graph.append({
            'id': idx,
            'vlan': 10 + (idx * 10),
            'department': res.get('department', 'Unnamed'),
            'networkId': res.get('network_id', ''),
            'prefix': res.get('prefix', 24),
            'gateway': res.get('gateway', ''),
            'subnetMask': res.get('subnet_mask', ''),
            'hostsNeeded': int(res.get('required') or 0),
            'allocatedSize': int(res.get('usable') or 0),
            'utilization': _subnet_utilization(res),
        })
    return graph

seed_initial_data_if_empty()

@app.route('/favicon.ico')
def favicon():
    # Tiny inline favicon to stop 404 noise in logs/demos
    svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><text y=".9em" font-size="90">🌐</text></svg>'.encode('utf-8')
    return app.response_class(svg, mimetype='image/svg+xml')


@app.context_processor
def inject_globals():
    t = get_translations(get_lang())
    return {
        "t": t,
        "challenge_points": session.get("challenge_points", 0),
        "ccna_best_score": session.get("ccna_best_score", 0),
        "has_results": bool(session.get("results")),
        "username": get_username(session),
        "ui": get_ui_copy(get_lang()),
    }


# SECURITY HEADERS — basic hardening for all responses
@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    # Note: No CSP for now because of inline scripts/styles in templates + static
    return response


def send_telegram_report(results, base_network):
    bot_token = os.getenv("TELEGRAM_BOT_TOKEN")
    chat_id = os.getenv("TELEGRAM_CHAT_ID")
    # SECURITY: Do not log or print secrets/tokens

    if not bot_token or not chat_id:
        print("[TELEGRAM] No token configured.")
        return False, "No Telegram credentials"

    # Format message (English for professional / international use)
    message = "🚨 *NEW NETWORK ARCHITECTURE*\n\n"
    message += f"🌐 *Base Network:* `{base_network}`\n\n"
    for r in results:
        prefix_str = str(r.get('prefix', ''))
        message += f"🏢 *{str(r.get('department','')).upper()}* → `{r.get('network_id')}/{prefix_str}` (GW: `{r.get('gateway')}`)\n"

    # Send message
    url_msg = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    try:
        resp = requests.post(url_msg, data={"chat_id": chat_id, "text": message, "parse_mode": "Markdown"})
        print(f"[TELEGRAM] Response: {resp.json()}")
        return True, "Mesaj göndərildi"
    except Exception as e:
        print(f"[TELEGRAM] ERROR: {e}")
        return False, str(e)


def get_lang():
    lang = session.get("lang", "az")
    if "lang" in request.args:
        lang = request.args.get("lang")
        session["lang"] = lang
    return lang


def _design_meta_from_session():
    """Source + narrative used by Decision Ledger / Handover."""
    source = session.get("design_source") or (
        "ai" if session.get("ai_design_description") else "manual"
    )
    return {
        "source": source,
        "design_notes": session.get("ai_design_notes") or "",
        "design_description": session.get("ai_design_description") or "",
    }


def build_result_context(results, base_network, summary, t):
    health = compute_health_score(results, base_network, summary)
    version = summary.get("version") or get_ip_version(base_network) or 4
    meta = _design_meta_from_session()
    ledger = build_decision_ledger(
        base_network,
        results,
        design_notes=meta["design_notes"],
        design_description=meta["design_description"],
        source=meta["source"],
    )
    policy_report = evaluate_policies(
        base_network,
        results,
        design_notes=meta["design_notes"],
    )
    change_ticket = build_change_ticket(
        base_network,
        results,
        summary=summary,
        policy_report=policy_report,
        design_notes=meta["design_notes"],
        design_description=meta["design_description"],
        source=meta["source"],
    )
    return {
        "results": results,
        "summary": summary,
        "version": version,
        "is_ipv6": version == 6,
        "cisco": generate_cisco_config(results),
        "juniper": generate_juniper_config(results),
        "mikrotik": generate_mikrotik_config(results),
        "acl": generate_acl_config(results),
        "base_network": base_network,
        "health": health,
        "decision_ledger": ledger,
        "decision_ledger_md": ledger_to_markdown(ledger),
        "policy_report": policy_report,
        "policy_report_md": policy_report_to_markdown(policy_report),
        "change_ticket": change_ticket,
        "change_ticket_md": change_ticket_to_markdown(change_ticket),
        "t": t,
    }


def detect_subnet_overlaps(new_subnet_str: str, existing_subnets: list) -> dict:
    """
    Unit 8200 Reyd Rejimi: Şəbəkə konfliktlərini riyazi olaraq analiz edir.
    Returns format: {'has_conflict': Boolean, 'conflicting_with': list}
    """
    conflict_report = {
        'has_conflict': False,
        'conflicting_with': []
    }

    try:
        new_net = ipaddress.ip_network(new_subnet_str, strict=False)
    except ValueError:
        return {'has_conflict': True, 'error': 'Yanlış IP/Prefix formatı!'}

    for existing in existing_subnets:
        try:
            exist_net = ipaddress.ip_network(f"{existing['network_id']}/{existing['prefix']}", strict=False)

            if new_net.overlaps(exist_net):
                conflict_report['has_conflict'] = True
                conflict_report['conflicting_with'].append({
                    'department': existing['department'],
                    'network': f"{existing['network_id']}/{existing['prefix']}"
                })
        except ValueError:
            continue

    return conflict_report


@app.route("/lang/<lang>")
def set_lang(lang):
    session["lang"] = lang
    return "<script>history.back()</script>"


@app.route("/", methods=["GET"])
def index():
    t = get_translations(get_lang())
    return render_template("index.html", t=t, projects=list_projects(_project_owner())[:4])


def _project_owner():
    if not session.get("project_owner"):
        session["project_owner"] = secrets.token_hex(16)
    from portal_store import owner_id
    return owner_id()


@app.route("/planner")
@app.route("/designer")
@app.route("/radar")
def planner_workspace():
    mode = {"/designer": "ai", "/radar": "radar"}.get(request.path, "manual")
    if mode == "radar":
        return render_template("radar.html")
    return render_template("planner.html", mode=mode)


@app.route("/configurations")
@app.route("/reports")
def plan_workspace():
    results = [_normalize_result(r) for r in session.get("results", [])]
    template = "configurations.html" if request.path == "/configurations" else "reports.html"
    if not results:
        return render_template(template, results=[])
    base = session.get("base_network", "")
    return render_template(template, **build_result_context(results, base, get_network_summary(base, results), get_translations(get_lang())))


@app.route("/projects")
def projects_page():
    return render_template("projects.html", projects=list_projects(_project_owner()))


@app.route("/projects/save", methods=["POST"])
def project_save():
    ui = get_ui_copy(get_lang())
    if not session.get("results"):
        flash(ui["required_plan"], "warning")
        return redirect(url_for("planner_workspace"))
    plan = {key: session.get(key) for key in ("results", "base_network", "design_source", "ai_design_description", "ai_design_notes")}
    save_project(_project_owner(), request.form.get("name", ""), plan)
    flash(ui["saved"], "success")
    return redirect(url_for("projects_page"))


@app.route("/projects/<project_id>/open", methods=["POST"])
def project_open(project_id):
    project = get_project(_project_owner(), project_id)
    if not project:
        flash(get_ui_copy(get_lang())["not_found"], "warning")
        return redirect(url_for("projects_page"))
    for key in ("results", "base_network", "design_source", "ai_design_description", "ai_design_notes"):
        session[key] = project.get(key)
    return redirect(url_for("result_page"))


@app.route("/settings")
def workspace_settings():
    return render_template("settings.html")


@app.route("/demo")
def load_demo():
    """Load an impressive realistic demo plan for recruiters and demos."""
    demo_base = "10.80.0.0/16"
    # Rich realistic dataset (matches what engines produce)
    demo_results = [
        {"department": "Headquarters", "required": 400, "usable": 510, "network_id": "10.80.0.0", "prefix": 23, "subnet_mask": "255.255.254.0", "gateway": "10.80.0.1", "broadcast": "10.80.1.255", "total_ips": 512, "wasted_ips": 112, "last_host": "10.80.1.254", "wildcard": "0.0.1.255"},
        {"department": "Branch-A", "required": 65, "usable": 126, "network_id": "10.80.2.0", "prefix": 25, "subnet_mask": "255.255.255.128", "gateway": "10.80.2.1", "broadcast": "10.80.2.127", "total_ips": 128, "wasted_ips": 63, "last_host": "10.80.2.126", "wildcard": "0.0.0.127"},
        {"department": "Branch-B", "required": 65, "usable": 126, "network_id": "10.80.2.128", "prefix": 25, "subnet_mask": "255.255.255.128", "gateway": "10.80.2.129", "broadcast": "10.80.2.255", "total_ips": 128, "wasted_ips": 63, "last_host": "10.80.2.254", "wildcard": "0.0.0.127"},
        {"department": "Guest-WiFi", "required": 200, "usable": 254, "network_id": "10.80.3.0", "prefix": 24, "subnet_mask": "255.255.255.0", "gateway": "10.80.3.1", "broadcast": "10.80.3.255", "total_ips": 256, "wasted_ips": 56, "last_host": "10.80.3.254", "wildcard": "0.0.0.255"},
        {"department": "DMZ", "required": 35, "usable": 62, "network_id": "10.80.4.0", "prefix": 26, "subnet_mask": "255.255.255.192", "gateway": "10.80.4.1", "broadcast": "10.80.4.63", "total_ips": 64, "wasted_ips": 29, "last_host": "10.80.4.62", "wildcard": "0.0.0.63"},
        {"department": "Servers-Prod", "required": 55, "usable": 62, "network_id": "10.80.4.64", "prefix": 26, "subnet_mask": "255.255.255.192", "gateway": "10.80.4.65", "broadcast": "10.80.4.127", "total_ips": 64, "wasted_ips": 9, "last_host": "10.80.4.126", "wildcard": "0.0.0.63"},
    ]
    # Build minimal but sufficient summary for health + UI
    total_available = 65534
    total_allocated = sum(r["usable"] for r in demo_results)
    summary = {
        "base_network": demo_base,
        "total_available": total_available,
        "total_allocated": total_allocated,
        "remaining_ips": total_available - total_allocated,
        "used_percent": round((total_allocated / total_available) * 100, 1) if total_available else 0,
    }

    # Store rich data
    demo_results = [_normalize_result(r) for r in demo_results]
    session["results"] = demo_results
    session["base_network"] = demo_base
    session["design_source"] = "demo"
    session["ai_design_description"] = "HQ 400 hosts + 2 Branches (65 each) + Guest WiFi 200 + DMZ 35 + Production Servers 55. Clean OSPF summarization and 25% future growth."
    session["ai_design_notes"] = "Professional design: HQ uses /23 for scale. Branches and services isolated. Excellent summarization boundaries. DMZ + Servers on separate security zones."

    flash("Professional demo plan loaded. Explore results, Decision Ledger, and Handover ZIP!", "success")

    # Directly render rich result page so demo always works even without perfect session roundtrip
    t = get_translations(get_lang())
    try:
        full_context = build_result_context(demo_results, demo_base, summary, t)
    except Exception:
        # Fallback simple context
        full_context = {
            "results": demo_results,
            "summary": summary,
            "base_network": demo_base,
            "health": {"score": 87, "grade": "B+", "status": "good", "breakdown": {"efficiency": 88, "utilization": 79, "isolation": 95, "sizing": 85}, "tips": ["Good growth headroom", "Clean summarization"]},
            "cisco": generate_cisco_config(demo_results)[:800] + "...",
            "juniper": generate_juniper_config(demo_results)[:400],
            "mikrotik": "",
            "acl": "",
            "is_ipv6": False,
            "t": t,
        }
    return render_template("result.html", **full_context)


@app.route("/calculate", methods=["POST"])
def calculate():
    base_network = request.form.get("base_network", "").strip()

    departments = {}
    names = request.form.getlist("dep_name")
    counts = request.form.getlist("dep_count")

    for name, count in zip(names, counts):
        name = name.strip()
        count = count.strip()
        if name and count:
            try:
                departments[name] = int(count)
            except ValueError:
                pass

    t = get_translations(get_lang())

    if not base_network:
        return render_template("planner.html", mode="manual", error=t["error_empty_network"], t=t)

    if not departments:
        return render_template("planner.html", mode="manual", error=t["error_empty_department"], t=t)

    # Use unified smart calculator (supports IPv4 + IPv6)
    if calculate_subnet_plan:
        results, error, version = calculate_subnet_plan(base_network, departments)
    else:
        results, error = calculate_vlsm(base_network, departments)
        version = get_ip_version(base_network)

    if error:
        return render_template("planner.html", mode="manual", error=error, t=t)

    results = [_normalize_result(r) for r in results]
    summary = get_network_summary(base_network, results)
    summary["version"] = version or get_ip_version(base_network)

    # Generate Excel & PDF Reports (sanitized names)
    safe_base = _safe_export_name(base_network, "report") + "_" + secrets.token_hex(12)
    excel_filename = f"exports/{safe_base}.xlsx"
    pdf_filename = f"exports/SubnetMaster_Audit_{safe_base.split('_',1)[-1] if '_' in safe_base else safe_base}.pdf"

    try:
        notes = session.get("ai_design_notes", "")
        generate_excel(results, base_network, excel_filename, design_notes=notes)
        generate_engine_pdf(base_network, results, pdf_filename, design_notes=notes)

        # Send to Telegram
        bot_token = os.getenv("TELEGRAM_BOT_TOKEN")
        chat_id = os.getenv("TELEGRAM_CHAT_ID")
        if bot_token and chat_id:
            tg_success, tg_msg = send_reports_to_telegram(bot_token, chat_id, base_network, results, excel_filename, pdf_filename)
            if tg_success:
                flash("📊 Excel və PDF hesabatları Telegram-a göndərildi!", "success")
    except Exception as e:
        print(f"Report generation error: {e}")

    for generated in (excel_filename, pdf_filename):
        try:
            Path(generated).unlink(missing_ok=True)
        except OSError:
            pass
    session["results"] = results
    session["base_network"] = base_network
    session["design_source"] = "manual"

    # Clear previous AI design context when doing manual calculation
    session.pop("ai_design_description", None)
    session.pop("ai_design_notes", None)

    # Send Telegram text notification
    tg_success, tg_msg = send_telegram_report(results, base_network)
    if tg_success:
        flash("Telegram report sent!", "success")

    return render_template("result.html", **build_result_context(results, base_network, summary, t))


# =============================================================================
# NEW: Dedicated IPv6 Prefix Planner (the new IPv6 function)
# =============================================================================
@app.route("/ipv6", methods=["GET", "POST"])
def ipv6_planner():
    t = get_translations(get_lang())
    recs = get_ipv6_recommendations()

    if request.method == "GET":
        return render_template("ipv6.html", t=t, recs=recs, results=None)

    # POST
    base = request.form.get("base_prefix", "").strip()
    try:
        subnet_len = int(request.form.get("subnet_prefix", "64"))
    except:
        subnet_len = 64

    try:
        count = int(request.form.get("count", "4"))
    except:
        count = 4

    if not base:
        return render_template("ipv6.html", t=t, recs=recs, error="Please enter a base IPv6 prefix (e.g. 2001:db8::/48)")

    results, error = plan_ipv6_prefixes(base, subnet_len, count)

    if error:
        return render_template("ipv6.html", t=t, recs=recs, error=error)

    # Store for export / other pages
    session["ipv6_results"] = results
    session["ipv6_base"] = base

    # Compute nice stats for UI
    total_addrs = sum(r.get("total_ips", 0) for r in (results or []))
    summary = {
        "base": base,
        "subnet_size": subnet_len,
        "count": len(results) if results else 0,
        "total_addresses": total_addrs,
    }

    return render_template("ipv6.html", t=t, recs=recs, results=results, base=base, subnet_prefix=subnet_len, count=count, summary=summary)


# =============================================================================
# NEW: INTERVIEW PREP + PORTFOLIO (Student Career Features)
# =============================================================================

@app.route("/interview", methods=["GET", "POST"])
def interview_prep():
    t = get_translations(get_lang())
    categories = get_categories()

    if request.method == "GET":
        # Show mode selection + quick start
        return render_template("interview.html", t=t, categories=categories, questions=None, mode=None)

    mode = request.form.get("mode", "mixed")
    count = int(request.form.get("count", 8))

    if "start" in request.form:
        # Start a new session
        if mode == "ipv6":
            qs = get_random_questions(count, ["IPv6"])
        elif mode == "subnet":
            qs = get_random_questions(count, ["Subnetting", "VLSM"])
        elif mode == "design":
            qs = get_random_questions(count, ["Design", "Security"])
        else:
            qs = get_random_questions(count)

        session["interview_questions"] = qs
        session["interview_start"] = True
        return render_template("interview.html", t=t, categories=categories, questions=qs, mode=mode)

    # Grading submission
    questions = session.get("interview_questions", [])
    user_answers = {}
    for q in questions:
        user_answers[q["id"]] = request.form.get(f"ans_{q['id']}", "")

    result = grade_interview_attempt(questions, user_answers)

    # Track best score
    prev_best = session.get("interview_best_score", 0)
    if result["score_pct"] > prev_best:
        session["interview_best_score"] = result["score_pct"]

    # Save for portfolio
    session["last_interview"] = result

    return render_template("interview.html", t=t, categories=categories, result=result, questions=questions, mode=mode)


@app.route("/portfolio", methods=["GET", "POST"])
def portfolio_page():
    t = get_translations(get_lang())

    if request.method == "POST":
        username = request.form.get("name", get_username(session) or "IT Student")
        set_username(session, username)

    username = get_username(session) or "IT Student"
    portfolio_data = build_portfolio_data_from_session(session, username)

    # Generate HTML view
    portfolio_html = generate_portfolio_html(portfolio_data)

    # Optional PDF generation on demand
    pdf_bytes = None
    if request.args.get("download") == "pdf":
        pdf_bytes = generate_portfolio_pdf(portfolio_data)
        if pdf_bytes:
            return send_file(
                io.BytesIO(pdf_bytes),
                mimetype="application/pdf",
                as_attachment=True,
                download_name=f"{username.replace(' ', '_')}_Networking_Portfolio.pdf"
            )

    return render_template("portfolio.html", t=t, portfolio_html=portfolio_html, data=portfolio_data, username=username)


# =============================================================================
# IPAM - Lightweight IP Address Management (IT expert tool)
# =============================================================================
@app.route("/ipam")
def ipam_dashboard():
    t = get_translations(get_lang())
    query = request.args.get("q", "").strip()
    
    if query:
        subnets = search_subnets(query)
    else:
        subnets = get_all_subnets()
    
    summary = get_utilization_summary()
    
    # Export CSV
    if request.args.get("export"):
        import csv
        from io import StringIO
        si = StringIO()
        cw = csv.writer(si)
        cw.writerow(["CIDR", "Description", "Owner", "Source", "Registered"])
        for s in subnets:
            cw.writerow([
                s.get("cidr"), 
                s.get("description",""), 
                s.get("owner",""), 
                s.get("source",""),
                s.get("registered_at","")[:10]
            ])
        output = si.getvalue()
        return send_file(
            io.BytesIO(output.encode()),
            mimetype="text/csv",
            as_attachment=True,
            download_name="ipam_export.csv"
        )
    
    return render_template("ipam.html", t=t, subnets=subnets, summary=summary)


@app.route("/ipam/register", methods=["POST"])
def ipam_register():
    cidr = request.form.get("cidr", "").strip()
    description = request.form.get("description", "")
    owner = request.form.get("owner", "")
    tags_raw = request.form.get("tags", "")
    tags = [t.strip() for t in tags_raw.split(",") if t.strip()]
    
    result = register_subnet(cidr, description, owner, source="manual", tags=tags)
    
    if result.get("success"):
        flash("Subnet registered in IPAM successfully.", "success")
    else:
        flash(f"Failed: {result.get('error')}", "error")
    
    return redirect(url_for("ipam_dashboard"))


@app.route("/ipam/remove", methods=["POST"])
def ipam_remove():
    try:
        entry_id = int(request.form.get("id"))
        if remove_subnet(entry_id):
            flash("Entry removed from IPAM.", "success")
        else:
            flash("Entry not found.", "error")
    except:
        flash("Invalid request.", "error")
    return redirect(url_for("ipam_dashboard"))


# Add current design to IPAM (called from result pages)
@app.route("/ipam/add-current-plan", methods=["POST"])
def ipam_add_current():
    results = session.get("results", [])
    base = session.get("base_network", "Current Plan")
    if not results:
        flash("No current plan in session to add.", "error")
        return redirect(url_for("result_page"))
    
    res = add_plan_to_ipam(results, base_description=base)
    if res.get("added"):
        flash(f"Added {len(res['added'])} subnets to IPAM.", "success")
    if res.get("errors"):
        flash("Some conflicts or errors: " + "; ".join(res['errors'][:3]), "warning")
    return redirect(url_for("ipam_dashboard"))


# =============================================================================
# NEW: Interactive Study Notes for Memorization
# =============================================================================
NOTES_FILE = Path(__file__).resolve().parent / "data" / "my_notes.json"

def load_notes():
    if NOTES_FILE.exists():
        try:
            with open(NOTES_FILE, encoding="utf-8") as f:
                data = json.load(f)
                if data:
                    return data
        except:
            pass
    
    # Seed some useful starter notes for new users (great for memorization)
    return [
        {
            "id": 1001,
            "title": "OSPF DR/BDR Election",
            "topic": "routing",
            "content": "• DR elected on multi-access networks\n• Highest priority wins (default 1)\n• Tiebreaker = highest Router ID\n• BDR is backup\n• Other routers become DROTHER",
            "created": "2025-01-01",
            "updated": "2025-01-01"
        },
        {
            "id": 1002,
            "title": "IPv6 SLAAC vs DHCPv6",
            "topic": "ipv6",
            "content": "• SLAAC = stateless, no server needed\n• Uses RA messages from router\n• DHCPv6 = stateful, gives full control\n• Can combine SLAAC + DHCPv6 for DNS",
            "created": "2025-01-01",
            "updated": "2025-01-01"
        },
        {
            "id": 1003,
            "title": "VLSM Best Practices",
            "topic": "subnetting",
            "content": "• Always start with largest subnet first\n• Avoid overlapping ranges\n• Leave room for growth\n• Document everything",
            "created": "2025-01-01",
            "updated": "2025-01-01"
        }
    ]

def save_notes_to_file(notes_list):
    NOTES_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(NOTES_FILE, "w", encoding="utf-8") as f:
        json.dump(notes_list, f, indent=2, ensure_ascii=False)


@app.route("/notes", methods=["GET"])
def notes_page():
    t = get_translations(get_lang())
    # Load from file + merge with session if any
    notes = load_notes()
    # Also support session notes for current browser session
    session_notes = session.get("my_notes", [])
    # Simple merge by id (prefer file)
    note_ids = {n["id"] for n in notes}
    for sn in session_notes:
        if sn.get("id") not in note_ids:
            notes.append(sn)
    return render_template(
        "notes.html",
        t=t,
        topic_labels=TOPIC_LABELS,
        notes=notes
    )


@app.route("/notes/save", methods=["POST"])
def save_notes():
    data = request.get_json(silent=True) or {}
    notes_list = data.get("notes", [])
    # Save to file
    save_notes_to_file(notes_list)
    # Also keep in session
    session["my_notes"] = notes_list
    session.modified = True
    return jsonify({"success": True, "count": len(notes_list)})


@app.route("/topology")
def topology():
    # Retrieve current structural state from Flask session storage
    raw_results = session.get('results') or []
    results = [_normalize_result(r) for r in raw_results]
    base_network = session.get('base_network')

    if not results:
        flash("No active subnet calculations found. Please calculate subnets first.", "warning")
        return redirect(url_for('index'))

    # Calculate global metrics
    total_ips_available = 0
    total_ips_allocated = 0

    try:
        net_obj = ipaddress.ip_network(base_network, strict=False)
        total_ips_available = net_obj.num_addresses
    except Exception:
        total_ips_available = 0

    for res in results:
        # Accumulate total requested hosts + management footprint
        total_ips_allocated += int(res.get('usable', res.get('hosts_needed', 0)))

    wasted_ips = max(0, total_ips_available - total_ips_allocated)
    utilization_pct = round((total_ips_allocated / total_ips_available * 100), 1) if total_ips_available > 0 else 0

    # Generate infrastructure configuration file strings dynamically
    cisco_config_str = generate_cisco_config(results)
    juniper_config_str = generate_juniper_config(results)
    mikrotik_config_str = generate_mikrotik_config(results)

    metrics = {
        'total_available': total_ips_available,
        'total_allocated': total_ips_allocated,
        'wasted': wasted_ips,
        'utilization': utilization_pct
    }

    # Overlap Detection - check all subnets against each other
    conflict_detected = False
    conflict_info = []

    for i, res in enumerate(results):
        other_subnets = [r for j, r in enumerate(results) if i != j]
        prefix_str = str(res.get('prefix', '')).lstrip('/')
        new_subnet = f"{res['network_id']}/{prefix_str}"
        overlap_result = detect_subnet_overlaps(new_subnet, other_subnets)
        if overlap_result['has_conflict']:
            conflict_detected = True
            for cf in overlap_result['conflicting_with']:
                conflict_info.append({
                    'subnet': new_subnet,
                    'conflicts_with': cf['network'],
                    'department': res['department']
                })

    t = get_translations(get_lang())
    return render_template(
        'topology.html',
        results=results,
        base_network=base_network,
        metrics=metrics,
        cisco_config=cisco_config_str,
        juniper_config=juniper_config_str,
        mikrotik_config=mikrotik_config_str,
        conflict_detected=conflict_detected,
        conflict_info=conflict_info,
        subnet_graph_data=_build_subnet_graph_data(results),
        t=t
    )


@app.route("/result")
def result_page():
    raw = session.get("results", [])
    results = [_normalize_result(r) for r in raw]
    base_network = session.get("base_network", "")
    if not results:
        return "<script>location.href='/'</script>"
    summary = get_network_summary(base_network, results)
    t = get_translations(get_lang())
    return render_template("result.html", **build_result_context(results, base_network, summary, t))


@app.route("/ai", methods=["GET"])
def ai_page():
    results = session.get("results", [])
    t = get_translations(get_lang())
    return render_template("ai.html", results=results, t=t)


@app.route("/ai/ask", methods=["POST"])
def ai_ask():
    data = request.get_json()
    question = data.get("question", "").strip()
    results = session.get("results", [])

    if not question:
        return jsonify({"answer": "Question cannot be empty."})

    context = format_context_for_ai(results) if results else ""
    answer = ask_ai(question, context)

    return jsonify({"answer": answer})


@app.route("/ai/design", methods=["POST"])
def ai_design():
    """NEW: Natural Language → Professional VLSM Plan (the killer feature)"""
    description = request.form.get("description", "") or (request.get_json() or {}).get("description", "")
    description = description.strip()

    t = get_translations(get_lang())

    if len(description) < 10:
        flash("Please describe your network requirements in more detail.", "error")
        return redirect(url_for("index"))

    # Call the AI Designer
    plan = design_plan_from_description(description)

    if plan.get("error"):
        flash(f"AI Design failed: {plan['error']}", "error")
        return redirect(url_for("index"))

    base_network = plan["base_network"]
    departments = plan["departments"]
    design_notes = plan.get("design_notes", "")

    # Run VLSM using the improved engine (IPv4 + IPv6 support)
    if calculate_subnet_plan:
        results, error, _ver = calculate_subnet_plan(base_network, departments)
    else:
        results, error = calculate_vlsm(base_network, departments)

    if error:
        flash(f"AI generated a plan but VLSM failed: {error}. Try adjusting the description.", "error")
        return redirect(url_for("index"))

    # Build all the same artifacts as normal calculate
    summary = get_network_summary(base_network, results)
    summary["version"] = get_ip_version(base_network) or 4
    cisco = generate_cisco_config(results)
    juniper = generate_juniper_config(results)
    mikrotik = generate_mikrotik_config(results)
    acl = generate_acl_config(results)

    # Save everything to session (same as classic flow)
    session["results"] = results
    session["base_network"] = base_network
    session["design_source"] = "ai"
    session["ai_design_description"] = description
    session["ai_design_notes"] = design_notes

    # Generate reports
    try:
        safe = _safe_export_name(base_network, "report")
        excel_filename = f"exports/{safe}.xlsx"
        pdf_filename = f"exports/SubnetMaster_Audit_{safe.split('_', 1)[-1]}.pdf"
        notes = design_notes
        generate_excel(results, base_network, excel_filename, design_notes=notes)
        generate_engine_pdf(base_network, results, pdf_filename, design_notes=notes)
    except Exception as e:
        print(f"Report generation error in AI design: {e}")

    # Notify via Telegram (if configured)
    try:
        bot_token = os.getenv("TELEGRAM_BOT_TOKEN")
        chat_id = os.getenv("TELEGRAM_CHAT_ID")
        if bot_token and chat_id:
            send_reports_to_telegram(bot_token, chat_id, base_network, results, excel_filename, pdf_filename)
    except Exception as e:
        print(f"Telegram error: {e}")

    flash("🚀 AI successfully designed your network! Review the plan below.", "success")

    # Redirect to result page — the magic happens here
    return redirect(url_for("result_page"))


@app.route("/export/excel")
def export_excel():
    results = session.get("results", [])
    base_network = session.get("base_network", "")

    if not results:
        flash("No calculations found. Please calculate subnets first.", "warning")
        return redirect(url_for("index"))

    notes = session.get("ai_design_notes", "")
    safe_name = secure_filename(base_network.replace("/", "_")) or "network"
    excel_path = io.BytesIO()

    try:
        generate_excel(results, base_network, excel_path, design_notes=notes)
        excel_path.seek(0)
        return send_file(
            excel_path,
            download_name=f"SubnetMaster_Boss_Report_{safe_name}.xlsx",
            as_attachment=True,
            mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
    except Exception as e:
        flash(f"Excel export failed: {e}", "error")
        return redirect(url_for("result_page"))


@app.route("/api/conflict-radar", methods=["POST"])
def api_conflict_radar():
    data = request.get_json(silent=True) or {}
    base_network = (data.get("base_network") or "").strip()

    departments: dict[str, int] = {}
    for item in data.get("departments") or []:
        name = (item.get("name") or "").strip()
        try:
            count = int(item.get("count") or 0)
        except (TypeError, ValueError):
            count = 0
        if name and count > 0:
            departments[name] = count

    existing_raw = data.get("existing_subnets") or ""
    planned_results = None
    if data.get("use_current_plan"):
        planned_results = session.get("results") or []
        if not planned_results:
            return jsonify({"success": False, "error": get_ui_copy(get_lang())["required_plan"]}), 400
        base_network = session.get("base_network", "")
        departments = {r["department"]: r["required"] for r in planned_results}
    report = analyze_conflict_radar(base_network, departments, existing_raw, planned_results=planned_results)
    return jsonify({"success": True, **report})


@app.route("/api/ping", methods=["POST"])
def api_ping():
    data = request.get_json(silent=True) or {}
    host = (data.get("host") or "").strip()

    if not host:
        return jsonify({"success": False, "message": "Host is required."}), 400

    if not is_valid_ipv4(host):
        return jsonify({"success": False, "message": "Only valid IPv4 addresses are allowed."}), 400

    allowed_hosts = set()
    for r in session.get("results", []):
        for key in ("gateway", "network_id", "first_host", "last_host", "broadcast"):
            val = r.get(key)
            if val and is_valid_ipv4(str(val)):
                allowed_hosts.add(str(val))

    if allowed_hosts and host not in allowed_hosts:
        return jsonify({
            "success": False,
            "message": "Ping only allowed for IPs in your current subnet plan.",
        }), 403

    result = ping_host(host)
    return jsonify(result)


@app.route("/api/ping/gateways", methods=["POST"])
def api_ping_gateways():
    results = session.get("results", [])
    if not results:
        return jsonify({"success": False, "message": "No subnet plan loaded."}), 400

    tests = []
    for r in results:
        gw = str(r.get("gateway", ""))
        if not is_valid_ipv4(gw):
            continue
        ping_result = ping_host(gw, count=1)
        tests.append({
            "department": r.get("department", ""),
            "host": gw,
            "reachable": ping_result.get("reachable", False),
            "message": ping_result.get("message", ""),
            "latency_ms": ping_result.get("latency_ms"),
        })

    reachable = sum(1 for t in tests if t["reachable"])
    return jsonify({
        "success": True,
        "tests": tests,
        "summary": f"{reachable}/{len(tests)} gateways responded",
    })


@app.route("/export/pdf")
def export_pdf():
    results = session.get("results", [])
    base_network = session.get("base_network", "")

    if not results:
        flash("No calculations found. Please calculate subnets first.", "warning")
        return redirect(url_for('index'))

    summary = get_network_summary(base_network, results)
    cisco_config = generate_cisco_config(results)
    notes = session.get("ai_design_notes", "")

    pdf = generate_pdf(results, summary, cisco_config, base_network, design_notes=notes)

    return send_file(
        io.BytesIO(pdf),
        download_name=f"SubnetMaster_Report_{_safe_export_name(base_network, 'report')}.pdf",
        as_attachment=True,
        mimetype="application/pdf"
    )


# ============================================================
# ONE-CLICK NOC HANDOVER CAPSULE (ZIP) + Decision Ledger
# ============================================================
@app.route("/handover")
@app.route("/export/handover-zip")
def handover_package():
    """Download complete NOC handover ZIP (HLD, ledger, configs, checklist, IPAM)."""
    raw = session.get("results", [])
    results = [_normalize_result(r) for r in raw]
    base_network = session.get("base_network", "")

    if not results or not base_network:
        flash("Load or create a plan first (try the Demo button on homepage).", "error")
        return redirect(url_for("index"))

    meta = _design_meta_from_session()
    summary = get_network_summary(base_network, results)
    health = compute_health_score(results, base_network, summary)
    ledger = build_decision_ledger(
        base_network,
        results,
        design_notes=meta["design_notes"],
        design_description=meta["design_description"],
        source=meta["source"],
    )

    try:
        cisco = generate_cisco_config(results)
        juniper = generate_juniper_config(results)
        mikrotik = generate_mikrotik_config(results)
        acl = generate_acl_config(results)
    except Exception as e:
        cisco = f"! Error generating Cisco config: {e}\n"
        juniper = mikrotik = acl = f"# Error: {e}\n"

    policy_report = evaluate_policies(
        base_network, results, design_notes=meta["design_notes"]
    )
    change_ticket = build_change_ticket(
        base_network,
        results,
        summary=summary,
        policy_report=policy_report,
        design_notes=meta["design_notes"],
        design_description=meta["design_description"],
        source=meta["source"],
    )

    try:
        zip_bytes, filename = build_handover_zip(
            base_network,
            results,
            summary=summary,
            health=health,
            design_notes=meta["design_notes"],
            design_description=meta["design_description"],
            source=meta["source"],
            cisco=cisco,
            juniper=juniper,
            mikrotik=mikrotik,
            acl=acl,
            ledger=ledger,
            policy_report=policy_report,
            policy_md=policy_report_to_markdown(policy_report),
            change_ticket=change_ticket,
            change_ticket_md=change_ticket_to_markdown(change_ticket),
        )
    except Exception as e:
        flash(f"Handover ZIP failed: {e}", "error")
        return redirect(url_for("result_page"))

    return send_file(
        io.BytesIO(zip_bytes),
        mimetype="application/zip",
        as_attachment=True,
        download_name=filename,
    )


@app.route("/api/decision-ledger")
def api_decision_ledger():
    """JSON Decision Ledger for current plan (API / demos)."""
    raw = session.get("results", [])
    results = [_normalize_result(r) for r in raw]
    base_network = session.get("base_network", "")
    if not results or not base_network:
        return jsonify({"success": False, "error": "No plan in session"}), 404
    meta = _design_meta_from_session()
    ledger = build_decision_ledger(
        base_network,
        results,
        design_notes=meta["design_notes"],
        design_description=meta["design_description"],
        source=meta["source"],
    )
    return jsonify({"success": True, "ledger": ledger})


@app.route("/api/policy-report")
def api_policy_report():
    """JSON Policy-as-Code report for current plan."""
    raw = session.get("results", [])
    results = [_normalize_result(r) for r in raw]
    base_network = session.get("base_network", "")
    if not results or not base_network:
        return jsonify({"success": False, "error": "No plan in session"}), 404
    meta = _design_meta_from_session()
    report = evaluate_policies(
        base_network, results, design_notes=meta["design_notes"]
    )
    return jsonify({"success": True, "report": report})


@app.route("/api/change-ticket")
def api_change_ticket():
    """JSON ITIL-style change ticket for current plan."""
    raw = session.get("results", [])
    results = [_normalize_result(r) for r in raw]
    base_network = session.get("base_network", "")
    if not results or not base_network:
        return jsonify({"success": False, "error": "No plan in session"}), 404
    meta = _design_meta_from_session()
    summary = get_network_summary(base_network, results)
    policy_report = evaluate_policies(
        base_network, results, design_notes=meta["design_notes"]
    )
    ticket = build_change_ticket(
        base_network,
        results,
        summary=summary,
        policy_report=policy_report,
        design_notes=meta["design_notes"],
        design_description=meta["design_description"],
        source=meta["source"],
    )
    return jsonify({"success": True, "ticket": ticket})


@app.route("/export/change-ticket.md")
def export_change_ticket_md():
    """Download change ticket as Markdown."""
    raw = session.get("results", [])
    results = [_normalize_result(r) for r in raw]
    base_network = session.get("base_network", "")
    if not results or not base_network:
        flash("No plan loaded.", "error")
        return redirect(url_for("index"))
    meta = _design_meta_from_session()
    summary = get_network_summary(base_network, results)
    policy_report = evaluate_policies(
        base_network, results, design_notes=meta["design_notes"]
    )
    ticket = build_change_ticket(
        base_network,
        results,
        summary=summary,
        policy_report=policy_report,
        design_notes=meta["design_notes"],
        design_description=meta["design_description"],
        source=meta["source"],
    )
    md = change_ticket_to_markdown(ticket)
    return send_file(
        io.BytesIO(md.encode("utf-8")),
        mimetype="text/markdown; charset=utf-8",
        as_attachment=True,
        download_name=f"{ticket.get('ticket_id', 'change_ticket')}.md",
    )


@app.route("/cloud")
def cloud_page():
    """Cloud export configuration page"""
    results = session.get("results", [])
    base_network = session.get("base_network", "")

    if not results:
        flash("No calculations found. Please calculate subnets first.", "warning")
        return redirect(url_for('index'))

    t = get_translations(get_lang())
    return render_template("cloud.html", results=results, base_network=base_network, t=t)


@app.route("/export/cloud/aws/terraform")
def export_aws_terraform():
    """Export AWS Terraform configuration"""
    results = session.get("results", [])
    base_network = session.get("base_network", "")

    if not results:
        flash("No calculations found. Please calculate subnets first.", "warning")
        return redirect(url_for('index'))

    try:
        terraform_config = generate_aws_terraform(results, base_network)
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect('/cloud')

    return send_file(
        io.BytesIO(terraform_config.encode()),
        download_name=f"SubnetMaster_AWS_Terraform_{_safe_export_name(base_network, 'aws')}.tf",
        as_attachment=True,
        mimetype="application/x-terraform"
    )


@app.route("/export/cloud/aws/cloudformation")
def export_aws_cloudformation():
    """Export AWS CloudFormation configuration"""
    results = session.get("results", [])
    base_network = session.get("base_network", "")

    if not results:
        flash("No calculations found. Please calculate subnets first.", "warning")
        return redirect(url_for('index'))

    try:
        cf_config = generate_aws_cloudformation(results, base_network)
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect("/cloud")

    return send_file(
        io.BytesIO(cf_config.encode()),
        download_name=f"SubnetMaster_AWS_CloudFormation_{base_network.replace('/', '_')}.yaml",
        as_attachment=True,
        mimetype="application/x-yaml"
    )


# ==================== PACKET TRACER INTEGRATION ====================
@app.route("/export/pt/csv")
def export_pt_csv():
    results = session.get("results", [])
    base_network = session.get("base_network", "")
    if not results:
        flash("Calculate a plan first.", "warning")
        return redirect(url_for("index"))

    csv_content, _ = generate_packet_tracer_pack(results, base_network)
    return send_file(
        io.BytesIO(csv_content.encode()),
        download_name=f"PacketTracer_IPs_{base_network.replace('/', '_')}.csv",
        as_attachment=True,
        mimetype="text/csv"
    )


@app.route("/export/pt/guide")
def export_pt_guide():
    results = session.get("results", [])
    base_network = session.get("base_network", "")
    if not results:
        flash("Calculate a plan first.", "warning")
        return redirect(url_for("index"))

    _, guide = generate_packet_tracer_pack(results, base_network)
    return send_file(
        io.BytesIO(guide.encode()),
        download_name=f"PacketTracer_Deployment_Guide_{base_network.replace('/', '_')}.txt",
        as_attachment=True,
        mimetype="text/plain"
    )


@app.route("/export/pt/full")
def export_pt_full_pack():
    """Combined nice pack - returns a simple combined text for now"""
    results = session.get("results", [])
    base_network = session.get("base_network", "")
    if not results:
        flash("Calculate first", "warning")
        return redirect(url_for("index"))

    csv_c, guide = generate_packet_tracer_pack(results, base_network)
    cisco = generate_cisco_config(results)

    combined = "=== Packet Tracer IP Reference CSV ===\n\n" + csv_c + "\n\n"
    combined += "=== DEPLOYMENT GUIDE ===\n\n" + guide + "\n\n"
    combined += "=== CISCO CONFIG TO PASTE ===\n\n" + cisco

    return send_file(
        io.BytesIO(combined.encode()),
        download_name=f"PT_Full_Pack_{base_network.replace('/', '_')}.txt",
        as_attachment=True
    )


# ==================== REAL .PKT FILE GENERATOR ====================
@app.route("/export/pt/pkt")
def export_pt_pkt():
    results = session.get("results", [])
    base_network = session.get("base_network", "")
    design_notes = session.get("ai_design_notes", "")

    if not results:
        flash("Please calculate a subnet plan first.", "warning")
        return redirect(url_for("index"))

    pkt_result = generate_pkt_file(results, base_network, design_notes)

    if not pkt_result.get("success"):
        flash(f"PKT generation failed: {pkt_result.get('error')}", "error")
        return redirect(url_for("result_page"))

    return send_file(
        io.BytesIO(pkt_result["pkt_bytes"]),
        download_name=pkt_result["filename"],
        as_attachment=True,
        mimetype="application/octet-stream",
    )


# ==================== GOD-TIER PACKET TRACER LAB (ONE CLICK) ====================
@app.route("/export/pt/god-tier-lab")
def export_god_tier_pt_lab():
    results = session.get("results", [])
    base_network = session.get("base_network", "")
    design_notes = session.get("ai_design_notes", "")

    if not results:
        flash("Please calculate a subnet plan first.", "warning")
        return redirect(url_for("index"))

    cisco_config = generate_cisco_config(results)
    lab_data = generate_god_tier_pt_lab(results, base_network, design_notes, router_config=cisco_config)

    return send_file(
        io.BytesIO(lab_data["zip_bytes"]),
        download_name=lab_data["filename"],
        as_attachment=True,
        mimetype="application/zip"
    )


@app.route("/export/cloud/azure")
def export_azure_arm():
    """Export Azure ARM template"""
    results = session.get("results", [])
    base_network = session.get("base_network", "")

    if not results:
        flash("No calculations found. Please calculate subnets first.", "warning")
        return redirect(url_for('index'))

    try:
        arm_config = generate_azure_arm(results, base_network)
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect("/cloud")

    return send_file(
        io.BytesIO(arm_config.encode()),
        download_name=f"SubnetMaster_Azure_ARM_{base_network.replace('/', '_')}.json",
        as_attachment=True,
        mimetype="application/json"
    )


@app.route("/export/cloud/gcp")
def export_gcp():
    """Export GCP gcloud commands"""
    results = session.get("results", [])
    base_network = session.get("base_network", "")

    if not results:
        flash("No calculations found. Please calculate subnets first.", "warning")
        return redirect(url_for('index'))

    try:
        gcp_config = generate_gcp_compute(results, base_network)
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect("/cloud")

    return send_file(
        io.BytesIO(gcp_config.encode()),
        download_name=f"SubnetMaster_GCP_gcloud_{base_network.replace('/', '_')}.sh",
        as_attachment=True,
        mimetype="application/x-sh"
    )


# ==================== SOC OPERATIONS CENTER ====================
def _soc_assets():
    results = session.get("results")
    return assets_from_vlsm(results) if results else DEFAULT_ASSETS


@app.route("/soc")
def soc_dashboard():
    t = get_translations(get_lang())
    webhook_secret_configured = bool(os.getenv("SOC_WEBHOOK_SECRET", "").strip())
    debug = os.getenv("FLASK_DEBUG", "0").lower() in ("1", "true", "yes")
    return render_template(
        "soc_dashboard.html",
        t=t,
        lang=get_lang(),
        webhook_secret_configured=webhook_secret_configured,
        telegram_configured=soc_telegram_configured(),
        notifier_channels=get_configured_channels(),
        soc_settings=get_soc_settings(),
        soc_lab_mode=True,
        flask_debug=debug,
    )


@app.route("/api/soc/reset-demo", methods=["POST"])
def api_soc_reset_demo():
    """
    Reset SOC to a clean 5-alert lab baseline.
    Only available when FLASK_DEBUG=1 (local). Never expose on public prod.
    """
    debug = os.getenv("FLASK_DEBUG", "0").lower() in ("1", "true", "yes")
    if not debug:
        return jsonify({
            "success": False,
            "error": "SOC reset is only allowed when FLASK_DEBUG=1 (local lab).",
        }), 403
    result = reset_soc_demo_data(5)
    return jsonify({"success": True, **result})


@app.route("/api/soc/dashboard")
def api_soc_dashboard():
    severity = request.args.get("severity") or None
    status = request.args.get("status") or None
    assets = _soc_assets()
    metrics = get_dashboard_metrics(assets)
    alerts = get_alerts(status=status, severity=severity, limit=40)
    if not status:
        alerts = [a for a in alerts if a.get("status") not in ("resolved", "false_positive")]
    return jsonify({
        "success": True,
        "metrics": metrics,
        "alerts": alerts,
        "incidents": get_incidents(limit=10),
        "notifier": get_configured_channels(),
    })


@app.route("/api/soc/alerts")
def api_soc_alerts_list():
    return jsonify({
        "success": True,
        "alerts": get_alerts(
            status=request.args.get("status"),
            severity=request.args.get("severity"),
            limit=int(request.args.get("limit", 50)),
        ),
    })


@app.route("/api/soc/alerts/<alert_id>")
def api_soc_alert_detail(alert_id):
    alert = get_alert(alert_id)
    if not alert:
        return jsonify({"success": False, "error": "Alert not found"}), 404
    return jsonify({"success": True, "alert": alert, "playbooks": PLAYBOOKS})


@app.route("/api/soc/alerts/ingest", methods=["POST"])
def api_soc_ingest():
    secret = request.headers.get("X-SOC-Webhook-Secret") or request.args.get("secret")
    if not verify_webhook_secret(secret):
        return jsonify({"success": False, "error": "Unauthorized"}), 401

    payload = request.get_json(silent=True) or {}
    if not payload and request.form:
        payload = dict(request.form)
    if not payload:
        return jsonify({"success": False, "error": "Empty payload"}), 400

    alert = ingest_alert(payload, source=payload.get("source", "webhook"), assets=_soc_assets())
    return jsonify({"success": True, "alert": alert})


@app.route("/api/soc/alerts/<alert_id>/status", methods=["POST"])
def api_soc_alert_status(alert_id):
    data = request.get_json(silent=True) or {}
    status = data.get("status", "")
    updated = update_alert_status(alert_id, status, data.get("detail", ""))
    if not updated:
        return jsonify({"success": False, "error": "Invalid status or alert not found"}), 400
    return jsonify({"success": True, "alert": updated})


@app.route("/api/soc/incidents", methods=["GET", "POST"])
def api_soc_incidents():
    if request.method == "GET":
        return jsonify({"success": True, "incidents": get_incidents()})

    data = request.get_json(silent=True) or {}
    title = (data.get("title") or "Security incident").strip()
    alert_ids = data.get("alert_ids") or []
    if not alert_ids:
        return jsonify({"success": False, "error": "alert_ids required"}), 400
    incident = create_incident(title, alert_ids, data.get("severity", "high"))
    return jsonify({"success": True, "incident": incident})


@app.route("/api/soc/incidents/<incident_id>/status", methods=["POST"])
def api_soc_incident_status(incident_id):
    data = request.get_json(silent=True) or {}
    updated = update_incident(incident_id, data.get("status", ""))
    if not updated:
        return jsonify({"success": False, "error": "Invalid status or incident not found"}), 400
    return jsonify({"success": True, "incident": updated})


@app.route("/api/soc/playbooks/<playbook_id>/run", methods=["POST"])
def api_soc_run_playbook(playbook_id):
    data = request.get_json(silent=True) or {}
    alert_id = data.get("alert_id", "")
    if not alert_id:
        return jsonify({"success": False, "error": "alert_id required"}), 400
    dashboard_url = request.url_root.rstrip("/") + "/soc"
    result = run_playbook(playbook_id, alert_id, dashboard_url=dashboard_url)
    status = 200 if result.get("success") else 400
    return jsonify(result), status


@app.route("/api/soc/alerts/search")
def api_soc_search():
    q = request.args.get("q", "")
    return jsonify({"success": True, "alerts": search_alerts(q)})


@app.route("/api/soc/settings", methods=["GET", "POST"])
def api_soc_settings():
    if request.method == "GET":
        return jsonify({
            "success": True,
            "settings": get_soc_settings(),
            "telegram_configured": soc_telegram_configured(),
            "notifier": get_configured_channels(),
        })
    data = request.get_json(silent=True) or {}
    updated = save_soc_settings(data)
    return jsonify({"success": True, "settings": updated})


@app.route("/api/soc/telegram/test", methods=["POST"])
def api_soc_telegram_test():
    # SOC Telegram connection and alert messages have been disabled.
    result = send_test_notification()
    result["note"] = "SOC Telegram alerts and connection are stopped (see soc_telegram.py)"
    status = 200 if result.get("success") else 400
    return jsonify(result), status


# ==================== NEW: MULTI-CHANNEL SOC NOTIFIER ====================
@app.route("/api/soc/notifications")
def api_soc_notifications():
    """Return recent in-app SOC notifications."""
    limit = int(request.args.get("limit", 30))
    unread = request.args.get("unread") == "true"
    return jsonify({
        "success": True,
        "notifications": get_notifications(limit=limit, unread_only=unread),
        "channels": get_configured_channels(),
    })


@app.route("/api/soc/notifications/<notif_id>/read", methods=["POST"])
def api_soc_mark_read(notif_id):
    ok = mark_notification_read(notif_id)
    return jsonify({"success": ok})


@app.route("/api/soc/notify/test", methods=["POST"])
def api_soc_notify_test():
    """Test the new multi-channel notifier."""
    test_alert = {
        "id": "TEST-NOTIF-" + os.urandom(3).hex(),
        "severity": "high",
        "title": "Manual Test Notification",
        "device": "Test-Router",
        "ip": "192.0.2.1",
        "risk_score": 82,
        "description": "This is a test of the new SOC multi-channel notifier (webhook / email / in-app).",
    }
    result = send_soc_notification(test_alert, dashboard_url=request.url_root.rstrip("/") + "/soc")
    return jsonify({"success": True, "result": result, "channels": get_configured_channels()})


@app.route("/api/soc/simulate", methods=["POST"])
def api_soc_simulate():
    created = simulate_demo_alerts(1)
    return jsonify({"success": True, "alerts": created})


@app.route("/api/soc/scan-pkt", methods=["POST"])
def api_soc_scan_pkt():
    """Upload .pkt → security score + findings → optional SOC alerts."""
    pkt_file = request.files.get("pkt_file")
    if not pkt_file or not pkt_file.filename:
        return jsonify({"success": False, "error": "No .pkt file uploaded."}), 400

    # SECURITY: sanitize uploaded filename
    safe_pkt_name = secure_filename(pkt_file.filename) or "upload.pkt"
    if not safe_pkt_name.lower().endswith((".pkt", ".zip")):
        return jsonify({"success": False, "error": "Only .pkt files allowed."}), 400

    pkt_bytes = pkt_file.read()
    if not pkt_bytes:
        return jsonify({"success": False, "error": "Empty file."}), 400

    ingest = request.form.get("ingest_alerts", "true").lower() in ("1", "true", "yes")
    result = scan_pkt_security(
        pkt_bytes,
        ingest_soc_alerts=ingest,
        lang=get_lang(),
        filename=safe_pkt_name,
        username=get_username(session) or "",
    )
    status = 200 if result.get("success") else 400
    return jsonify(result), status


@app.route("/api/soc/scan-history")
def api_soc_scan_history():
    return jsonify({"success": True, "scans": get_scan_history()})


# ===================== TEACHER MODE — ENHANCED PKT ANALYSIS =====================

@app.route("/teacher/pkt-analyze", methods=["POST"])
def teacher_pkt_analyze():
    """
    Teacher Mode: Upload .pkt → returns detailed device-by-device analysis.
    Uses enhanced parser (interfaces + security posture).
    """
    pkt_file = request.files.get("pkt_file")
    if not pkt_file or not pkt_file.filename:
        return jsonify({"success": False, "error": "No .pkt file uploaded."}), 400

    safe_name = secure_filename(pkt_file.filename) or "lab.pkt"
    pkt_bytes = pkt_file.read()

    try:
        xml_bytes = decrypt_pkt_bytes(pkt_bytes)
        topology = parse_topology(xml_bytes)
        scan_result = scan_pkt_security(pkt_bytes, ingest_soc_alerts=False, lang=get_lang())
    except Exception as e:
        return jsonify({"success": False, "error": f"Failed to parse .pkt: {str(e)}"}), 400

    # Build clean device summary for Teacher UI
    devices = []
    for dev_type in ["routers", "switches", "pcs"]:
        for d in topology.get(dev_type, []):
            devices.append({
                "type": dev_type[:-1],  # router / switch / pc
                "name": d.get("name"),
                "model": d.get("model"),
                "interfaces": d.get("interfaces", []),
                "security": d.get("security", {}),
            })

    return jsonify({
        "success": True,
        "filename": safe_name,
        "summary": {
            "routers": len(topology.get("routers", [])),
            "switches": len(topology.get("switches", [])),
            "pcs": len(topology.get("pcs", [])),
        },
        "devices": devices,
        "findings": scan_result.get("findings", []),
        "score": scan_result.get("score"),
        "grade": scan_result.get("grade"),
    })


@app.route("/api/soc/scan-history/<scan_id>")
def api_soc_scan_detail(scan_id):
    scan = get_scan(scan_id)
    if not scan:
        return jsonify({"success": False, "error": "Scan not found"}), 404
    return jsonify({"success": True, "scan": scan})


@app.route("/api/soc/scan-history/<scan_id>/hardening.txt")
def api_soc_scan_hardening_txt(scan_id):
    script = export_hardening_script(scan_id)
    if not script:
        return jsonify({"success": False, "error": "Scan not found"}), 404
    return send_file(
        io.BytesIO(script.encode()),
        download_name=f"SubnetMaster_Hardening_{scan_id}.txt",
        as_attachment=True,
        mimetype="text/plain",
    )


@app.route("/api/soc/scan-history/<scan_id>/report.pdf")
def api_soc_scan_pdf(scan_id):
    scan = get_scan(scan_id)
    if not scan:
        flash("Scan not found.", "error")
        return redirect(url_for("soc_dashboard"))
    pdf = generate_pkt_scan_pdf(scan, organization=get_username(session) or "SubnetMaster AI")
    return send_file(
        io.BytesIO(pdf),
        download_name=f"SubnetMaster_PKT_Audit_{scan_id}.pdf",
        as_attachment=True,
        mimetype="application/pdf",
    )


@app.route("/api/soc/scan-history/<scan_id>/red-team", methods=["POST"])
def api_soc_scan_red_team(scan_id):
    scan = get_scan(scan_id)
    if not scan:
        return jsonify({"success": False, "error": "Scan not found"}), 404
    alerts = simulate_red_team(
        scan.get("findings", []),
        scan.get("devices", {}),
        device_ip_map=scan.get("device_ip_map"),
        assets=_soc_assets(),
    )
    return jsonify({"success": True, "alerts_created": len(alerts), "alerts": alerts})


@app.route("/soc/report/pdf")
def soc_ndr_pdf():
    results = session.get("results")
    base_network = session.get("base_network", "")
    summary = get_network_summary(base_network, results) if results and base_network else {}
    health = compute_health_score(results, base_network, summary) if results else None
    assets = _soc_assets()
    username = get_username(session) or "Network Operations"

    pdf_bytes = generate_ndr_pdf(
        base_network=base_network,
        results=results,
        health=health,
        assets=assets,
        organization=f"{username} / SubnetMaster AI",
    )
    fname = f"SubnetMaster_NDR_{_safe_export_name(base_network, 'NDR')}.pdf"
    return send_file(
        io.BytesIO(pdf_bytes),
        download_name=fname,
        as_attachment=True,
        mimetype="application/pdf",
    )


# ==================== TEACHER MODE ====================
@app.route("/teacher")
@app.route("/lab-check")
def teacher_mode_page():
    t = get_translations(get_lang())
    lang = get_lang()
    challenges = get_all_challenges()
    selected_challenge = request.args.get("challenge")
    session_results = session.get("results")
    session_base = session.get("base_network", "")
    return render_template(
        "teacher_mode.html",
        t=t,
        lang=lang,
        challenges=challenges,
        selected_challenge=selected_challenge,
        session_results=session_results,
        session_base=session_base,
    )


@app.route("/api/labs/analyze", methods=["POST"])
def api_lab_analyze():
    upload = request.files.get("pkt_file")
    if not upload or not (upload.filename or "").lower().endswith(".pkt"):
        return jsonify(success=False, error=".pkt faylı seçin. / Select a .pkt file."), 400
    mode = request.form.get("mode", "diagnostic")
    if mode not in ("diagnostic", "reference", "rubric"):
        return jsonify(success=False, error="Unknown analysis mode."), 400
    reference, rubric = None, None
    if mode == "reference":
        reference_upload = request.files.get("reference_file")
        if not reference_upload or not (reference_upload.filename or "").lower().endswith(".pkt"):
            return jsonify(success=False, error="Müəllimin düzgün .pkt faylını əlavə edin. / Add the correct reference .pkt file."), 400
        reference = reference_upload.read()
    if mode == "rubric":
        rubric_upload = request.files.get("rubric_file")
        if not rubric_upload or not (rubric_upload.filename or "").lower().endswith(".json"):
            return jsonify(success=False, error="Qiymətləndirmə qaydaları üçün JSON faylı seçin. / Select a JSON rubric."), 400
        raw = rubric_upload.read(65537)
        if len(raw) > 65536:
            return jsonify(success=False, error="Rubric maximum: 64 KB."), 400
        try:
            document = json.loads(raw)
            rubric = document["rules"]
        except (ValueError, KeyError, TypeError):
            return jsonify(success=False, error='JSON format: {"rules": [...]}'), 400
    try:
        report = analyze_lab(upload.read(), reference=reference, rubric=rubric)
    except ValueError as exc:
        return jsonify(success=False, error=str(exc)), 400
    except Exception:
        return jsonify(success=False, error="Fayl oxunmadı. Packet Tracer-də standart .pkt kimi yenidən saxlayın. Zədələnmiş və dəstəklənməyən formatlar qiymətləndirilmir. / Unable to read this lab. Re-save as a standard .pkt; unsupported or corrupt files cannot be graded."), 400
    report["filename"] = secure_filename(upload.filename) or "lab.pkt"
    from workspace_extension import save_lab_report
    report = save_lab_report(report)
    return jsonify(report)


@app.route("/labs/rubric-example.json")
def lab_rubric_example():
    example = {"rules": [
        {"type": "device", "device": "R1", "kind": "router", "points": 10, "title": "Router R1"},
        {"type": "interface_ipv4", "device": "R1", "interface": "GigabitEthernet0/0", "ip": "192.168.10.1", "mask": "255.255.255.0", "shutdown": False, "points": 30},
        {"type": "endpoint_ipv4", "device": "PC0", "nic": 0, "ip": "192.168.10.10", "mask": "255.255.255.0", "gateway": "192.168.10.1", "points": 30},
        {"type": "vlans", "device": "SW1", "vlans": [10, 20], "points": 20},
        {"type": "config_contains", "device": "R1", "commands": ["ip ssh version 2"], "points": 10},
    ]}
    return send_file(io.BytesIO(json.dumps(example, indent=2).encode()), mimetype="application/json", as_attachment=True, download_name="lab-rubric-example.json")


@app.errorhandler(413)
def upload_too_large(error):
    if request.path.startswith("/api/"):
        return jsonify(success=False, error="Yüklənən faylların cəmi 8 MB-dan böyükdür. / Total upload limit is 8 MB."), 413
    return "Upload limit: 8 MB.", 413


@app.route("/api/teacher/analyze", methods=["POST"])
def api_teacher_analyze():
    lang = get_lang()
    pkt_file = request.files.get("pkt_file")
    if not pkt_file or not pkt_file.filename:
        return jsonify({"success": False, "error": "No .pkt file uploaded."}), 400

    # SECURITY
    safe_name = secure_filename(pkt_file.filename) or "lab.pkt"
    pkt_bytes = pkt_file.read()
    if not pkt_bytes:
        return jsonify({"success": False, "error": "Empty file."}), 400

    reference_source = (request.form.get("reference_source") or "auto").strip()
    expected_results = None
    base_network = None
    tasks = None
    expected_hostname = None

    if reference_source == "session":
        expected_results = session.get("results")
        base_network = session.get("base_network")
    elif reference_source.startswith("challenge:"):
        challenge_id = reference_source.split(":", 1)[1]
        challenge = get_challenge(challenge_id)
        if not challenge:
            return jsonify({"success": False, "error": "Challenge not found."}), 404
        expected_results = challenge["expected_results"]
        base_network = challenge["base_network"]
        tasks = challenge["tasks"]
        for task in challenge["tasks"]:
            if task.get("check") == "hostname":
                expected_hostname = task.get("expected")
                break

    result = analyze_teacher_mode(
        pkt_bytes,
        expected_results=expected_results,
        base_network=base_network,
        tasks=tasks,
        expected_hostname=expected_hostname,
        lang=lang,
    )
    status = 200 if result.get("success") else 400
    return jsonify(result), status


# ==================== PACKET TRACER CHALLENGES ====================
@app.route("/challenges")
def challenges_dashboard():
    t = get_translations(get_lang())
    challenges = get_all_challenges()
    progress = session.get("challenge_progress", {})
    recent_shares = list_recent_shares("pt_challenge", limit=8)
    return render_template(
        "challenges.html",
        challenges=challenges,
        progress=progress,
        leaderboard=get_leaderboard(session),
        global_pt_board=get_global_pt(limit=15),
        recent_shares=recent_shares,
        t=t,
    )


@app.route("/challenges/<challenge_id>")
def challenge_play(challenge_id):
    t = get_translations(get_lang())
    challenge = get_challenge(challenge_id)
    if not challenge:
        flash("Challenge not found.", "error")
        return redirect(url_for("challenges_dashboard"))

    init_session_progress(session, challenge_id)
    progress = session.get("challenge_progress", {}).get(challenge_id, {})
    public_tasks = get_public_tasks(challenge)

    return render_template(
        "challenge_play.html",
        challenge=challenge,
        tasks=public_tasks,
        progress=progress,
        expected_results=challenge["expected_results"],
        t=t,
    )


@app.route("/challenges/<challenge_id>/starter-pkt")
def challenge_starter_pkt(challenge_id):
    challenge = get_challenge(challenge_id)
    if not challenge:
        flash("Challenge not found.", "error")
        return redirect(url_for("challenges_dashboard"))

    pkt_result = generate_challenge_starter_pkt(
        challenge["expected_results"],
        challenge_id,
    )
    if not pkt_result.get("success"):
        flash(f"Starter lab failed: {pkt_result.get('error')}", "error")
        return redirect(url_for("challenge_play", challenge_id=challenge_id))

    return send_file(
        io.BytesIO(pkt_result["pkt_bytes"]),
        download_name=pkt_result["filename"],
        as_attachment=True,
        mimetype="application/octet-stream",
    )


@app.route("/challenges/<challenge_id>/grade", methods=["POST"])
def challenge_grade(challenge_id):
    challenge = get_challenge(challenge_id)
    if not challenge:
        return jsonify({"success": False, "error": "Challenge not found."}), 404

    form_answers = {
        k: v for k, v in request.form.items()
        if k != "pkt_file"
    }

    pkt_file = request.files.get("pkt_file")
    pkt_bytes = None
    if pkt_file and pkt_file.filename:
        safe = secure_filename(pkt_file.filename)
        pkt_bytes = pkt_file.read() if safe else None

    if pkt_bytes:
        grade_result = grade_pkt_submission(pkt_bytes, challenge, form_answers)
    else:
        grade_result = grade_form_only(challenge, form_answers)
        if grade_result.get("success"):
            empty_pkt_tasks = [
                t for t in challenge["tasks"]
                if t["check"] not in ("vlsm_answer", "vlsm_prefixes", "vlsm_all_prefixes")
            ]
            if empty_pkt_tasks:
                return jsonify({
                    "success": False,
                    "error": "Upload your configured .pkt file to grade device tasks.",
                    "partial": grade_result,
                }), 400

    if not grade_result.get("success"):
        return jsonify(grade_result), 400

    score_info = add_points(
        session,
        grade_result["round_score"],
        grade_result["task_results"],
        challenge_id,
    )

    username = get_username(session)
    post_pt_score(username, challenge, {**grade_result, **score_info})
    share_record = share_from_challenge(challenge, {**grade_result, **score_info}, username)
    base = request.url_root.rstrip("/")
    return jsonify({
        "success": True,
        **grade_result,
        **score_info,
        "share_id": share_record["id"],
        "share_url": f"{base}/share/{share_record['id']}",
    })


@app.route("/api/share", methods=["POST"])
def api_create_share():
    data = request.get_json(silent=True) or {}
    share_type = data.get("type", "ccna")
    player_name = data.get("player_name", "") or get_username(session)

    if share_type == "ccna":
        if data.get("from_session"):
            summary = session.get("ccna_last_summary")
            if not summary:
                return jsonify({"success": False, "error": "No quiz result to share."}), 400
            if player_name:
                record = share_from_ccna_summary(summary, player_name)
            elif summary.get("share_id"):
                record = get_share(summary["share_id"]) or share_from_ccna_summary(summary, player_name)
            else:
                record = share_from_ccna_summary(summary, player_name)
                summary["share_id"] = record["id"]
                session["ccna_last_summary"] = summary
                session.modified = True
        else:
            payload = data.get("payload")
            if not payload:
                return jsonify({"success": False, "error": "Missing payload."}), 400
            record = create_share("ccna", payload, player_name)
    elif share_type == "pt_challenge":
        challenge_id = data.get("challenge_id")
        payload = data.get("payload")
        if challenge_id:
            challenge = get_challenge(challenge_id)
            if not challenge:
                return jsonify({"success": False, "error": "Challenge not found."}), 404
            record = share_from_challenge(challenge, payload or {}, player_name)
        elif payload:
            record = create_share("pt_challenge", payload, player_name)
        else:
            return jsonify({"success": False, "error": "Missing challenge data."}), 400
    else:
        return jsonify({"success": False, "error": "Invalid share type."}), 400

    base = request.url_root.rstrip("/")
    card_data = {"type": record["type"], "player_name": record["player_name"], **record["payload"]}
    return jsonify({
        "success": True,
        "share_id": record["id"],
        "share_url": f"{base}/share/{record['id']}",
        "player_name": record["player_name"],
        "card_data": card_data,
    })


@app.route("/share/<token>")
def share_public(token):
    share = get_share(token)
    if not share:
        flash("Share link expired or not found.", "error")
        return redirect(url_for("index"))
    t = get_translations(get_lang())
    base = request.url_root.rstrip("/")
    og = share_og_meta(share, base)
    beat_url = ccna_beat_url(share.get("payload", {}).get("mode", "")) if share.get("type") == "ccna" else None
    return render_template("share_result.html", share=share, og=og, beat_url=beat_url, t=t)


@app.route("/share/<token>/og.png")
def share_og_image(token):
    share = get_share(token)
    if not share:
        return "Not found", 404
    return send_file(
        io.BytesIO(generate_og_image_png(share)),
        mimetype="image/png",
        max_age=86400,
    )


@app.route("/api/username", methods=["GET", "POST"])
def api_username():
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        name = set_username(session, data.get("username", ""))
        session.modified = True
        return jsonify({"success": True, "username": name})
    return jsonify({"username": get_username(session)})


@app.route("/api/shares/recent")
def api_recent_shares():
    share_type = request.args.get("type")
    return jsonify({"shares": list_recent_shares(share_type, limit=12)})


@app.route("/api/challenges/leaderboard")
def api_challenge_leaderboard():
    return jsonify({"leaderboard": get_leaderboard(session)})


# ==================== CCNA 200-301 EXAM PREP ====================
def _load_ccna_labs():
    labs_path = os.path.join(os.path.dirname(__file__), "data", "ccna_labs.json")
    if os.path.exists(labs_path):
        import json as _json
        with open(labs_path, encoding="utf-8") as f:
            return _json.load(f)
    return {"labs": []}


@app.route("/ccna")
def ccna_prep():
    t = get_translations(get_lang())
    stats = get_stats()
    full_bank_path = os.path.join("data", "ccna_full_bank.json")
    if os.path.exists(full_bank_path):
        import json as _json
        with open(full_bank_path, encoding="utf-8") as f:
            stats["full_bank_count"] = _json.load(f).get("question_count", 300)
    else:
        stats["full_bank_count"] = stats.get("total_questions", 100)
    history = session.get("ccna_history", [])
    analytics = analyze_attempts(session)

    # NEW learning data
    domain_mastery = calculate_domain_mastery(session)
    study_plan = generate_study_plan(session)
    mistake_count = len(get_mistake_questions(session, limit=50))
    academy = build_academy_view(
        [get_module(module["id"]) for module in get_all_modules()],
        stats, _load_ccna_labs().get("labs", []), session,
    )

    return render_template(
        "ccna_prep.html",
        stats=stats,
        history=history,
        analytics=analytics,
        best_score=session.get("ccna_best_score", 0),
        topic_labels=TOPIC_LABELS,
        modules=get_all_modules(),
        curriculum_progress=get_curriculum_progress(session),
        adaptive_stats=get_adaptive_stats(session),
        lab_count=len(_load_ccna_labs().get("labs", [])),
        domain_mastery=domain_mastery,
        study_plan=study_plan,
        mistake_count=mistake_count,
        academy=academy,
        t=t,
    )


@app.route("/ccna/start", methods=["POST"])
def ccna_start():
    mode = request.form.get("mode", "practice")
    topic = request.form.get("topic") or None
    if topic == "all":
        topic = None
    if mode == "topic":
        mode = "practice"

    session.pop("ccna_last_summary", None)

    # NEW: Special handling for powerful learning modes
    if mode == "exam":
        # Use new exam simulator function with balanced CCNA domains
        exam_qs = get_exam_simulator_questions(20)  # Fixed: 20 random questions as requested
        start_quiz_session(session, mode="exam", count=len(exam_qs))
        # Override with balanced questions
        quiz = session.get("ccna_quiz", {})
        quiz["question_ids"] = [q.get("quiz_id") or q.get("id") for q in exam_qs if q.get("quiz_id") or q.get("id")]
        quiz["time_limit_sec"] = 45 * 60  # Realistic ~45 min for practice exam
        save_session_key(session, "ccna_quiz", quiz)

    elif mode == "review":
        # NEW: Mistakes review mode
        mistakes = get_mistake_questions(session, limit=12)
        if not mistakes:
            # fallback to normal practice
            start_quiz_session(session, mode="practice", topic=topic)
        else:
            start_quiz_session(session, mode="review", count=len(mistakes))
            quiz = session.get("ccna_quiz", {})
            quiz["question_ids"] = [q.get("quiz_id") or q.get("id") for q in mistakes if q.get("quiz_id") or q.get("id")]
            save_session_key(session, "ccna_quiz", quiz)
    else:
        start_quiz_session(session, mode=mode, topic=topic)

    return redirect(url_for("ccna_quiz"))


@app.route("/ccna/quiz")
def ccna_quiz():
    t = get_translations(get_lang())
    quiz = session.get("ccna_quiz")
    if not quiz or not quiz.get("started"):
        return redirect(url_for("ccna_prep"))

    if quiz.get("finished"):
        summary = session.get("ccna_last_summary", {})
        base = request.url_root.rstrip("/")
        share_url = f"{base}/share/{summary['share_id']}" if summary.get("share_id") else None
        return render_template(
            "ccna_quiz.html",
            finished=True,
            summary=summary,
            share_url=share_url,
            t=t,
        )

    question = get_current_question(session)
    progress = get_quiz_progress(session)
    timer = get_quiz_timer_info(session)
    return render_template(
        "ccna_quiz.html",
        question=question,
        progress=progress,
        timer=timer,
        finished=False,
        t=t,
    )


@app.route("/ccna/answer", methods=["POST"])
def ccna_answer():
    data = request.get_json(silent=True) or {}
    quiz_id = int(data.get("quiz_id", 0))
    answer = data.get("answer", "")
    result = submit_answer(session, quiz_id, answer)
    session.modified = True
    return jsonify(result)


@app.route("/ccna/next", methods=["POST"])
def ccna_next():
    result = next_question(session)
    session.modified = True
    if result.get("finished"):
        return jsonify({"success": True, "finished": True, "redirect": url_for("ccna_quiz")})
    return jsonify(result)


@app.route("/ccna/finish", methods=["POST"])
def ccna_finish():
    summary = finish_quiz(session)
    return jsonify({"success": True, "summary": summary, "redirect": url_for("ccna_quiz")})


@app.route("/ccna/learn")
def ccna_learn():
    t = get_translations(get_lang())
    return render_template(
        "ccna_learn.html",
        modules=get_all_modules(),
        progress=get_curriculum_progress(session),
        t=t,
    )


@app.route("/ccna/learn/<module_id>")
def ccna_learn_module(module_id):
    t = get_translations(get_lang())
    module = get_module(module_id)
    if not module:
        flash("Module not found.", "error")
        return redirect(url_for("ccna_learn"))
    labs_data = _load_ccna_labs()
    module_labs = [l for l in labs_data.get("labs", []) if l.get("module") == module_id]
    completed = session.get("ccna_curriculum_progress", {}).get(module_id, [])
    return render_template(
        "ccna_learn_module.html",
        module=module,
        module_labs=module_labs,
        completed_steps=completed,
        t=t,
    )


@app.route("/ccna/learn/<module_id>/complete/<step_id>", methods=["POST"])
def ccna_complete_step(module_id, step_id):
    mark_step_complete(session, module_id, step_id)
    return jsonify({"success": True})


@app.route("/ccna/labs")
def ccna_labs():
    t = get_translations(get_lang())
    labs_data = _load_ccna_labs()
    by_module = {}
    for lab in labs_data.get("labs", []):
        by_module.setdefault(lab.get("module", "general"), []).append(lab)
    return render_template(
        "ccna_labs.html",
        labs=labs_data.get("labs", []),
        by_module=by_module,
        modules=get_all_modules(),
        t=t,
    )


@app.route("/ccna/adaptive")
def ccna_adaptive():
    t = get_translations(get_lang())
    topic = request.args.get("topic") or None
    if request.args.get("new") == "1":
        init_adaptive_session(session, topic=topic, reset=True)
        question = get_next_adaptive_question(session)
    else:
        init_adaptive_session(session, topic=topic)
        question = get_current_adaptive_question(session)
        if not question:
            question = get_next_adaptive_question(session)
    stats = get_adaptive_stats(session)
    return render_template(
        "ccna_adaptive.html",
        question=question,
        stats=stats,
        timer_started_at=stats.get("started_at"),
        t=t,
    )


@app.route("/ccna/adaptive/answer", methods=["POST"])
def ccna_adaptive_answer_route():
    data = request.get_json(silent=True) or {}
    result = submit_adaptive_answer(session, data.get("answer", ""))
    if result.get("success"):
        session.modified = True
    return jsonify(result)


def _enrich_leaderboard(session, mode_filter=None):
    analytics = analyze_attempts(session)
    vs_by_id = {a["id"]: a.get("vs_previous") for a in analytics.get("attempts", [])}
    board = []
    for entry in get_ccna_leaderboard(session, mode=mode_filter):
        entry = dict(entry)
        entry["vs_previous"] = vs_by_id.get(entry["id"])
        board.append(entry)
    return board, analytics


@app.route("/ccna/leaderboard")
def ccna_leaderboard_page():
    t = get_translations(get_lang())
    mode_filter = request.args.get("mode") or None
    leaderboard, analytics = _enrich_leaderboard(session, mode_filter)
    recent_shares = list_recent_shares("ccna", limit=6)
    return render_template(
        "ccna_leaderboard.html",
        leaderboard=leaderboard,
        analytics=analytics,
        mode_filter=mode_filter,
        recent_shares=recent_shares,
        global_board=get_global_ccna(mode=mode_filter, limit=25),
        t=t,
    )


# ==================== HR PORTAL & VERIFIED ENGINEER ====================
# Paid / Business feature for companies to browse verified candidates.

@app.route("/hr")
@app.route("/hr-portal")
def hr_portal():
    """HR / Company portal - browse open-to-work verified engineers."""
    t = get_translations(get_lang())
    candidates = get_open_candidates(limit=100)

    # Simple "paid" simulation banner
    is_demo_hr = request.args.get("demo") == "1"

    return render_template(
        "hr_portal.html",
        t=t,
        candidates=candidates,
        is_demo_hr=is_demo_hr,
        total_candidates=len(candidates),
    )


@app.route("/hr/candidate/<username>")
def hr_candidate_profile(username: str):
    """Detailed verified profile for HR view."""
    t = get_translations(get_lang())
    report = get_candidate_full_report(username)
    if not report:
        flash("Candidate not found.", "error")
        return redirect(url_for("hr_portal"))

    return render_template(
        "hr_portal.html",  # reuse or create dedicated later
        t=t,
        single_candidate=report,
        is_detail=True,
    )


@app.route("/api/profile/job-seeking", methods=["POST"])
def api_set_job_seeking():
    """Toggle 'İş axtarıram' / Open to Work for the current user."""
    data = request.get_json(silent=True) or {}
    open_to_work = bool(data.get("open_to_work", False))
    profile = set_job_seeking(session, open_to_work)
    return jsonify({
        "success": True,
        "open_to_work": open_to_work,
        "username": get_username(session),
        "profile": profile,
    })


@app.route("/api/hr/candidates")
def api_hr_candidates():
    """JSON API for HR tools (future external integration)."""
    candidates = get_open_candidates(limit=200)
    return jsonify({
        "success": True,
        "count": len(candidates),
        "candidates": candidates,
    })


@app.route("/api/ccna/leaderboard")
def api_ccna_leaderboard():
    mode = request.args.get("mode") or None
    return jsonify({
        "leaderboard": get_ccna_leaderboard(session, mode=mode),
        "analytics": analyze_attempts(session),
    })


@app.route("/ccna/adaptive/end", methods=["POST"])
def ccna_adaptive_end():
    result = finish_adaptive_session(session)
    session.modified = True
    if not result.get("success"):
        return jsonify(result), 400
    return jsonify(result)


@app.route("/ccna/adaptive/next", methods=["POST"])
def ccna_adaptive_next():
    state = session.get("ccna_adaptive", {})
    direction = state.get("last_result", {}).get("next_direction", "same")
    question = get_next_adaptive_question(session, direction=direction)
    session.modified = True
    return jsonify({
        "success": True,
        "question": question,
        "stats": get_adaptive_stats(session),
    })


from workspace_extension import init_workspace
init_workspace(app)


if __name__ == "__main__":
    import os
    use_https = os.getenv("USE_HTTPS", "false").lower() == "true"

    # SECURITY: debug=True enables the Werkzeug debugger (remote code risk).
    # Default OFF. Set FLASK_DEBUG=1 only for local development.
    debug = os.getenv("FLASK_DEBUG", "0").lower() in ("1", "true", "yes")

    # Bind to 0.0.0.0 so it can be accessed from other devices / tunnels (ngrok etc.)
    host = "0.0.0.0"

    if use_https:
        print("\n🚀 Starting SubnetMaster AI with HTTPS (self-signed)...")
        print("🔗 Local: https://127.0.0.1:5000  (accept warning)")
        print("   For public link use ngrok after this starts.\n")
        try:
            app.run(host=host, debug=debug, port=5000, ssl_context='adhoc', use_reloader=False)
        except Exception as e:
            import traceback, sys
            print("!!! FATAL ERROR in app.run() !!!", file=sys.stderr)
            traceback.print_exc()
            raise
    else:
        print("\n🚀 Starting SubnetMaster AI...")
        print("🔗 Local link: http://127.0.0.1:5000")
        print("   (or http://localhost:5000)")
        print("\nTo share with others (public https link), use ngrok:")
        print("   1. Run this server first")
        print("   2. In another terminal: ngrok http 5000\n")
        try:
            app.run(host=host, debug=debug, port=5000, use_reloader=False)
        except Exception as e:
            import traceback, sys
            print("!!! FATAL ERROR in app.run() !!!", file=sys.stderr)
            traceback.print_exc()
            raise
