"""
Network Design Review (NDR) + SOC Executive Report — professional PDF export.
"""
from __future__ import annotations

import io
from datetime import datetime, timezone
from typing import Any

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import (
    HRFlowable,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from soc_engine import get_dashboard_metrics, get_alerts, get_incidents


def _styles():
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle(
            "NDRTitle", parent=base["Heading1"], fontSize=20,
            textColor=colors.HexColor("#0F172A"), alignment=TA_CENTER, spaceAfter=6,
        ),
        "subtitle": ParagraphStyle(
            "NDRSub", parent=base["Normal"], fontSize=10,
            textColor=colors.HexColor("#64748B"), alignment=TA_CENTER, spaceAfter=14,
        ),
        "section": ParagraphStyle(
            "NDRSection", parent=base["Heading2"], fontSize=13,
            textColor=colors.HexColor("#1E3A8A"), spaceBefore=12, spaceAfter=6,
        ),
        "body": ParagraphStyle(
            "NDRBody", parent=base["Normal"], fontSize=9,
            textColor=colors.HexColor("#334155"), leading=13,
        ),
        "mono": ParagraphStyle(
            "NDRMono", parent=base["Code"], fontSize=8,
            textColor=colors.HexColor("#1E293B"), fontName="Courier",
        ),
    }


def generate_ndr_pdf(
    *,
    base_network: str = "",
    results: list[dict] | None = None,
    health: dict[str, Any] | None = None,
    teacher_issues: list[dict] | None = None,
    assets: list[dict] | None = None,
    organization: str = "SubnetMaster AI Client",
) -> bytes:
    """Generate executive NDR + SOC posture PDF."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, rightMargin=40, leftMargin=40, topMargin=36, bottomMargin=30)
    st = _styles()
    story = []
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    metrics = get_dashboard_metrics(assets)
    open_alerts = get_alerts(limit=10)
    incidents = get_incidents(limit=5)

    story.append(Paragraph("Network Design Review &amp; SOC Posture Report", st["title"]))
    story.append(Paragraph(f"{organization} · Generated {now}", st["subtitle"]))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#CBD5E1")))
    story.append(Spacer(1, 10))

    # Executive summary
    story.append(Paragraph("1. Executive Summary", st["section"]))
    health_score = health.get("score", "N/A") if health else "N/A"
    health_grade = health.get("grade", "—") if health else "—"
    summary_lines = [
        f"<b>Base network:</b> {base_network or 'Not specified'}",
        f"<b>Design health score:</b> {health_score}/100 (Grade {health_grade})",
        f"<b>SOC open alerts:</b> {metrics['open_alerts']} · <b>Open incidents:</b> {metrics['open_incidents']}",
        f"<b>Mean risk score:</b> {metrics['mean_risk_score']} · <b>MTTR (est.):</b> {metrics['mttr_minutes']} min",
    ]
    if teacher_issues:
        err = sum(1 for i in teacher_issues if i.get("severity") == "error")
        summary_lines.append(f"<b>PT lab config issues:</b> {len(teacher_issues)} ({err} critical)")
    story.append(Paragraph("<br/>".join(summary_lines), st["body"]))
    story.append(Spacer(1, 8))

    # Subnet plan
    if results:
        story.append(Paragraph("2. VLSM Subnet Allocation", st["section"]))
        rows = [["Department", "Network", "Gateway", "Usable", "Waste"]]
        for r in results:
            rows.append([
                r["department"],
                f"{r['network_id']}/{r['prefix']}",
                r["gateway"],
                str(r.get("usable", "")),
                str(r.get("wasted_ips", "")),
            ])
        tbl = Table(rows, colWidths=[90, 110, 90, 50, 50])
        tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E40AF")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
        ]))
        story.append(tbl)
        story.append(Spacer(1, 8))

    # Health breakdown
    if health and health.get("breakdown"):
        story.append(Paragraph("3. Design Health Breakdown", st["section"]))
        bd = health["breakdown"]
        for tip in health.get("tips", [])[:4]:
            story.append(Paragraph(f"• {tip}", st["body"]))
        story.append(Paragraph(
            f"Efficiency {bd.get('efficiency')}% · Isolation {bd.get('isolation')}% · "
            f"Utilization {bd.get('utilization')}% · Sizing {bd.get('sizing')}%",
            st["body"],
        ))
        story.append(Spacer(1, 8))

    # Teacher mode findings
    if teacher_issues:
        story.append(Paragraph("4. Configuration Audit (Packet Tracer)", st["section"]))
        for issue in teacher_issues[:12]:
            sev = issue.get("severity", "error").upper()
            msg = issue.get("message_en") or issue.get("message_az", "")
            story.append(Paragraph(f"<b>[{sev}]</b> {issue.get('device_name')}: {msg}", st["body"]))
        story.append(Spacer(1, 8))

    # SOC posture
    story.append(Paragraph("5. SOC Security Posture", st["section"]))
    ac = metrics["alert_counts"]
    soc_rows = [
        ["Severity", "Open Count"],
        ["Critical", str(ac.get("critical", 0))],
        ["High", str(ac.get("high", 0))],
        ["Medium", str(ac.get("medium", 0))],
        ["Low", str(ac.get("low", 0))],
    ]
    soc_tbl = Table(soc_rows, colWidths=[120, 80])
    soc_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#7F1D1D")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#FECACA")),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
    ]))
    story.append(soc_tbl)
    story.append(Spacer(1, 6))

    if open_alerts:
        story.append(Paragraph("<b>Recent alerts:</b>", st["body"]))
        for a in open_alerts[:6]:
            mitre = a.get("mitre", {})
            story.append(Paragraph(
                f"• [{a.get('severity','').upper()}] {a.get('title')} — {a.get('device')} "
                f"({mitre.get('technique', '')} {mitre.get('name', '')})",
                st["body"],
            ))

    if incidents:
        story.append(Spacer(1, 6))
        story.append(Paragraph("<b>Open incidents:</b>", st["body"]))
        for inc in incidents[:4]:
            story.append(Paragraph(
                f"• {inc['id']}: {inc['title']} — {inc['status']} ({inc['severity']})",
                st["body"],
            ))

    # Recommendations
    story.append(Paragraph("6. Recommendations", st["section"]))
    recs = [
        "Resolve critical/high SOC alerts within SLA (critical: 15 min, high: 1 hr).",
        "Apply generated ACL playbooks at perimeter for confirmed malicious sources.",
        "Fix PT/configuration audit findings before production deployment.",
        "Schedule quarterly NDR review after network changes.",
    ]
    if health and health.get("breakdown", {}).get("isolation", 100) < 100:
        recs.insert(0, "URGENT: Subnet overlap detected — renumber before go-live.")
    for r in recs:
        story.append(Paragraph(f"• {r}", st["body"]))

    story.append(Spacer(1, 16))
    story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#E2E8F0")))
    story.append(Paragraph(
        "Confidential — SubnetMaster AI Network Operations · NDR v1.0",
        ParagraphStyle("Footer", parent=st["body"], alignment=TA_CENTER, fontSize=8, textColor=colors.HexColor("#94A3B8")),
    ))

    doc.build(story)
    return buffer.getvalue()