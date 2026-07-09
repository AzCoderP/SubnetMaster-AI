"""PDF report for Packet Tracer security scans."""
from __future__ import annotations

import io
from datetime import datetime, timezone
from typing import Any

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import HRFlowable, Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle


def generate_pkt_scan_pdf(scan: dict[str, Any], organization: str = "SubnetMaster AI") -> bytes:
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, rightMargin=40, leftMargin=40, topMargin=36, bottomMargin=30)
    styles = getSampleStyleSheet()
    title = ParagraphStyle("T", parent=styles["Heading1"], fontSize=18, alignment=TA_CENTER, spaceAfter=6)
    sub = ParagraphStyle("S", parent=styles["Normal"], fontSize=10, textColor=colors.HexColor("#64748B"), alignment=TA_CENTER)
    section = ParagraphStyle("Sec", parent=styles["Heading2"], fontSize=12, textColor=colors.HexColor("#1E3A8A"), spaceBefore=10)
    body = ParagraphStyle("B", parent=styles["Normal"], fontSize=9, leading=12)

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    story = [
        Paragraph("Packet Tracer Security Audit Report", title),
        Paragraph(f"{organization} · {scan.get('filename', 'lab.pkt')} · {now}", sub),
        HRFlowable(width="100%", thickness=1, color=colors.HexColor("#CBD5E1")),
        Spacer(1, 10),
        Paragraph(
            f"<b>Score:</b> {scan.get('security_score', 0)}/100 &nbsp; "
            f"<b>Grade:</b> {scan.get('grade', '—')} &nbsp; "
            f"<b>Status:</b> {scan.get('status', '—')}",
            body,
        ),
        Paragraph(scan.get("verdict_en", ""), body),
        Spacer(1, 8),
    ]

    fc = scan.get("finding_counts", {})
    rows = [["Severity", "Count"], ["Critical", str(fc.get("critical", 0))], ["High", str(fc.get("high", 0))],
            ["Medium", str(fc.get("medium", 0))], ["Low", str(fc.get("low", 0))]]
    tbl = Table(rows, colWidths=[100, 60])
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E40AF")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
    ]))
    story.append(Paragraph("Finding Summary", section))
    story.append(tbl)
    story.append(Spacer(1, 8))

    dev = scan.get("devices", {})
    story.append(Paragraph(
        f"Topology: {dev.get('routers', 0)} routers, {dev.get('switches', 0)} switches, {dev.get('pcs', 0)} PCs",
        body,
    ))
    story.append(Spacer(1, 8))

    story.append(Paragraph("Detailed Findings", section))
    for f in scan.get("findings", [])[:25]:
        story.append(Paragraph(
            f"<b>[{f.get('severity', '').upper()}]</b> {f.get('device')}: {f.get('title')}",
            body,
        ))
        story.append(Paragraph(f.get("description_en", ""), body))
        if f.get("fix_cli"):
            story.append(Preformatted("\n".join(f["fix_cli"]), styles["Code"]))
        story.append(Spacer(1, 4))

    story.append(Spacer(1, 12))
    story.append(Paragraph("Confidential — SubnetMaster AI PKT Security Audit", ParagraphStyle(
        "F", parent=body, alignment=TA_CENTER, fontSize=8, textColor=colors.HexColor("#94A3B8"),
    )))

    doc.build(story)
    return buffer.getvalue()