from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
    Image,
    Preformatted
)

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.styles import ParagraphStyle

from reportlab.platypus.flowables import HRFlowable

from datetime import datetime
import io


def generate_pdf(subnets, summary, cli_config, base_network, design_notes=""):
    """
    Improved BOSS-READY PDF: Executive summary + All IPs + Verification section.
    """
    buffer = io.BytesIO()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=35,
        leftMargin=35,
        topMargin=30,
        bottomMargin=25
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        'TitleStyle',
        parent=styles['Heading1'],
        fontSize=22,
        textColor=colors.HexColor("#0F172A"),
        alignment=TA_CENTER,
        spaceAfter=8,
        fontName='Helvetica-Bold'
    )

    subtitle_style = ParagraphStyle(
        'Subtitle', parent=styles['Normal'], fontSize=11, textColor=colors.HexColor("#475569"),
        alignment=TA_CENTER, spaceAfter=15
    )

    section_style = ParagraphStyle(
        'SectionStyle',
        parent=styles['Heading2'],
        fontSize=14,
        textColor=colors.HexColor("#1E40AF"),
        spaceBefore=14,
        spaceAfter=8,
        fontName='Helvetica-Bold'
    )

    normal_style = ParagraphStyle('NormalText', parent=styles['Normal'], fontSize=9, leading=12)

    elements = []

    # === HEADER / TITLE ===
    elements.append(Paragraph("SUBNETMASTER AI", title_style))
    elements.append(Paragraph("OFFICIAL NETWORK ADDRESSING & DESIGN DOCUMENT", subtitle_style))
    elements.append(Paragraph(f"<b>Base Network:</b> {base_network} &nbsp;&nbsp;|&nbsp;&nbsp; <b>Generated:</b> {datetime.now().strftime('%Y-%m-%d %H:%M')}", normal_style))
    elements.append(Spacer(1, 8))
    elements.append(HRFlowable(width="100%", thickness=2, color=colors.HexColor("#1E3A8A")))
    elements.append(Spacer(1, 12))

    # === EXECUTIVE SUMMARY FOR BOSS ===
    elements.append(Paragraph("EXECUTIVE SUMMARY", section_style))

    exec_data = [
        ["Key Metric", "Value"],
        ["Total Subnets Created", str(len(subnets))],
        ["Total IP Addresses Available", str(summary.get("total_available", "N/A"))],
        ["Total Usable Host Addresses", str(summary.get("total_allocated", "N/A"))],
        ["Utilization", f"{summary.get('used_percent', 0)}%"],
        ["Growth Reserve (Wasted IPs)", str(sum(s.get('wasted_ips', 0) for s in subnets))],
    ]

    exec_table = Table(exec_data, colWidths=[200, 280])
    exec_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#1E3A8A")),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, 0), 10),
        ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor("#F1F5F9")),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
        ('FONTSIZE', (0, 1), (-1, -1), 10),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
        ('TOPPADDING', (0, 0), (-1, -1), 6),
    ]))
    elements.append(exec_table)
    elements.append(Spacer(1, 12))

    if design_notes:
        elements.append(Paragraph("<b>Design Rationale (AI):</b>", normal_style))
        elements.append(Paragraph(design_notes, normal_style))
        elements.append(Spacer(1, 10))

    # === COMPLETE ADDRESSING TABLE (Everything for the boss) ===
    elements.append(Paragraph("COMPLETE SUBNET & IP ALLOCATION (All Information)", section_style))

    subnet_header = ["#", "Department", "Subnet / CIDR", "Gateway (Router)", "Usable Range (First - Last)", "Broadcast", "Reserve"]
    subnet_data = [subnet_header]

    for i, s in enumerate(subnets, 1):
        subnet_data.append([
            str(i),
            s.get("department", ""),
            f"{s.get('network_id')}{s.get('prefix', '')}",
            s.get("gateway", ""),
            f"{s.get('first_host', s.get('gateway', ''))} - {s.get('last_host', '')}",
            s.get("broadcast", ""),
            f"{s.get('wasted_ips', 0)} IPs"
        ])

    addr_table = Table(subnet_data, repeatRows=1, colWidths=[20, 85, 95, 90, 130, 80, 55])
    addr_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#0F172A")),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, 0), 8),
        ('FONTSIZE', (0, 1), (-1, -1), 8),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#94A3B8")),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('TOPPADDING', (0, 0), (-1, -1), 5),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
    ]))
    elements.append(addr_table)
    elements.append(Spacer(1, 15))

    # === PING VERIFICATION SECTION (for testing in Packet Tracer) ===
    elements.append(Paragraph("VERIFICATION & PING TESTS (For Packet Tracer)", section_style))

    ping_text = """
    <b>Recommended verification steps after building in Packet Tracer:</b><br/><br/>
    1. Assign the <b>Gateway</b> IP to the router interface for each subnet.<br/>
    2. Place at least one PC in each subnet and set its default gateway.<br/>
    3. Run the following tests from the Command Prompt of PCs:<br/><br/>
    """
    elements.append(Paragraph(ping_text, normal_style))

    ping_examples = []
    if len(subnets) > 1:
        ping_examples.append([f"ping {subnets[0]['gateway']}", f"From {subnets[0]['department']} → own gateway (local)"])
        ping_examples.append([f"ping {subnets[1]['gateway']}", f"From {subnets[0]['department']} → {subnets[1]['department']} (cross-subnet)"])

    if ping_examples:
        ping_table = Table([["Command", "Purpose"]] + ping_examples, colWidths=[200, 260])
        ping_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#166534")),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#86EFAC")),
            ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor("#F0FDF4")),
        ]))
        elements.append(ping_table)

    elements.append(Spacer(1, 12))

    # === CISCO CONFIG (condensed) ===
    elements.append(Paragraph("ROUTER / SWITCH CONFIGURATION (Ready to Paste)", section_style))
    cli_style = ParagraphStyle('CLI', fontName='Courier', fontSize=7, leading=9, backColor=colors.HexColor("#1E293B"), textColor=colors.HexColor("#E0F2FE"))
    elements.append(Preformatted(cli_config[:2200] + "\n... (truncated for report)", cli_style))

    elements.append(Spacer(1, 15))
    elements.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#64748B")))
    elements.append(Paragraph("Generated by SubnetMaster AI — Official Addressing Document", 
                              ParagraphStyle('Footer', fontSize=8, textColor=colors.gray, alignment=TA_CENTER)))

    doc.build(elements)
    pdf = buffer.getvalue()
    buffer.close()
    return pdf