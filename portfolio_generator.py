"""
Portfolio Generator for SubnetMaster AI
Creates a professional, shareable networking portfolio for IT students.
Designed to impress companies during job applications.
"""

from __future__ import annotations
from datetime import datetime
from typing import Dict, List, Any
import io

def generate_portfolio_html(data: Dict[str, Any]) -> str:
    """Generate a clean, professional HTML portfolio."""
    name = data.get("name", "IT Student")
    designs = data.get("designs", [])
    ccna_score = data.get("ccna_best_score", 0)
    interview_score = data.get("interview_best", 0)
    challenges = data.get("challenges_done", 0)
    ipv6_plans = data.get("ipv6_plans", [])
    summary = data.get("summary", "Aspiring Network Engineer with hands-on experience designing scalable, secure IPv4/IPv6 networks using VLSM and modern best practices.")

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{name} — Networking Portfolio | SubnetMaster AI</title>
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500&display=swap');
        body {{ font-family: 'Inter', system-ui, sans-serif; background: #f8fafc; color: #1e2937; margin:0; padding:0; line-height:1.6; }}
        .container {{ max-width: 960px; margin: 40px auto; background:white; box-shadow: 0 10px 30px rgba(0,0,0,0.08); border-radius: 16px; overflow:hidden; }}
        .header {{ background: linear-gradient(135deg, #0f172a, #1e40af); color: white; padding: 48px 40px; }}
        .header h1 {{ margin:0 0 8px; font-size: 2.4rem; font-weight:700; }}
        .header .tag {{ display:inline-block; background:rgba(255,255,255,0.2); padding:4px 14px; border-radius:999px; font-size:0.85rem; }}
        .section {{ padding: 40px; border-bottom: 1px solid #e2e8f0; }}
        .section:last-child {{ border-bottom:none; }}
        h2 {{ color:#0f172a; font-size:1.35rem; margin-top:0; display:flex; align-items:center; gap:10px; }}
        .metrics {{ display:grid; grid-template-columns: repeat(auto-fit, minmax(160px,1fr)); gap:16px; margin:20px 0; }}
        .metric {{ background:#f1f5f9; padding:16px; border-radius:12px; text-align:center; }}
        .metric .value {{ font-size:1.8rem; font-weight:700; color:#1e40af; font-family: 'JetBrains Mono', monospace; }}
        .metric .label {{ font-size:0.8rem; color:#64748b; margin-top:4px; }}
        .design-card {{ border:1px solid #e2e8f0; border-radius:10px; padding:18px; margin-bottom:16px; background:#fff; }}
        .design-card .cidr {{ font-family:'JetBrains Mono', monospace; font-weight:600; color:#1e40af; font-size:1.05rem; }}
        .skills {{ display:flex; flex-wrap:wrap; gap:8px; }}
        .skill {{ background:#e0f2fe; color:#0369a1; padding:6px 14px; border-radius:999px; font-size:0.85rem; }}
        .footer {{ text-align:center; padding:24px; background:#f8fafc; font-size:0.8rem; color:#64748b; }}
        .highlight {{ background:#fefce8; padding:2px 6px; border-radius:4px; }}
    </style>
</head>
<body>
<div class="container">
    <div class="header">
        <div style="display:flex; justify-content:space-between; align-items:flex-start;">
            <div>
                <div class="tag">NETWORKING PORTFOLIO</div>
                <h1>{name}</h1>
                <p style="margin:8px 0 0; opacity:0.9; font-size:1.05rem;">IT Student • Junior Network Engineer Aspirant</p>
            </div>
            <div style="text-align:right; opacity:0.8; font-size:0.9rem;">
                Generated with<br>
                <strong>SubnetMaster AI</strong><br>
                {datetime.now().strftime('%B %Y')}
            </div>
        </div>
    </div>

    <div class="section">
        <h2>Professional Summary</h2>
        <p>{summary}</p>
        
        <div class="metrics">
            <div class="metric">
                <div class="value">{ccna_score}%</div>
                <div class="label">Best CCNA Score</div>
            </div>
            <div class="metric">
                <div class="value">{interview_score}%</div>
                <div class="label">Interview Prep Best</div>
            </div>
            <div class="metric">
                <div class="value">{len(designs)}</div>
                <div class="label">Network Designs</div>
            </div>
            <div class="metric">
                <div class="value">{challenges}</div>
                <div class="label">Challenges Completed</div>
            </div>
        </div>
    </div>

    <div class="section">
        <h2>Key Skills Demonstrated</h2>
        <div class="skills">
            <span class="skill">VLSM &amp; Subnet Planning</span>
            <span class="skill">IPv6 Prefix Design</span>
            <span class="skill">Cisco Configuration</span>
            <span class="skill">Network Security &amp; Segmentation</span>
            <span class="skill">AI-Assisted Network Design</span>
            <span class="skill">Packet Tracer Labs</span>
            <span class="skill">SOC &amp; Monitoring Concepts</span>
        </div>
    </div>

    <div class="section">
        <h2>Highlighted Network Designs</h2>
        {"".join([f'''
        <div class="design-card">
            <div><span class="cidr">{d.get("base_network", d.get("network_id", "Design"))}</span></div>
            <div style="margin:8px 0 4px; font-weight:500;">{d.get("summary", "Professional VLSM allocation")}</div>
            <div style="font-size:0.85rem; color:#64748b;">{len(d.get("results", []))} subnets • Generated with SubnetMaster AI</div>
        </div>
        ''' for d in designs[:4]]) or '<p style="color:#64748b;">Complete some designs in the main tool to populate this section.</p>'}
    </div>

    <div class="section">
        <h2>IPv6 &amp; Modern Design Work</h2>
        <p>I have hands-on experience with modern IPv6 planning using dedicated prefix allocation tools.</p>
        {"".join([f'<div style="margin:6px 0; font-family:monospace;">• {p}</div>' for p in ipv6_plans[:3]]) or ''}
    </div>

    <div class="section">
        <h2>Performance &amp; Learning Highlights</h2>
        <ul>
            <li>Completed adaptive CCNA quizzes and practical Packet Tracer challenges</li>
            <li>Practiced realistic interview scenarios covering subnetting, design, security and IPv6</li>
            <li>Built and documented multiple production-style network architectures</li>
        </ul>
    </div>

    <div class="footer">
        This portfolio was generated using <strong>SubnetMaster AI</strong> — a free tool built for IT students and junior engineers.<br>
        <small>Built by a fellow student. Designed to help you stand out.</small>
    </div>
</div>
</body>
</html>"""
    return html

def generate_portfolio_pdf(data: Dict[str, Any], filename: str = None):
    """Generate a simple PDF version using reportlab (if available) or fall back to HTML."""
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib import colors
        from reportlab.lib.units import inch

        buffer = io.BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=A4, rightMargin=0.6*inch, leftMargin=0.6*inch, topMargin=0.6*inch, bottomMargin=0.5*inch)

        styles = getSampleStyleSheet()
        title_style = ParagraphStyle('CustomTitle', parent=styles['Heading1'], fontSize=22, textColor=colors.HexColor('#1e40af'), spaceAfter=6)
        heading = ParagraphStyle('Heading', parent=styles['Heading2'], fontSize=13, textColor=colors.HexColor('#0f172a'), spaceBefore=14, spaceAfter=6)

        story = []

        name = data.get("name", "IT Student")
        story.append(Paragraph(f"{name} — Networking Portfolio", title_style))
        story.append(Paragraph("Generated with SubnetMaster AI", styles["Normal"]))
        story.append(Spacer(1, 12))

        story.append(Paragraph("Professional Summary", heading))
        story.append(Paragraph(data.get("summary", "Aspiring network engineer focused on scalable and secure designs."), styles["Normal"]))

        story.append(Paragraph("Performance Highlights", heading))
        highlights = [
            ["CCNA Best Score", f"{data.get('ccna_best_score', 0)}%"],
            ["Interview Prep Best", f"{data.get('interview_best', 0)}%"],
            ["Network Designs Created", str(len(data.get("designs", [])))],
            ["Challenges Completed", str(data.get("challenges_done", 0))]
        ]
        t = Table(highlights, colWidths=[3*inch, 2*inch])
        t.setStyle(TableStyle([
            ('FONTNAME', (0,0), (-1,-1), 'Helvetica'),
            ('FONTSIZE', (0,0), (-1,-1), 10),
            ('TEXTCOLOR', (0,0), (0,-1), colors.HexColor('#334155')),
            ('BOTTOMPADDING', (0,0), (-1,-1), 6),
        ]))
        story.append(t)

        if data.get("designs"):
            story.append(Paragraph("Key Designs", heading))
            for d in data.get("designs", [])[:3]:
                story.append(Paragraph(f"<b>{d.get('base_network', 'Network')}</b> — {d.get('summary', '')}", styles["Normal"]))

        doc.build(story)
        pdf_bytes = buffer.getvalue()
        buffer.close()
        return pdf_bytes
    except Exception:
        # Fallback: return None, caller can use HTML
        return None

def build_portfolio_data_from_session(session: dict, username: str = "IT Student") -> Dict[str, Any]:
    """Collects data from Flask session + common places."""
    designs = []
    if session.get("results"):
        designs.append({
            "base_network": session.get("base_network", "Recent Design"),
            "results": session.get("results", []),
            "summary": session.get("ai_design_description", "VLSM Network Plan")
        })

    ipv6 = []
    if session.get("ipv6_results"):
        ipv6 = [r.get("cidr", "") for r in session.get("ipv6_results", [])[:3]]

    return {
        "name": username,
        "designs": designs,
        "ccna_best_score": session.get("ccna_best_score", 0),
        "interview_best": session.get("interview_best_score", 0),
        "challenges_done": session.get("challenge_points", 0),
        "ipv6_plans": ipv6,
        "summary": "IT student with practical experience designing multi-site, IPv4 + IPv6 networks, completing CCNA material, and practicing realistic network engineering interview scenarios using SubnetMaster AI."
    }