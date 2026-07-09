import os
import math
import ipaddress
import requests
import pandas as pd
from datetime import datetime
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors

# Use the improved shared engine when possible
try:
    from vlsm_engine import (
        calculate_vlsm as _core_calculate_vlsm,
        calculate_vlsm_ipv6 as _core_calculate_vlsm_ipv6,
        calculate_subnet_plan,
        get_network_summary as _core_get_network_summary,
        is_ipv6,
    )
except Exception:
    _core_calculate_vlsm = None
    _core_calculate_vlsm_ipv6 = None
    calculate_subnet_plan = None
    _core_get_network_summary = None
    is_ipv6 = lambda x: False


# --- 1. VLSM HESABLANMASI (now supports IPv4 + IPv6) ---
def calculate_vlsm(base_network: str, departments: dict):
    """Smart VLSM that supports both IPv4 and IPv6."""
    version = None
    try:
        if '/' in base_network:
            net = ipaddress.ip_network(base_network, strict=False)
            version = net.version
    except Exception:
        pass

    # Prefer new unified engine
    if calculate_subnet_plan:
        try:
            results, error, ver = calculate_subnet_plan(base_network, departments)
            if error:
                return None, error
            return results, None
        except Exception as e:
            pass  # fall back

    # Fallback to legacy IPv4 only behavior
    if version == 6 or is_ipv6(base_network):
        # Try direct IPv6 implementation if available
        if _core_calculate_vlsm_ipv6:
            return _core_calculate_vlsm_ipv6(base_network, departments)
        return None, "IPv6 dəstəyi hələ tam aktiv deyil (yeniləyin)."

    # Original IPv4 path (fallback)
    try:
        network = ipaddress.IPv4Network(base_network, strict=False)
    except ValueError as e:
        return None, f"Keçərsiz IP aralığı: {e}"

    sorted_deps = sorted(departments.items(), key=lambda x: x[1], reverse=True)
    pool = [network]
    results = []

    for dep_name, host_count in sorted_deps:
        needed = host_count + 2
        host_bits = math.ceil(math.log2(needed))
        new_prefix = 32 - host_bits

        if not pool:
            return None, "XƏTA: Əsas şəbəkədə kifayət qədər IP bloku qalmadı!"

        current_block = pool.pop(0)
        try:
            subnets = list(current_block.subnets(new_prefix=new_prefix))
        except ValueError as e:
            return None, f"Subnet kəsilmə xətası: {e}"

        allocated = subnets[0]
        pool = subnets[1:] + pool
        usable = allocated.num_addresses - 2

        results.append({
            "department": dep_name,
            "required": host_count,
            "allocated_total": allocated.num_addresses,
            "total_ips": allocated.num_addresses,
            "usable": usable,
            "network_id": str(allocated.network_address),
            "prefix": f"/{new_prefix}",
            "prefix_num": new_prefix,
            "subnet_mask": str(allocated.netmask),
            "wildcard": str(allocated.hostmask),
            "gateway": str(allocated.network_address + 1),
            "first_host": str(allocated.network_address + 2),
            "last_host": str(allocated.broadcast_address - 1),
            "broadcast": str(allocated.broadcast_address),
            "wasted_ips": usable - host_count,
            "version": 4,
            "ip_explanation": {
                "network_id": "Bu ünvan şəbəkənin identifikatorudur. Heç bir cihaza verilə bilməz.",
                "gateway": "Şəbəkə çıxış qapısı (router interfeysi). Bütün outgoing trafik buradan keçir.",
                "first_host": "İlk istifadə edilə bilən IP. Adətən printer, server və ya network cihazlarına verilir.",
                "last_host": "Son istifadə edilə bilən IP. Ehtiyat üçün saxlanılır.",
                "broadcast": "Broadcast ünvanı. DHCP və ARP üçün istifadə olunur, cihazlara verilmir."
            }
        })
    return results, None

# --- 2. BOSS-READY MULTI-SHEET EXCEL (Executive + Everything IPs + Verification) ---
def generate_excel(results, base_network, filename="SubnetMaster_Boss_Report.xlsx", design_notes=""):
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    from openpyxl.utils.dataframe import dataframe_to_rows
    from openpyxl.utils import get_column_letter

    wb = pd.ExcelWriter(filename, engine='openpyxl')

    # ====================== SHEET 1: EXECUTIVE SUMMARY (for Boss) ======================
    summary_rows = [
        ["SUBNETMASTER AI - EXECUTIVE NETWORK DESIGN SUMMARY"],
        [""],
        ["Base Network", base_network],
        ["Report Date", datetime.now().strftime("%Y-%m-%d %H:%M")],
        ["Total Subnets", len(results)],
        ["Total IPs Available", sum(r.get("total_ips", r.get("allocated_total", 0)) for r in results)],
        ["Total Usable Hosts", sum(r["usable"] for r in results)],
        ["Total Wasted (Reserve)", sum(r.get("wasted_ips", 0) for r in results)],
        [""],
        ["AI Design Notes", design_notes[:300] if design_notes else "Standard VLSM allocation"],
    ]

    summary_df = pd.DataFrame(summary_rows)
    summary_df.to_excel(wb, index=False, header=False, sheet_name="Executive Summary")

    ws1 = wb.sheets["Executive Summary"]
    ws1['A1'].font = Font(bold=True, size=16, color="1E3A8A")
    ws1.merge_cells('A1:D1')

    thin_border = Border(
        left=Side(style='thin'),
        right=Side(style='thin'),
        top=Side(style='thin'),
        bottom=Side(style='thin')
    )
    header_fill = PatternFill(start_color="1E3A8A", end_color="1E3A8A", fill_type="solid")

    # ====================== SHEET 2: FULL SUBNET PLAN ======================
    plan_data = []
    for r in results:
        plan_data.append({
            "Department / Role": r["department"],
            "Required Hosts": r["required"],
            "Usable IPs": r["usable"],
            "Network ID / CIDR": f"{r['network_id']}{r['prefix']}",
            "Subnet Mask": r.get("subnet_mask", ""),
            "Gateway (Router IP)": r["gateway"],
            "First Usable IP": r.get("first_host", r["gateway"]),
            "Last Usable IP": r.get("last_host", ""),
            "Broadcast": r["broadcast"],
            "Wasted IPs (Growth Reserve)": r.get("wasted_ips", 0),
        })

    df_plan = pd.DataFrame(plan_data)
    df_plan.to_excel(wb, index=False, sheet_name="Full Subnet Plan")

    ws2 = wb.sheets["Full Subnet Plan"]
    for col in ws2.columns:
        max_length = 0
        column = col[0].column_letter
        for cell in col:
            try:
                if len(str(cell.value)) > max_length:
                    max_length = len(str(cell.value))
            except:
                pass
        ws2.column_dimensions[column].width = min(max_length + 2, 35)

    # ====================== SHEET 3: ALL IPs & ADDRESSES (Everything for boss) ======================
    ip_ref = []
    for idx, r in enumerate(results, 1):
        ip_ref.append({
            "Subnet #": idx,
            "Department": r["department"],
            "Full Subnet": f"{r['network_id']}{r['prefix']}",
            "Gateway IP (Use this for router)": r["gateway"],
            "Recommended PC/Server Range": f"{r.get('first_host', '')} - {r.get('last_host', '')}",
            "Do NOT use": f"{r['network_id']} and {r['broadcast']}",
            "Notes": "Assign gateway to router interface. Use DHCP for most hosts."
        })

    df_ips = pd.DataFrame(ip_ref)
    df_ips.to_excel(wb, index=False, sheet_name="All IPs Reference")

    # ====================== SHEET 4: PING VERIFICATION CHECKLIST ======================
    verify_data = [["Ping Test #", "From (Department)", "From IP Example", "To (Department)", "To IP Example", "Expected Result", "Command (copy-paste)"]]

    for i, r in enumerate(results):
        # Example cross pings
        if i > 0:
            prev = results[i-1]
            verify_data.append([
                f"Test {i}",
                prev["department"],
                f"{prev.get('first_host', prev['gateway'])}",
                r["department"],
                f"{r['gateway']}",
                "Should succeed (cross-subnet routing)",
                f"ping {r['gateway']}"
            ])

        # Self ping
        verify_data.append([
            f"Test {i}-local",
            r["department"],
            f"{r.get('first_host', r['gateway'])}",
            r["department"],
            r["gateway"],
            "Local subnet - should reply",
            f"ping {r['gateway']}"
        ])

    df_verify = pd.DataFrame(verify_data[1:], columns=verify_data[0])
    df_verify.to_excel(wb, index=False, sheet_name="Ping Verification")

    # ====================== SHEET 5: RECOMMENDATIONS ======================
    recs = [
        ["Recommendation Category", "Details"],
        ["Growth Headroom", "Each subnet was allocated with extra IPs for future expansion."],
        ["Security Zones", "Consider isolating Guest and DMZ on separate VLANs."],
        ["Next Steps", "Assign gateway IPs to router sub-interfaces or SVIs. Configure DHCP scopes per subnet."],
        ["Documentation", "This Excel + PDF is your official addressing document. Update it when changes occur."],
    ]
    pd.DataFrame(recs).to_excel(wb, index=False, header=False, sheet_name="Recommendations")

    wb.close()
    return filename

# --- 3. PROFESSIONAL PDF GENERATORU (Enterprise Report) ---
def generate_pdf(base_net, results, filename="Sebeke_Memarliq_Senedi.pdf", design_notes=None):
    # Sənəd kənarı məsafələri (0.5 inch)
    doc = SimpleDocTemplate(filename, pagesize=letter, leftMargin=36, rightMargin=36, topMargin=36, bottomMargin=36)
    styles = getSampleStyleSheet()
    story = []

    # Şık korporativ başlıq üslubları
    title_style = ParagraphStyle('TitleStyle', parent=styles['Heading1'], textColor=colors.HexColor("#0F172A"), fontSize=22, spaceAfter=6)
    meta_style = ParagraphStyle('MetaStyle', parent=styles['Normal'], textColor=colors.HexColor("#475569"), fontSize=10, spaceAfter=20)
    section_style = ParagraphStyle('SectionStyle', parent=styles['Heading2'], textColor=colors.HexColor("#1E3A8A"), fontSize=14, spaceBefore=15, spaceAfter=10)

    # Sənədin Başlığı
    story.append(Paragraph("SUBNETMASTER AI — ŞƏBƏKƏ AUDİT VƏ MEMARLIQ SƏNƏDİ", title_style))
    story.append(Paragraph(f"<b>Əsas Şəbəkə Bloku:</b> {base_net} | <b>Hesabat Tarixi:</b> {datetime.now().strftime('%Y-%m-%d')}", meta_style))
    story.append(Spacer(1, 10))

    # Cədvəl strukturu (Geniş məlumatlarla)
    table_data = [["Şöbə", "Tələb", "Network ID / CIDR", "Subnet Mask", "Gateway", "IP Aralığı (İlk - Son)", "Broadcast", "İsraf"]]

    for r in results:
        ip_range = f"{r['first_host']} -\n{r['last_host']}"
        table_data.append([
            r['department'],
            f"{r['required']} PC",
            f"{r['network_id']}{r['prefix']}",
            r['subnet_mask'],
            r['gateway'],
            ip_range,
            r['broadcast'],
            f"{r['wasted_ips']} IP"
        ])

    # Cədvəl Sütun Genişlikləri (Ümumi 540 pt hüdudunda)
    t = Table(table_data, colWidths=[55, 45, 100, 75, 75, 110, 55, 35])

    # Tailwind Dark/Light kontrastına uyğun professional cədvəl dizaynı
    t.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#1E293B")), # Tünd göy/boz başlıq
        ('TEXTCOLOR', (0,0), (-1,0), colors.whitesmoke),
        ('ALIGN', (0,0), (-1,-1), 'CENTER'),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
        ('FONTSIZE', (0,0), (-1,0), 9),
        ('FONTSIZE', (0,1), (-1,-1), 8),
        ('BOTTOMPADDING', (0,0), (-1,0), 8),
        ('TOPPADDING', (0,0), (-1,0), 8),
        ('BACKGROUND', (0,1), (-1,-1), colors.HexColor("#F8FAFC")), # Açıq boz sətirlər
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#CBD5E1")),
    ]))

    story.append(Paragraph("Şöbələr Üzrə Optimal Subnet Bölgüsü Planı", section_style))
    story.append(t)

    # Texniki Qeydlər bölməsi
    story.append(Spacer(1, 20))
    story.append(Paragraph("Mühəndis Üçün Texniki Qeydlər:", section_style))
    notes_style = ParagraphStyle('NotesStyle', parent=styles['Normal'], fontSize=9, textColor=colors.HexColor("#334155"), leading=14)

    tech_notes = """
    1. <b>Network ID</b> və <b>Broadcast ID</b> ünvanları şəbəkədə heç bir fiziki cihaza (host) təyin edilə bilməz.<br/>
    2. Hər bir alt şəbəkənin ilk istifadə edilə bilən IP ünvanı (<b>Gateway</b>) adətən müvafiq şöbənin Router interfeysinə yazılmalıdır.<br/>
    3. İsraf IP sayı növbəti genişlənmələr üçün rezerv saxlanılan boş yerləri ifadə edir.
    """
    story.append(Paragraph(tech_notes, notes_style))

    if design_notes:
        story.append(Spacer(1, 15))
        story.append(Paragraph("AI Design Notes:", section_style))
        dn_style = ParagraphStyle('DNStyle', parent=styles['Normal'], fontSize=9, textColor=colors.HexColor("#1e40af"), leading=13)
        story.append(Paragraph(str(design_notes)[:2000], dn_style))

    doc.build(story)
    return filename

# --- 4. TELEGRAM AVTOMATLAŞDIRILMASI (Məruzə Göndəricisi) ---
def send_reports_to_telegram(bot_token, chat_id, base_net, results, excel_path, pdf_path):
    if not bot_token or not chat_id:
        return False, "Telegram token tapılmadı"

    # 1. Mətn formatında icmal məruzə göndərilir
    message = f"🚨 *[MƏRUZƏ]* Yeni Şəbəkə Arxitekturası Yaradıldı!\n\n"
    message += f"🌐 *Əsas Şəbəkə:* `{base_net}`\n\n"
    for r in results:
        message += f"🏢 *{r['department'].upper()}* ➔ `{r['network_id']}{r['prefix']}` (Gateway: `{r['gateway']}`)\n"

    url_msg = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    try:
        requests.post(url_msg, data={"chat_id": chat_id, "text": message, "parse_mode": "Markdown"})
    except Exception as e:
        return False, f"Mesaj xətası: {e}"

    # 2. Excel sənədi göndərilir
    if excel_path and os.path.exists(excel_path):
        url_doc = f"https://api.telegram.org/bot{bot_token}/sendDocument"
        with open(excel_path, 'rb') as excel_file:
            requests.post(url_doc, data={"chat_id": chat_id, "caption": "📁 Şəbəkə Planı (Excel Cədvəli)"}, files={"document": excel_file})

    # 3. PDF sənədi göndərilir
    if pdf_path and os.path.exists(pdf_path):
        url_doc = f"https://api.telegram.org/bot{bot_token}/sendDocument"
        with open(pdf_path, 'rb') as pdf_file:
            requests.post(url_doc, data={"chat_id": chat_id, "caption": "📄 Rəsmi Audit Sənədi (PDF Rəhbərlik üçün)"}, files={"document": pdf_file})

    return True, "Hesabatlar göndərildi"

# --- ORKESTRASİYA (TEST REJİMİ) ---
if __name__ == "__main__":
    # Test dataları
    MY_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
    MY_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")

    base_ip = "192.168.10.0/24"
    req_deps = {"IT": 10, "SMM": 15, "HR": 20}

    print("[+] Calculating network...")
    res, err = calculate_vlsm(base_ip, req_deps)

    if not err:
        print("[+] Generating Excel + PDF reports...")
        xls = generate_excel(res, base_ip)
        pdf = generate_pdf(base_ip, res)

        print("[+] Sending full report package via Telegram...")
        if MY_BOT_TOKEN and MY_CHAT_ID:
            send_reports_to_telegram(MY_BOT_TOKEN, MY_CHAT_ID, base_ip, res, xls, pdf)
        print("[++] SUCCESS! Everything ready.")
    else:
        print(f"[ERROR] {err}")


# --- PACKET TRACER INTEGRATION GENERATOR ---
def generate_packet_tracer_pack(results, base_network):
    """
    Returns two things:
    1. CSV content for easy reference in Packet Tracer
    2. Full deployment + verification guide (text)
    """
    import csv
    from io import StringIO

    # CSV content
    csv_buffer = StringIO()
    writer = csv.writer(csv_buffer)
    writer.writerow(["Department", "Subnet", "Gateway", "Example_PC_IP", "Example_Server_IP", "Ping_Test_Command"])

    guide_lines = []
    guide_lines.append("=" * 60)
    guide_lines.append("PACKET TRACER DEPLOYMENT & PING VERIFICATION GUIDE")
    guide_lines.append(f"Base Network: {base_network}")
    guide_lines.append("Generated by SubnetMaster AI")
    guide_lines.append("=" * 60)
    guide_lines.append("")

    guide_lines.append("STEP 1: BUILD TOPOLOGY IN PACKET TRACER")
    guide_lines.append("- Add 1 Router (1941 or 2911 recommended)")
    guide_lines.append("- Add Layer 2 or Layer 3 Switches as needed")
    guide_lines.append("- Add 1-2 PCs or Generic PCs per subnet")
    guide_lines.append("- Connect everything with straight-through cables")
    guide_lines.append("")

    guide_lines.append("STEP 2: IP ASSIGNMENT (Use these exact values)")
    guide_lines.append("")

    for r in results:
        first = r.get("first_host", r["gateway"])
        second = r.get("last_host", "")
        example_pc = first
        example_srv = r.get("last_host", first)

        writer.writerow([
            r["department"],
            f"{r['network_id']}{r['prefix']}",
            r["gateway"],
            example_pc,
            example_srv,
            f"ping {r['gateway']}"
        ])

        guide_lines.append(f"### {r['department']}")
        guide_lines.append(f"  Subnet: {r['network_id']}{r['prefix']}")
        guide_lines.append(f"  Router Gateway: {r['gateway']}")
        guide_lines.append(f"  Example PC IP: {example_pc}")
        guide_lines.append(f"  Example Server IP: {example_srv}")
        guide_lines.append("")

    guide_lines.append("STEP 3: ROUTER CONFIG (copy from Cisco tab and paste)")
    guide_lines.append("  - Use the generated Cisco config above")
    guide_lines.append("  - Make sure each sub-interface or VLAN has correct gateway IP")
    guide_lines.append("")

    guide_lines.append("STEP 4: VERIFICATION - PING TESTS (run from PCs)")
    guide_lines.append("From a PC in one subnet, try these commands:")
    for r in results:
        guide_lines.append(f"  • ping {r['gateway']}     # Test local gateway")
    if len(results) > 1:
        guide_lines.append(f"  • ping {results[1]['gateway']}   # Cross-subnet test")
    guide_lines.append("")
    guide_lines.append("All pings should succeed if routing is configured correctly.")
    guide_lines.append("")
    guide_lines.append("TIP: In Packet Tracer, use 'Simulation' mode to watch the packets travel.")
    guide_lines.append("=" * 60)

    csv_content = csv_buffer.getvalue()
    guide_content = "\n".join(guide_lines)

    return csv_content, guide_content


# ==================== GOD-TIER PACKET TRACER LAB GENERATOR ====================
def generate_god_tier_pt_lab(results, base_network, design_notes="", router_config="", switch_config=""):
    """
    God-Tier Packet Tracer Lab Generator.
    One click → complete educational + professional lab package.
    
    Returns a dictionary with various contents + a full ZIP bytes.
    """
    import zipfile
    from io import BytesIO
    from datetime import datetime

    now = datetime.now().strftime("%Y-%m-%d")

    # ==================== 1. DEVICE NAMING FOR PT ====================
    router_name = "Router0"
    switch_name = "Switch0"
    devices = []
    pc_counter = 0

    for i, r in enumerate(results):
        pc_name = f"PC{pc_counter}"
        devices.append({
            "name": pc_name,
            "ip": r.get("first_host", r["gateway"]),
            "mask": r.get("subnet_mask", "255.255.255.0"),
            "gateway": r["gateway"],
            "subnet": f"{r['network_id']}{r['prefix']}",
            "department": r["department"]
        })
        pc_counter += 1

        # Add a second device for larger subnets (e.g. Server)
        if r["usable"] > 20:
            srv_name = f"Server{i}"
            devices.append({
                "name": srv_name,
                "ip": r.get("last_host", ""),
                "mask": r.get("subnet_mask", "255.255.255.0"),
                "gateway": r["gateway"],
                "subnet": f"{r['network_id']}{r['prefix']}",
                "department": r["department"]
            })

    # ==================== 2. MERMAID + ASCII TOPOLOGY ====================
    mermaid = "graph TD\n"
    mermaid += f"    {router_name}(({router_name}))\n"
    mermaid += f"    {switch_name}[{switch_name}]\n"
    mermaid += f"    {router_name} --- {switch_name}\n"

    ascii_topology = f"""
┌─────────────────────────────────────────────────────────────┐
│                    PACKET TRACER TOPOLOGY                    │
└─────────────────────────────────────────────────────────────┘

          {router_name}
             |
          {switch_name}
    /       |       \\
"""

    for dev in devices[:6]:  # limit for display
        ascii_topology += f"   {dev['name']} ({dev['ip']})\n"

    for i, r in enumerate(results):
        mermaid += f"    {switch_name} --- {r['department'].replace(' ', '_')}\n"

    # ==================== 3. BUILD INSTRUCTIONS (God Tier) ====================
    build_steps = f"""# PACKET TRACER LAB - BUILD INSTRUCTIONS
**Base Network:** {base_network}
**Generated:** {now}
**Design Notes:** {design_notes[:200] if design_notes else 'Standard professional VLSM design'}

## REQUIRED DEVICES (Add these in Packet Tracer)

- 1x 1941 or 2911 Router  → Name it **{router_name}**
- 1x 2960 or 3560 Switch  → Name it **{switch_name}**
- PCs / End Devices (one per subnet minimum):

"""

    for dev in devices:
        build_steps += f"- **{dev['name']}** → IP: {dev['ip']} | Mask: {dev['mask']} | Gateway: {dev['gateway']}\n"

    router_cfg_text = router_config[:3000] if router_config else '--- Paste full Cisco config from SubnetMaster AI website ---'

    build_steps += f"""
## STEP-BY-STEP BUILD GUIDE

1. Open Packet Tracer → New Blank File
2. Drag the Router and Switch onto the workspace
3. Connect Router Fa0/0 or Gi0/0 to Switch Fa0/1 with Copper Straight-Through
4. For each subnet:
   a. Add PC/Server
   b. Connect to Switch
   c. Configure IP address exactly as listed above
5. Configure the Router (copy the config below)
6. Save as: SubnetMaster_Lab_{base_network.replace('/', '_')}.pkt

## ROUTER CONFIG (Copy & Paste into {router_name})

{router_cfg_text}
"""

    # ==================== 4. COMPREHENSIVE PING TEST MATRIX ====================
    ping_matrix = ["Ping Test", "From Device", "From IP", "To Device", "To IP", "Type", "Expected Result", "Command"]
    test_num = 1

    for i, r in enumerate(results):
        # Local gateway test
        ping_matrix.append([
            f"Test-{test_num}", 
            devices[i*2 if i*2 < len(devices) else 0]["name"], 
            r.get("first_host", ""), 
            "Gateway", 
            r["gateway"], 
            "Local Subnet", 
            "SUCCESS", 
            f"ping {r['gateway']}"
        ])
        test_num += 1

        # Cross-subnet tests
        for j in range(i+1, min(i+3, len(results))):
            target = results[j]
            from_dev = devices[i*2 if i*2 < len(devices) else 0]["name"]
            to_ip = target["gateway"]
            ping_matrix.append([
                f"Test-{test_num}", 
                from_dev, 
                r.get("first_host", ""), 
                target["department"], 
                to_ip, 
                "Cross-Subnet", 
                "SUCCESS (routing required)", 
                f"ping {to_ip}"
            ])
            test_num += 1

    # ==================== 5. TROUBLESHOOTING GUIDE ====================
    troubleshooting = """# TROUBLESHOOTING GUIDE

## Common Issues & Fixes

1. **Ping fails to own gateway**
   - Check PC default gateway is set correctly
   - Verify switch port is up

2. **Cross-subnet ping fails**
   - Router has no IP on the interface or sub-interface
   - Missing 'ip routing' on router
   - Wrong subnet mask on PC

3. **No connectivity at all**
   - Cables are the wrong type (use Straight-Through between PC-Switch, Switch-Router)
   - Interface is shutdown

## Useful Commands in Packet Tracer

- Router: `show ip interface brief`
- Router: `show ip route`
- PC: `ipconfig`
- PC: `ping <IP>`
- Use **Simulation** mode (top right) to see packet flow

## Verification Checklist

"""

    for r in results:
        troubleshooting += f"- [ ] {r['department']}: ping {r['gateway']} works from a local PC\n"

    if len(results) > 1:
        troubleshooting += f"- [ ] Cross-subnet: ping {results[1]['gateway']} from {results[0]['department']}\n"

    # ==================== 6. FULL LAB MANUAL (Markdown) ====================
    lab_manual_md = f"""# GOD-TIER PACKET TRACER LAB
**Title:** SubnetMaster AI - Professional VLSM Lab  
**Base Network:** {base_network}  
**Date:** {now}

## 1. LAB OBJECTIVES
- Build a multi-subnet network using proper VLSM addressing
- Configure router-on-a-stick or multi-interface routing
- Verify connectivity using ping across all subnets
- Troubleshoot common Layer 3 issues

## 2. TOPOLOGY

{ascii_topology}

### Mermaid Diagram (paste into https://mermaid.live)
```mermaid
{mermaid}
```

## 3. ADDRESSING TABLE

| Department | Subnet | Gateway | Example Device IP | Mask |
|------------|--------|---------|-------------------|------|
"""

    for r in results:
        lab_manual_md += f"| {r['department']} | {r['network_id']}{r['prefix']} | {r['gateway']} | {r.get('first_host','')} | {r.get('subnet_mask','')} |\n"

    lab_manual_md += f"""

## 4. PING TEST PLAN (Run these!)

"""

    for row in ping_matrix[1:]:
        if len(row) >= 8:
            lab_manual_md += f"- **{row[0]}**: From {row[1]} ({row[2]}) → {row[3]} ({row[4]}) → `{row[7]}`  → Expected: {row[6]}\n"

    lab_manual_md += f"""

## 5. TROUBLESHOOTING GUIDE
{troubleshooting}

## 6. FINAL CHECK
- All local pings succeed
- All cross-subnet pings succeed
- `show ip route` on router shows all subnets
- Use Simulation mode to watch ICMP packets

**Good luck! Generated by SubnetMaster AI**
"""

    # ==================== CREATE ZIP PACKAGE ====================
    zip_buffer = BytesIO()
    with zipfile.ZipFile(zip_buffer, 'w', zipfile.ZIP_DEFLATED) as zf:
        # Lab Manual
        zf.writestr("01_Lab_Manual.md", lab_manual_md)
        
        # Topology
        zf.writestr("02_Topology.mmd", mermaid)
        zf.writestr("02_Topology_ASCII.txt", ascii_topology)
        
        # Device Inventory
        inv_lines = "Device,IP,Subnet,Default Gateway,Department\n"
        for d in devices:
            inv_lines += f"{d['name']},{d['ip']},{d['subnet']},{d['gateway']},{d['department']}\n"
        zf.writestr("03_Device_Inventory.csv", inv_lines)
        
        # Ping Test Plan
        ping_text = "Test,From,From_IP,To,To_IP,Type,Expected,Command\n"
        for row in ping_matrix[1:]:
            ping_text += ",".join([str(x) for x in row]) + "\n"
        zf.writestr("04_Ping_Test_Matrix.csv", ping_text)
        
        # Troubleshooting
        zf.writestr("05_Troubleshooting_Guide.md", troubleshooting)
        
        # Build Instructions
        zf.writestr("00_Build_Instructions.txt", build_steps)
        
        # Real Packet Tracer .pkt file
        try:
            from pkt_generator import generate_pkt_file
            pkt_out = generate_pkt_file(results, base_network, design_notes)
            if pkt_out.get("success"):
                zf.writestr(f"07_{pkt_out['filename']}", pkt_out["pkt_bytes"])
                zf.writestr(
                    "07_PKT_README.txt",
                    pkt_out.get("note", "Open the .pkt file in Cisco Packet Tracer 9.x"),
                )
        except Exception as pkt_err:
            zf.writestr("07_PKT_README.txt", f"PKT generation skipped: {pkt_err}")

        # Actual configs
        if router_config:
            zf.writestr("06_Router_Config.txt", router_config)
        if switch_config:
            zf.writestr("08_Switch_Config.txt", switch_config)
        
        # Final README
        zf.writestr("09_README_LAB.txt", 
            "GOD-TIER PACKET TRACER LAB PACKAGE\n\n"
            "1. Open 01_Lab_Manual.md for full instructions\n"
            "2. Use 03_Device_Inventory.csv while building\n"
            "3. Use 04_Ping_Test_Matrix.csv for testing\n"
            "4. Paste 06_Router_Config.txt into the router\n\n"
            "Generated by SubnetMaster AI - Best Packet Tracer lab experience for CCNA students"
        )

    zip_buffer.seek(0)
    zip_bytes = zip_buffer.read()

    return {
        "lab_manual_md": lab_manual_md,
        "mermaid": mermaid,
        "ascii_topology": ascii_topology,
        "ping_matrix": ping_matrix,
        "troubleshooting": troubleshooting,
        "zip_bytes": zip_bytes,
        "filename": f"SubnetMaster_PT_Lab_{base_network.replace('/', '_')}_{now}.zip"
    }