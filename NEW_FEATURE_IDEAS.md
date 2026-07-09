# New Feature Ideas for SubnetMaster AI

**Project direction:** All-in-one Network Engineer platform for **planning + automation + learning (CCNA) + SOC simulation + career tools**.

Last updated: 2026-06-22

---

## Recently Implemented

### ✅ SOC Multi-Channel Notifier (`soc_notifier.py`)
- In-app persistent notification history (`data/soc/notifications.json`)
- Generic webhook support (Discord, Slack, Teams, n8n, etc.)
- Basic SMTP email support
- Clean API: `/api/soc/notifications`, `/api/soc/notify/test`
- Integrated into alert ingestion + playbooks
- UI test button + status on SOC dashboard
- Fully replaces the old Telegram dependency for SOC alerts

---

## High Priority / High Value (Next Candidates)

### 1. IPAM - Lightweight IP Address Management (`ipam_engine.py`)
- Central registry for allocated subnets and IPs
- Search/reserve/find conflicts across plans
- Utilization reports and exports
- "Add current plan to IPAM" buttons

### 2. AI Config Explainer & Auditor
- `/ai/explain` — paste config → summary + risks + recommendations
- Combine rule-based checks + Groq

### 3. Ansible Generator (`ansible_generator.py`)
- Turn VLSM results into `inventory.yml` + playbooks
- Interfaces, VLANs, basic routing, ACLs

### 4. Interactive Topology Designer v2
- Edit mode on canvas
- Manual device/link creation + auto IP assignment
- Export full lab + configs + diagrams

### 5. Full Professional Design Document Export
- Rich multi-section PDF report (exec summary, addressing, diagrams, security, growth)

---

## Other Good Ideas

### Automation
- Containerlab / Docker lab exporter
- More cloud IaC (Crossplane, Pulumi?)

### Learning
- In-browser Cisco CLI simulator
- Spaced repetition CCNA flashcards (Anki export)
- "Lab of the Day" generator

### Career
- Design Case Study builder (turn plans into portfolio pieces)
- Enhanced mock interview (multi-turn AI scenarios)

### Polish / Utilities
- Advanced supernetting + aggregation calculator
- BGP peering wizard
- Mermaid + draw.io export improvements

---

**How to proceed:**
Tell me the name or number (e.g. "IPAM" or "1 and 3"), and I will implement cleanly following the project's patterns.

Current strongest gaps:
- Better SOC alerting (done!)
- IP management (done!)
- Deeper automation exports
- Stronger AI on real configs
- Change safety & impact analysis

---

## Fresh High-Value Ideas (IT Expert Focus - June 2026)

### 6. Change Impact Analyzer
**Problem:** "I want to carve a new /24 from an existing allocation — will this break any summarization, ACLs, or capacity in other sites?"
**Value:** Instant "what if" simulation before any change. Shows affected routes, ACLs, capacity, and suggests safe alternatives.
**How:** Take current plan + proposed change → diff on summaries, security zones, growth headroom.

### 7. Live Design Validator (Reality Check)
**Problem:** Designs on paper are perfect. Reality (running configs, actual used IPs) is messy.
**Value:** Upload "show ip interface brief" / "show vlan" / SNMP walk → compare against your plan. Flag drift, overlaps, unused allocations.
**How:** Parse common Cisco outputs + mark plan as "validated" or "needs sync".

### 8. One-Click "Production Handover Package"
**Problem:** After designing, you spend hours creating configs, docs, diagrams, tickets, and updating IPAM.
**Value:** From any VLSM/IPv6 plan, generate in one click:
- All device configs (staged per site)
- Ansible inventory + basic playbook
- Professional HLD/LLD PDF + Mermaid diagram
- IPAM registration
- Change ticket template
**How:** Extend existing generators + new "handover" engine.

### 9. Security Zoning & ACL Wizard
**Problem:** Good addressing is useless if security zones and ACLs are an afterthought.
**Value:** From your departments/zones in the design → auto-suggest:
- Zone definitions
- Inter-zone ACL templates (deny by default + explicit permits)
- Standard "management", "user", "server" zone policies
**How:** Rule-based + optional AI polishing.

### 10. Capacity & Growth Forecaster
**Problem:** "We added three new branches this year. When do we actually need to request new address space?"
**Value:** Based on current utilization in IPAM + growth rate inputs → project when subnets will be exhausted. Export nice report for management.

### 11. Config Consistency Auditor (Multi-Device)
**Problem:** In large environments, different engineers apply slightly different configs → drift and weird bugs.
**Value:** Drop multiple "show running-config" files → get report on inconsistencies (VLAN IDs, prefix lengths, logging, NTP, etc.).

### 12. Addressing Drift Detector + Remediation
**Problem:** Over time, actual network diverges from the "official" design doc.
**Value:** Periodic import of live data → highlight drift and generate the minimal config changes to bring it back in line.

---

**Expert-mode priority ranking (my opinion):**
1. Change Impact Analyzer (prevents disasters)
2. Live Design Validator (closes the "paper vs reality" gap)
3. One-Click Production Handover (huge time saver)
4. Security Zoning Wizard (makes good designs actually secure)

Tell me which one(s) you want me to design + implement next (e.g. "6 and 8" or "Change Impact Analyzer").

We can make this tool something a real senior network engineer would actually use daily.
