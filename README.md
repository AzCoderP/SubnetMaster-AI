# SubnetMaster AI

**Design → Policy → Change Ticket → NOC Handover**

Professional network addressing platform for engineers, students, and hiring demos.

> Turn requirements into a VLSM plan, audit **why** each prefix was chosen, gate it with **policy-as-code**, open an **ITIL-style change ticket**, and download a complete **Handover ZIP**.

---

## Core pipeline (what to demo)

| Step | What | URL / action |
|------|------|----------------|
| 1 | AI or Manual VLSM design | `/` or `/demo` |
| 2 | Decision Ledger (why this design) | Result page |
| 3 | Policy-as-Code (PASS / WARN / FAIL) | Result page |
| 4 | Change Ticket (risk, steps, rollback) | Result page · `/export/change-ticket.md` |
| 5 | Handover ZIP (NOC capsule) | `/handover` |

**90-second recruiter demo:** open `/demo` → scroll Policy + Ticket → Download Handover ZIP.

---

## Feature map

### Primary (portfolio-ready)
- AI Designer (natural language → departments → VLSM)
- Manual VLSM + Conflict Radar
- Decision Ledger (audit trail)
- Policy-as-Code (enterprise-style rules)
- Change Ticket generator
- Multi-vendor configs (Cisco / Juniper / MikroTik) + ACL hints
- Handover ZIP (HLD, CSV, ledger, policy, ticket, Day-1, rollback, IPAM JSON)

### Secondary (labs / learning)
- Topology view, IPv6 planner, IPAM, Cloud export skeletons
- CCNA Academy (quiz / adaptive / labs) — content licensing is your responsibility
- Packet Tracer helpers & challenges
- **SOC lab** (SIEM-lite dashboard) — **not a production SIEM**

### Career
- Interview prep, portfolio export, HR portal (demo concepts)

---

## Quick start (Windows)

### 1. Requirements
- Python 3.11+
- (Optional) Groq API key for AI Designer

### 2. Setup

```powershell
cd SubnetmasterAI
python -m venv venv
.\venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
# Edit .env — add GROQ_API_KEY and FLASK_SECRET_KEY
```

Generate a Flask secret:

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

### 3. Run

```powershell
.\start-http.bat
# or
python app.py
```

Open: **http://127.0.0.1:5000**

### 4. Security preflight (before GitHub)

```powershell
python scripts\security_preflight.py
```

See [SECURITY.md](SECURITY.md) and [GITHUB_PUBLISH.md](GITHUB_PUBLISH.md).

---

## Environment variables

Copy `.env.example` → `.env`. **Never commit `.env`.**

| Variable | Purpose |
|----------|---------|
| `GROQ_API_KEY` | AI Designer / tutor |
| `FLASK_SECRET_KEY` | Session signing |
| `FLASK_DEBUG` | `0` default; `1` only local |
| `SOC_WEBHOOK_SECRET` | Protects SOC ingest API |
| `TELEGRAM_*` | Optional notifications |

---

## SOC lab disclaimer

`/soc` is a **lab / demo operations center**:

- Alerts are simulated or pushed from lab tools (e.g. Packet Tracer monitors)
- MITRE tags + suggested playbooks are educational
- Playbooks do **not** reconfigure real firewalls
- Keep alert history small and clean for demos

With `FLASK_DEBUG=1`, use **Reset clean demo** on the SOC page (or API `POST /api/soc/reset-demo`).

---

## Project layout (high level)

```
app.py                 Flask routes
vlsm_engine.py         Addressing math
policy_engine.py       Policy-as-Code
change_ticket_engine.py  ITIL-style tickets
decision_ledger.py     Why-audit trail
handover_engine.py     ZIP capsule
soc_engine.py          Lab SOC
templates/ static/     UI
scripts/security_preflight.py
```

---

## Security

- Secrets only in `.env` (gitignored)
- No hardcoded API keys in source
- Webhook secret required for public SOC ingest
- Debug mode off by default
- Details: [SECURITY.md](SECURITY.md)

---

## License & content notice

Code is provided for education and portfolio use.  
**You** are responsible for any exam question banks, PDF sources, or third-party materials you ship with the app (copyright / ToS).

---

## Author

Built as a serious network-engineering tooling project for internships and demos.

**Pitch line:** *I don’t just calculate subnets — I produce policy-gated designs with change tickets and NOC handover packs.*
