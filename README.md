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
git clone --recurse-submodules https://github.com/AzCoderP/SubnetMaster-AI.git
cd SubnetMaster-AI
python -m venv venv
.\venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
# Edit .env — add GROQ_API_KEY and FLASK_SECRET_KEY
```

For an existing checkout, run `git submodule update --init --recursive` to fetch Unpacket.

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

### Workspace interface

The responsive workspace uses a desktop sidebar and mobile bottom navigation.
The default dashboard and new navigation use Azerbaijani, with English copy
available through Settings.

| Screen | URL |
|--------|-----|
| Dashboard | `/` |
| Manual VLSM | `/planner` |
| AI Designer | `/designer` |
| Current results | `/result` |
| Network diagram + PNG export | `/topology` |
| Vendor configurations + copy / text download | `/configurations` |
| Current-plan conflict check | `/radar` |
| Reports and exports | `/reports` |
| Saved local projects | `/projects` |
| Display name, language and theme | `/settings` |

The Academy at `/ccna` includes a responsive learning-path dashboard, real
lesson progress, expandable curriculum modules, topic practice and existing
exam/review actions. Continue learning opens the first unfinished lesson.
The Pro button is a disabled future placeholder with no payment or feature flow.

### Packet Tracer lab analyzer

Open `/lab-check` (also available at `/teacher`) to upload a standard `.pkt`.
Files are processed locally and are not saved or sent to AI services.

- **Diagnostics:** a percentage over explicit static IPv4 checks; no score is
  returned when there are no assessable facts. Unrecognized devices and review
  items remain visible and do not silently count as passed.
- **Reference:** upload a correct `.pkt` with matching device names. Compares
  device presence, IPv4/masks, saved gateways, interface admin commands, dot1Q
  VLANs and VLAN definitions. It does not compare every reference feature.
- **Rubric:** upload JSON containing `{"rules": [...]}`. Supported rule types:
  `device`, `interface_ipv4`, `endpoint_ipv4`, `vlans`, `config_contains`.
  Each rule has positive `points`; the percentage is earned / possible × 100.
  Download an editable example from `/labs/rubric-example.json`.

The total upload limit is 8 MB; rubric JSON is limited to 64 KB. Corrupt files,
unsupported encryption/layouts, and `.pka` / `.pkz` activity packages are rejected.
This analyzer does not run Packet Tracer, ping tests, routing convergence,
physical link checks, DHCP simulations or official Cisco activity grading.
Existing scored challenges remain available at `/challenges`.

To generate Packet Tracer files, provide your own `templates/packet_tracer/base_lab.pkt`.
The test for this template is skipped when the file is absent.

Save a calculated or demo plan from Results → Save project. Projects are stored
in gitignored `data/projects/` and belong to the current browser session; this
is a local library, not an account system. Keep a stable `FLASK_SECRET_KEY`
in `.env` to retain access across server restarts. Existing Academy, SOC,
IPAM, lab and career features remain accessible from the sidebar and search.

Validate workspace routes and project save/open behavior:

```powershell
.\venv\Scripts\python.exe -m unittest discover -s tests -v
```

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
