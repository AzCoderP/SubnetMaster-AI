# Security Policy — SubnetMaster AI

## What this project is

Local / lab network-engineering platform (VLSM, policy, change tickets, handover, CCNA/SOC lab tools).

**Not** a production SIEM, firewall controller, or multi-tenant SaaS without further hardening.

---

## Secrets (must never be public)

| Item | Where it lives | GitHub |
|------|----------------|--------|
| `GROQ_API_KEY` | `.env` only | ❌ never commit |
| `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID` | `.env` only | ❌ |
| `SOC_WEBHOOK_SECRET` | `.env` only | ❌ |
| `FLASK_SECRET_KEY` | `.env` only | ❌ |
| `SMTP_PASSWORD` | `.env` only | ❌ |
| Session / user notes / SOC alerts | `data/` | ❌ (gitignored) |
| Generated designs / exports | `exports/` | ❌ |

Template file **`.env.example`** has empty placeholders only — safe to commit.

---

## Hardening defaults (current code)

1. **No hardcoded API keys** in Python source (load via `os.getenv` + `python-dotenv`).
2. **`.gitignore`** blocks `.env`, `venv/`, SOC JSON, shares, exports, logs.
3. **SOC ingest** requires `X-SOC-Webhook-Secret` when `SOC_WEBHOOK_SECRET` is set.
4. If webhook secret is **empty**, ingest is allowed only with **`FLASK_DEBUG=1`** (local lab).
5. **`FLASK_DEBUG` defaults to `0`** — debugger off unless you opt in.
6. **Upload size** capped (`MAX_CONTENT_LENGTH` 8 MB).
7. Basic **security headers**: `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`.
8. SOC **reset-demo** API only works when `FLASK_DEBUG=1`.

---

## Before public deploy (Railway / VPS / ngrok)

- [ ] `FLASK_DEBUG=0`
- [ ] Strong `FLASK_SECRET_KEY`
- [ ] Strong `SOC_WEBHOOK_SECRET`
- [ ] Do not expose Werkzeug debugger
- [ ] Prefer reverse proxy + HTTPS
- [ ] Rotate any key that ever appeared in chat, screenshot, or git history
- [ ] Treat CCNA question banks / exhibits as **your content responsibility** (copyright)

---

## SOC honesty

SOC is a **lab / demo SIEM-lite**:

- Simulated or lab-ingested alerts
- MITRE labels + playbook *suggestions*
- Does **not** push live ACL blocks to production devices

---

## Reporting a vulnerability

If you find a secret leak or auth issue in a public fork, rotate credentials immediately and open a private report to the maintainer.

---

## Pre-push check

```bash
python scripts/security_preflight.py
```

Exit code `0` = basic checks passed.
