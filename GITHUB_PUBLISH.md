# GitHub-a çıxmazdan əvvəl (checklist)

Bu faylı oxuyub **hamısını tick** et — sonra `git init` / remote / push.

## 1) Sirrlər

- [ ] `.env` faylı **yalnız** sənin PC-ndədir
- [ ] `.env` heç vaxt `git add` olunmayıb (`git status`-da olmamalıdır)
- [ ] `.env.example` yalnız boş placeholder-dır
- [ ] `python scripts/security_preflight.py` → exit 0
- [ ] Əgər key kiməsə görünübsə → **rotate** (Groq / Telegram / Flask secret)

## 2) Data

- [ ] SOC alert-lər clean demo-dur (230+ köhnə spam yox)
- [ ] `data/soc/*.json` gitignore-dadır
- [ ] `exports/` boş və ya gitignore
- [ ] Screenshot-larda token / chat id görünmür

## 3) Kod mesajı (dürüst)

- [ ] README-də: **lab SOC**, production SIEM deyil
- [ ] Core hekayə: Design → Policy → Ticket → Handover
- [ ] CCNA materialların lisenziyasına sən cavabdehsən

## 4) İlk push (sən edəcəksən — mən hələ push etmirəm)

```powershell
cd "C:\Users\cavid\OneDrive\Desktop\ProjectP028\SubnetmasterAI"
python scripts\security_preflight.py
git init
git add .
git status
# CRITICAL: .env SIYAHIDA OLMAMALIDIR
git commit -m "Initial public release: SubnetMaster AI (design, policy, ticket, handover)"
# GitHub-da boş repo yarat, sonra:
# git remote add origin https://github.com/USERNAME/SubnetMaster-AI.git
# git branch -M main
# git push -u origin main
```

## 5) Push-dan sonra

- [ ] GitHub-da `.env` yoxdur
- [ ] Code → search: `GROQ` / `gsk_` / bot token yoxdur
- [ ] README clone + `cp .env.example .env` işləyir

## Repo adı tövsiyəsi

`SubnetMaster-AI` və ya `subnetmaster-ai`
