#!/usr/bin/env python3
"""
Pre-GitHub security preflight for SubnetMaster AI.
Run from project root:
    python scripts/security_preflight.py
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FAILS: list[str] = []
WARNS: list[str] = []
OKS: list[str] = []

SECRET_PATTERNS = [
    re.compile(r"gsk_[A-Za-z0-9]{20,}"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"\d{8,10}:[A-Za-z0-9_-]{30,}"),  # Telegram bot token shape
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
]

SKIP_DIRS = {
    "venv", ".venv", ".git", "__pycache__", "node_modules",
    "ccna_exhibits", ".claude", "_ui_backup_pre_redesign",
}


def scan_file(path: Path) -> None:
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError as e:
        WARNS.append(f"Cannot read {path}: {e}")
        return
    # Skip this script (contains pattern strings)
    if path.name == "security_preflight.py":
        return
    for pat in SECRET_PATTERNS:
        if pat.search(text):
            FAILS.append(f"Possible secret pattern in {path.relative_to(ROOT)}")


def main() -> int:
    print("=== SubnetMaster AI — Security Preflight ===\n")

    env = ROOT / ".env"
    env_ex = ROOT / ".env.example"
    gitignore = ROOT / ".gitignore"

    if env.exists():
        OKS.append(".env exists locally (good for you; must stay untracked)")
    else:
        WARNS.append(".env missing — copy from .env.example for local AI/SOC features")

    if env_ex.exists():
        sample = env_ex.read_text(encoding="utf-8", errors="ignore")
        if re.search(r"(gsk_|sk-[A-Za-z0-9]{10,}|[0-9]{9,}:[A-Za-z0-9_-]{20,})", sample):
            FAILS.append(".env.example appears to contain a real-looking secret — use placeholders only")
        else:
            OKS.append(".env.example looks like placeholders only")
    else:
        FAILS.append("Missing .env.example")

    if gitignore.exists():
        gi = gitignore.read_text(encoding="utf-8", errors="ignore")
        for need in [".env", "venv/", "data/soc"]:
            if need not in gi:
                FAILS.append(f".gitignore missing rule for: {need}")
        if "!.env.example" in gi.replace("! .env.example", "!.env.example") or "!.env.example" in gi:
            OKS.append(".gitignore allows .env.example")
        OKS.append(".gitignore present")
    else:
        FAILS.append("Missing .gitignore")

    # Scan source
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in {".py", ".js", ".html", ".md", ".json", ".txt", ".bat", ".yml", ".yaml", ".toml", ".css"}:
            continue
        if path.name == ".env":
            continue
        scan_file(path)

    if not any("Possible secret" in f for f in FAILS):
        OKS.append("No obvious API key patterns in tracked-style source files")

    # SOC data size hint
    alerts = ROOT / "data" / "soc" / "alerts.json"
    if alerts.exists():
        size = alerts.stat().st_size
        if size > 100_000:
            WARNS.append(f"SOC alerts.json is large ({size} bytes) — run reset_soc_demo_data() before sharing screenshots")
        else:
            OKS.append(f"SOC alerts.json size OK ({size} bytes)")

    print("OK:")
    for x in OKS:
        print(f"  + {x}")
    if WARNS:
        print("\nWARN:")
        for x in WARNS:
            print(f"  ! {x}")
    if FAILS:
        print("\nFAIL:")
        for x in FAILS:
            print(f"  x {x}")
        print("\nResult: NOT READY — fix FAIL items before GitHub push.")
        return 1

    print("\nResult: BASIC CHECKS PASSED — still do NOT commit .env")
    print("Next: git init → git status → confirm .env is untracked → then push.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
