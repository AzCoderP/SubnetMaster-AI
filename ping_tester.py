"""Safe gateway ping utilities for SubnetMaster AI."""
from __future__ import annotations

import ipaddress
import platform
import re
import subprocess


def is_valid_ipv4(host: str) -> bool:
    try:
        addr = ipaddress.ip_address(host.strip())
        return addr.version == 4
    except ValueError:
        return False


def ping_host(host: str, count: int = 2, timeout_ms: int = 2000) -> dict:
    host = host.strip()
    if not is_valid_ipv4(host):
        return {
            "host": host,
            "success": False,
            "reachable": False,
            "message": "Invalid IPv4 address.",
            "latency_ms": None,
        }

    count = max(1, min(count, 4))
    system = platform.system()

    if system == "Windows":
        cmd = ["ping", "-n", str(count), "-w", str(timeout_ms), host]
    else:
        timeout_sec = max(1, timeout_ms // 1000)
        cmd = ["ping", "-c", str(count), "-W", str(timeout_sec), host]

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        output = (proc.stdout or "") + (proc.stderr or "")
        reachable = proc.returncode == 0

        latency = None
        if system == "Windows":
            match = re.search(r"Average\s*=\s*(\d+)ms", output, re.I)
            if not match:
                match = re.search(r"(\d+)ms", output)
        else:
            match = re.search(r"min/avg/max[^=]*=\s*[\d.]+/([\d.]+)/", output)

        if match:
            try:
                latency = round(float(match.group(1)), 1)
            except ValueError:
                latency = None

        if reachable:
            message = f"Host responded ({latency}ms avg)" if latency else "Host responded."
        else:
            message = "Host unreachable or no reply (normal if device is not on your LAN)."

        return {
            "host": host,
            "success": True,
            "reachable": reachable,
            "message": message,
            "latency_ms": latency,
            "output": output[-500:],
        }
    except subprocess.TimeoutExpired:
        return {
            "host": host,
            "success": False,
            "reachable": False,
            "message": "Ping timed out.",
            "latency_ms": None,
        }
    except Exception as exc:
        return {
            "host": host,
            "success": False,
            "reachable": False,
            "message": str(exc),
            "latency_ms": None,
        }