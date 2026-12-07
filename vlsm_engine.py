import ipaddress
import math
from itertools import islice
from typing import Optional, Tuple, List, Dict, Any

# =============================================================================
# VERSION DETECTION & HELPERS
# =============================================================================

def get_ip_version(cidr: str) -> Optional[int]:
    """Return 4 or 6, or None if invalid."""
    cidr = cidr.strip()
    try:
        if '/' in cidr:
            net = ipaddress.ip_network(cidr, strict=False)
            return net.version
        else:
            addr = ipaddress.ip_address(cidr)
            return addr.version
    except Exception:
        return None


def is_ipv6(cidr: str) -> bool:
    return get_ip_version(cidr) == 6


def is_ipv4(cidr: str) -> bool:
    return get_ip_version(cidr) == 4


def expand_ipv6(addr: str) -> str:
    """Expand a compressed IPv6 address to full form."""
    try:
        return str(ipaddress.IPv6Address(addr)).upper()
    except Exception:
        return addr


def compress_ipv6(addr: str) -> str:
    """Compress an IPv6 address to shortest form."""
    try:
        return str(ipaddress.IPv6Address(addr))
    except Exception:
        return addr


def get_ipv6_address_type(address: str) -> Dict[str, str]:
    """Return detailed type info for an IPv6 address."""
    try:
        ip = ipaddress.IPv6Address(address)
        info = {
            "compressed": str(ip),
            "expanded": str(ip).replace("::", "").zfill(32)[:39],  # rough
            "is_global": "Yes" if ip.is_global else "No",
            "is_link_local": "Yes" if ip.is_link_local else "No",
            "is_private": "Yes" if ip.is_private else "No",
            "is_loopback": "Yes" if ip.is_loopback else "No",
            "is_multicast": "Yes" if ip.is_multicast else "No",
            "is_unspecified": "Yes" if ip.is_unspecified else "No",
        }
        if ip.is_global:
            info["scope"] = "Global Unicast (Internet routable)"
        elif ip.is_link_local:
            info["scope"] = "Link-Local (FE80::/10) - only on local link"
        elif ip.is_private:
            info["scope"] = "Unique Local (ULA, FC00::/7) - private"
        else:
            info["scope"] = "Special"
        return info
    except Exception as e:
        return {"error": str(e)}


def recommend_ipv6_prefix(usage: str = "lan") -> int:
    """
    Professional recommendation for IPv6 prefix lengths.
    Common best practices (RFC + real world).
    """
    usage = usage.lower().strip()
    recommendations = {
        "lan": 64,           # Standard for most LANs / customer sites
        "vlan": 64,
        "guest": 64,
        "wifi": 64,
        "servers": 64,
        "dmz": 64,
        "ptp": 127,          # or 126 - Point-to-Point links (RFC 6164 recommends /127)
        "p2p": 127,
        "loopback": 128,     # Single host
        "loop": 128,
        "wan": 48,           # Typical customer WAN allocation from ISP
        "site": 48,
        "campus": 48,
        "branch": 56,        # Common for branches
        "iot": 60,
        "management": 64,
    }
    return recommendations.get(usage, 64)


def ipv6_usable_addresses(prefix_len: int) -> int:
    """Return theoretical usable addresses in a /prefix (2^(128-prefix))."""
    if prefix_len < 0 or prefix_len > 128:
        return 0
    return 2 ** (128 - prefix_len)


# =============================================================================
# IPv4 (existing behavior preserved)
# =============================================================================

def calculate_vlsm(base_network: str, departments: dict):
    try:
        network = ipaddress.IPv4Network(base_network, strict=False)
        if not departments or len(departments) > 512:
            return None, "Provide 1–512 departments."
        if any(not isinstance(v, int) or isinstance(v, bool) or v < 1 for v in departments.values()):
            return None, "Host counts must be positive integers."
        cursor, results = int(network.network_address), []
        for name, count in sorted(departments.items(), key=lambda item: item[1], reverse=True):
            bits = (count + 1).bit_length()
            prefix = 32 - bits
            if not 1 <= prefix <= 30:
                return None, "Requested subnet is too large."
            size = 1 << bits
            start = ((cursor + size - 1) // size) * size
            if start + size - 1 > int(network.broadcast_address):
                return None, "Insufficient address space."
            allocated = ipaddress.IPv4Network((start, prefix))
            cursor = start + size
            usable = size - 2
            results.append({"department": name, "required": count, "usable": usable,
                "network_id": str(allocated.network_address), "prefix": prefix, "prefix_str": f"/{prefix}",
                "subnet_mask": str(allocated.netmask), "wildcard": str(allocated.hostmask),
                "gateway": str(allocated.network_address + 1), "first_host": str(allocated.network_address + 1),
                "last_host": str(allocated.broadcast_address - 1), "broadcast": str(allocated.broadcast_address),
                "total_ips": size, "wasted_ips": usable - count, "version": 4})
        return results, None
    except (ValueError, TypeError) as exc:
        return None, str(exc)


def get_network_summary(base_network: str, results: list):
    try:
        if is_ipv6(base_network):
            return get_ipv6_network_summary(base_network, results)
        network = ipaddress.IPv4Network(base_network, strict=False)
        total_allocated = sum(r.get("total_ips", 0) for r in results)
        total_available = network.num_addresses
        used_percent = (total_allocated / total_available) * 100 if total_available else 0
        return {
            "base_network": base_network,
            "total_available": total_available,
            "total_allocated": total_allocated,
            "remaining_ips": total_available - total_allocated,
            "used_percent": round(used_percent, 2),
            "version": 4,
        }
    except Exception as e:
        return {"error": str(e)}


# =============================================================================
# IPv6 SUPPORT (NEW PROFESSIONAL IMPLEMENTATION)
# =============================================================================

def calculate_vlsm_ipv6(base_network: str, departments: dict):
    """Each size is the number of /64 networks required, rounded up to a power of two."""
    try:
        base = ipaddress.IPv6Network(base_network, strict=False)
        if not departments or len(departments) > 512 or base.prefixlen > 64:
            return None, "Use a base prefix no longer than /64 and 1–512 departments."
        if any(not isinstance(v, int) or isinstance(v, bool) or v < 1 for v in departments.values()):
            return None, "IPv6 /64 counts must be positive integers."
        cursor, results = int(base.network_address), []
        for name, count in sorted(departments.items(), key=lambda item: item[1], reverse=True):
            prefix = 64 - (count - 1).bit_length()
            if prefix < base.prefixlen:
                return None, "Insufficient IPv6 prefix space."
            size = 1 << (128 - prefix)
            start = ((cursor + size - 1) // size) * size
            if start + size - 1 > int(base.broadcast_address):
                return None, "Insufficient IPv6 prefix space."
            net = ipaddress.IPv6Network((start, prefix))
            cursor = start + size
            results.append({"department": name, "required": count, "usable": 1 << (64-prefix),
                "network_id": str(net.network_address), "prefix": prefix, "prefix_str": f"/{prefix}",
                "subnet_mask": f"/{prefix}", "wildcard": "N/A", "gateway": str(net.network_address+1),
                "first_host": str(net.network_address+1), "last_host": str(net.broadcast_address), "broadcast": "N/A",
                "total_ips": size, "wasted_ips": 0, "version": 6,
                "note": "Required and usable are counts of /64 prefixes, not individual hosts."})
        return results, None
    except (ValueError, TypeError) as exc:
        return None, str(exc)


def get_ipv6_network_summary(base_network: str, results: list) -> Dict[str, Any]:
    try:
        network = ipaddress.IPv6Network(base_network, strict=False)
        total_allocated = sum(r.get("total_ips", 0) for r in results)
        total_available = network.num_addresses
        used_percent = (total_allocated / total_available) * 100 if total_available > 0 else 0

        return {
            "base_network": base_network,
            "total_available": total_available,
            "total_allocated": total_allocated,
            "remaining_ips": total_available - total_allocated,
            "used_percent": round(used_percent, 2),
            "version": 6,
            "note": "IPv6 allocation uses prefix lengths (not host counts like IPv4). /64 is standard for most LANs.",
        }
    except Exception as e:
        return {"error": str(e)}


def calculate_ipv6_subnets(base: str, new_prefix: int) -> List[str]:
    """Simple helper: given a base IPv6 prefix, return list of sub-prefixes."""
    try:
        net = ipaddress.IPv6Network(base, strict=False)
        if new_prefix < net.prefixlen or new_prefix > 128 or 2 ** (new_prefix-net.prefixlen) > 4096:
            return ["Error: request at most 4096 subnets."]
        return [str(s) for s in net.subnets(new_prefix=new_prefix)]
    except Exception as e:
        return [f"Error: {e}"]


# =============================================================================
# UNIFIED ENTRYPOINT (recommended for new code)
# =============================================================================

def calculate_subnet_plan(base_network: str, departments: dict):
    """
    Smart entry point that automatically chooses IPv4 or IPv6.
    Returns (results, error, version)
    """
    version = get_ip_version(base_network)
    if version == 4:
        results, error = calculate_vlsm(base_network, departments)
        return results, error, 4
    elif version == 6:
        results, error = calculate_vlsm_ipv6(base_network, departments)
        return results, error, 6
    else:
        return None, f"Keçərsiz şəbəkə: {base_network} (nə IPv4, nə də IPv6)", None


# =============================================================================
# NEW: Standalone professional IPv6 Prefix Planner (fixed size subnets)
# This is the clean "new IPv6 function" users asked for.
# =============================================================================

def plan_ipv6_prefixes(base_prefix: str, subnet_prefix: int, count: int = None) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """
    NEW dedicated IPv6 function.
    Split a base IPv6 prefix into a number of equal-sized subnets.

    Example:
        plan_ipv6_prefixes("2001:db8:cafe::/48", 56, 16)
        → gives 16 x /56 prefixes

    If count is None or 0, it will generate as many as fit (or reasonable default).
    """
    try:
        base = ipaddress.IPv6Network(base_prefix, strict=False)
    except Exception as e:
        return [], f"Invalid IPv6 prefix: {e}"

    if not (base.prefixlen < subnet_prefix <= 128):
        return [], f"Target subnet prefix /{subnet_prefix} must be larger than base /{base.prefixlen} and <= 128"

    try:
        limit = 256 if count in (None, 0) else count
        if not isinstance(limit, int) or not 1 <= limit <= 4096:
            return [], "Request 1–4096 subnets."
        subnets = list(islice(base.subnets(new_prefix=subnet_prefix), limit))
    except Exception as e:
        return [], f"Cannot subnet: {e}"

    if count and count > 0:
        subnets = subnets[:count]

    results = []
    for i, net in enumerate(subnets):
        try:
            gw = str(net.network_address + 1)
        except Exception:
            gw = str(net.network_address) + "1"

        results.append({
            "department": f"Subnet-{i+1}",
            "required": 1,
            "usable": net.num_addresses,
            "network_id": str(net.network_address),
            "prefix": subnet_prefix,
            "prefix_str": f"/{subnet_prefix}",
            "subnet_mask": f"/{subnet_prefix}",
            "wildcard": "N/A",
            "gateway": gw,
            "first_host": gw,
            "last_host": "IPv6 large range",
            "broadcast": "N/A",
            "total_ips": net.num_addresses,
            "wasted_ips": 0,
            "version": 6,
            "cidr": str(net),
            "note": "IPv6 fixed-size allocation",
        })

    return results, None


def get_ipv6_recommendations() -> dict:
    """Return nice recommendations for common IPv6 planning."""
    return {
        "common_lan": 64,
        "branch": 56,
        "site": 48,
        "p2p": 127,
        "loopback": 128,
        "explanation": "Most LANs get a /64 so every device can do SLAAC. Give branches /56 so they can make many /64s."
    }