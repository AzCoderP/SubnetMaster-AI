import ipaddress
import math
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
    """Original IPv4 VLSM. Preserved for backward compatibility."""
    try:
        network = ipaddress.IPv4Network(base_network, strict=False)
    except ValueError as e:
        return None, f"Keçərsiz şəbəkə ünvanı: {e}"

    sorted_deps = sorted(departments.items(), key=lambda x: x[1], reverse=True)
    pool = [network]
    results = []

    for dep_name, host_count in sorted_deps:
        if host_count < 1:
            return None, f"'{dep_name}' üçün host sayı ən azı 1 olmalıdır."

        needed = host_count + 2
        host_bits = math.ceil(math.log2(needed))
        new_prefix = 32 - host_bits

        if new_prefix < 1 or new_prefix > 30:
            return None, f"'{dep_name}' üçün prefiks (/{new_prefix}) etibarsızdır."

        if not pool:
            return None, "Şəbəkədə kifayət qədər IP qalmadı!"

        current_block = pool.pop(0)

        try:
            subnets = list(current_block.subnets(new_prefix=new_prefix))
        except ValueError as e:
            return None, f"'{dep_name}' üçün subnet yaradıla bilmədi: {e}"

        allocated = subnets[0]
        pool = subnets[1:] + pool
        usable = allocated.num_addresses - 2

        results.append({
            "department": dep_name,
            "required": host_count,
            "usable": usable,
            "network_id": str(allocated.network_address),
            "prefix": new_prefix,
            "prefix_str": f"/{new_prefix}",
            "subnet_mask": str(allocated.netmask),
            "wildcard": str(allocated.hostmask),
            "gateway": str(allocated.network_address + 1),
            "first_host": str(allocated.network_address + 2),
            "last_host": str(allocated.broadcast_address - 1),
            "broadcast": str(allocated.broadcast_address),
            "total_ips": allocated.num_addresses,
            "wasted_ips": usable - host_count,
            "version": 4,
        })

    return results, None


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

def calculate_vlsm_ipv6(base_network: str, departments: dict) -> Tuple[Optional[List[Dict]], Optional[str]]:
    """
    Robust professional IPv6 hierarchical prefix allocation.
    
    departments: {"DeptName": N}  → N = how many sub-prefixes (or /64 blocks) you need.
    We allocate the smallest power-of-two prefix large enough.
    """
    try:
        base = ipaddress.IPv6Network(base_network, strict=False)
    except ValueError as e:
        return None, f"Keçərsiz IPv6 şəbəkəsi: {e}"

    sorted_deps = sorted(departments.items(), key=lambda x: x[1], reverse=True)
    pool: List[ipaddress.IPv6Network] = [base]
    results: List[Dict[str, Any]] = []

    for dep_name, size in sorted_deps:
        if size < 1:
            return None, f"'{dep_name}' üçün ölçü ən azı 1 olmalıdır."

        if not pool:
            return None, f"'{dep_name}' üçün kifayət qədər IPv6 prefiksi qalmadı!"

        current_block = pool.pop(0)
        current_plen = current_block.prefixlen

        # How many child prefixes do we need from THIS block?
        needed = max(1, size)
        bits = math.ceil(math.log2(needed)) if needed > 1 else 0
        target_plen = current_plen + bits

        # Safety caps
        if target_plen > 126:
            target_plen = 126
        if target_plen <= current_plen:
            target_plen = current_plen + 1   # always carve at least one level

        try:
            child_subnets = list(current_block.subnets(new_prefix=target_plen))
        except ValueError as e:
            return None, f"'{dep_name}' üçün IPv6 prefiksi yaradıla bilmədi: {e}"

        if not child_subnets:
            return None, f"'{dep_name}' üçün kifayət qədər yer yoxdur (/{target_plen})."

        allocated = child_subnets[0]
        remaining = child_subnets[1:]

        # Put remaining pieces back into pool (largest first for better packing)
        pool = sorted(remaining + pool, key=lambda n: n.prefixlen)

        total_addrs = allocated.num_addresses

        # Proper gateway: PREFIX::1  (standard recommendation)
        try:
            gw = str(allocated.network_address + 1)
        except Exception:
            gw = str(allocated.network_address) + "1"

        results.append({
            "department": dep_name,
            "required": size,
            "usable": total_addrs,
            "network_id": str(allocated.network_address),
            "prefix": target_plen,
            "prefix_str": f"/{target_plen}",
            "subnet_mask": f"/{target_plen}",
            "wildcard": "N/A",
            "gateway": gw,
            "first_host": str(allocated.network_address + 1) if allocated.prefixlen < 127 else str(allocated.network_address),
            "last_host": "Many (2^(128-prefixlen)-1)",
            "broadcast": "N/A (IPv6 uses multicast)",
            "total_ips": total_addrs,
            "wasted_ips": 0,
            "version": 6,
            "note": "IPv6: /64 standard for LANs (SLAAC). /127 for P2P links (RFC 6164).",
            "ip_explanation": {
                "network_id": "IPv6 network prefix (no broadcast).",
                "gateway": "Recommended first usable ::1 or network+1 for the router.",
                "first_host": "First address after network ID.",
                "last_host": "Huge space — not practically enumerated.",
                "broadcast": "IPv6 has no broadcast; uses solicited-node multicast.",
            }
        })

    return results, None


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
        subnets = list(base.subnets(new_prefix=subnet_prefix))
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