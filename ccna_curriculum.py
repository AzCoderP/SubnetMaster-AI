"""
CCNA 200-301 step-by-step curriculum — networking → subnetting → routing → VLANs.
Aligned with Cisco ITN / CCNA 1–4 module structure (itexamanswers.net reference).
"""
from __future__ import annotations

from typing import Any

CURRICULUM: list[dict[str, Any]] = [
    {
        "id": "networking",
        "order": 1,
        "title": "Networking Fundamentals",
        "icon": "fa-globe",
        "color": "#2563eb",
        "exam_weight": "15%",
        "description": "OSI/TCP-IP, Ethernet, cables, devices, basic connectivity.",
        "itn_ref": "CCNA 1 — Chapters 1–5",
        "steps": [
            {
                "id": "osi_tcpip",
                "title": "OSI & TCP/IP Models",
                "summary": "7 layers vs 4 layers — know which layer each protocol lives at.",
                "content": """**OSI (7 layers):** Physical → Data Link → Network → Transport → Session → Presentation → Application.

**TCP/IP (4 layers):** Network Access | Internet | Transport | Application.

**Exam must-know mapping:**
- HTTP/DNS → Application (L7)
- TCP/UDP → Transport (L4)
- IP/ICMP → Network (L3)
- Ethernet/MAC/ARP → Data Link (L2)""",
                "key_points": ["Encapsulation adds headers top-down", "De-encapsulation strips bottom-up", "PDU names: Segment, Packet, Frame"],
                "exam_trick": "If question says 'reliable delivery' → think TCP (L4). 'Best effort' → UDP or IP.",
            },
            {
                "id": "ethernet",
                "title": "Ethernet & Switching Basics",
                "summary": "MAC addresses, frames, collision domains, broadcast domains.",
                "content": """Switches learn MACs in **CAM table**. Unknown unicast → flood. Known → forward to one port.

**Half-duplex** can cause collisions/late collisions. **Full-duplex** on modern links.

A **switch** = one broadcast domain per VLAN (default VLAN 1).""",
                "key_points": ["Late collision = after 64th byte → duplex/cable issue", "Switch breaks collision domains", "Hub does NOT — avoid on exam"],
                "exam_trick": "Late collision counter increment → almost always duplex mismatch.",
            },
            {
                "id": "cables_devices",
                "title": "Cables & Network Devices",
                "summary": "Copper vs fiber, router vs switch vs AP roles.",
                "content": """**Router** — connects networks (L3), default gateway.
**Switch** — connects devices in LAN (L2).
**AP** — wireless access, bridge to wired LAN.

Fiber: cladding protects core; light travels in core (not cladding).""",
                "key_points": ["Router-on-a-stick = one physical interface, multiple sub-interfaces", "UTP categories: Cat5e, Cat6", "Single-mode vs multimode fiber"],
                "exam_trick": "Device that connects DIFFERENT networks → Router.",
            },
        ],
        "lab_ids": ["pt_basic_connectivity", "pt_ios_nav", "pt_switch_init"],
        "quiz_topic": "general",
    },
    {
        "id": "subnetting",
        "order": 2,
        "title": "Subnetting & VLSM",
        "icon": "fa-calculator",
        "color": "#059669",
        "exam_weight": "25%",
        "description": "CIDR, subnet masks, VLSM, summarization, IPv6 addressing.",
        "itn_ref": "CCNA 1 Ch.8 + CCNA 2 — IPv4/IPv6 addressing",
        "steps": [
            {
                "id": "cidr_basics",
                "title": "CIDR & Subnet Math",
                "summary": "Convert /prefix ↔ mask. Find network, broadcast, usable hosts.",
                "content": """**/24** = 255.255.255.0 → 254 usable hosts
**/25** = 255.255.255.128 → 126 hosts
**/26** = 255.255.255.192 → 62 hosts
**/30** = 255.255.255.252 → 2 hosts (point-to-point links)

**Formula:** hosts = 2^(32-prefix) - 2 (unless /31 or /32 special cases)""",
                "key_points": ["Network ID = all host bits 0", "Broadcast = all host bits 1", "Gateway usually first usable (.1)"],
                "exam_trick": "Longest prefix match wins in routing tables.",
            },
            {
                "id": "vlsm",
                "title": "VLSM Design",
                "summary": "Allocate largest subnets first from one block.",
                "content": """**VLSM steps:**
1. Sort departments by host count (largest first)
2. Allocate from remaining address pool
3. Never overlap subnets

Example: 192.168.1.0/24 → IT /25, Sales /26, Guest /27""",
                "key_points": ["Sort descending by hosts", "Use SubnetMaster AI for practice plans", "Document gateway per VLAN"],
                "exam_trick": "Exam loves 'minimum waste' — pick tightest prefix that fits hosts+2.",
            },
            {
                "id": "ipv6_subnet",
                "title": "IPv6 Addressing",
                "summary": "Link-local, unique local, global unicast, SLAAC.",
                "content": """**FE80::/10** — link-local (never routed globally)
**FC00::/7** — unique local (like private IPv4)
**2000::/3** — global unicast

IPv6 no broadcast — uses multicast/anycast instead.""",
                "key_points": ["SLAAC uses router RA messages", "/64 standard for LANs", "EUI-64 or random interface ID"],
                "exam_trick": "Not routable on Internet → unique local (FC00::/7), NOT link-local trick alone.",
            },
        ],
        "lab_ids": ["pt_subnet_scenario", "pt_vlsm", "pt_ipv6"],
        "quiz_topic": "subnetting",
    },
    {
        "id": "routing",
        "order": 3,
        "title": "Routing",
        "icon": "fa-route",
        "color": "#7c3aed",
        "exam_weight": "25%",
        "description": "Static routes, default gateway, OSPF basics, routing table.",
        "itn_ref": "CCNA 2 — Routing & Switching Essentials",
        "steps": [
            {
                "id": "static_routing",
                "title": "Static & Default Routes",
                "summary": "ip route, floating static, administrative distance.",
                "content": """**Static route:** `ip route <network> <mask> <next-hop|exit-intf>`

**Default route:** `ip route 0.0.0.0 0.0.0.0 <next-hop>` — gateway of last resort.

**Host route** /32 — specific single host (exam: /32 = host route).""",
                "key_points": ["AD: static=1, OSPF=110, EIGRP=90", "Longest prefix match", "Recursive lookup for next-hop"],
                "exam_trick": "Reach host 10.10.13.10/32 → host route (/32) in table.",
            },
            {
                "id": "ospf_basics",
                "title": "OSPF Fundamentals",
                "summary": "Areas, neighbors, DR/BDR, link-state.",
                "content": """OSPF = link-state, uses Dijkstra SPF, metric = cost (based on bandwidth).

**Area 0** = backbone — all areas connect to area 0.

`router ospf 1` → `network x.x.x.x wildcard mask area 0`""",
                "key_points": ["Wildcard mask inverse of subnet mask", "Hello/dead timers must match", "DR election on multi-access"],
                "exam_trick": "Wildcard 0.0.0.255 for /24 network statement.",
            },
            {
                "id": "troubleshoot_route",
                "title": "Routing Troubleshooting",
                "summary": "ping, traceroute, show ip route, show ip interface brief.",
                "content": """**Layered approach:**
1. Physical/link up? (`show ip interface brief`)
2. IP correct? Gateway set on PC?
3. Route in table? (`show ip route`)
4. ACL blocking?

Ping fails → check L1/L2/L3 in order.""",
                "key_points": ["show ip route", "show cdp neighbors", "traceroute shows hop-by-hop"],
                "exam_trick": "PC can't reach remote net → missing default gateway is #1 cause.",
            },
        ],
        "lab_ids": ["pt_router_lan", "pt_troubleshoot_gw", "pt_ping_traceroute"],
        "quiz_topic": "routing",
    },
    {
        "id": "vlans",
        "order": 4,
        "title": "VLANs & Switching",
        "icon": "fa-sitemap",
        "color": "#dc2626",
        "exam_weight": "20%",
        "description": "VLANs, trunking, inter-VLAN routing, STP intro, port security.",
        "itn_ref": "CCNA 2–3 — VLANs, Trunking, Inter-VLAN routing",
        "steps": [
            {
                "id": "vlan_basics",
                "title": "VLAN Fundamentals",
                "summary": "Broadcast domain segmentation, access vs trunk ports.",
                "content": """**VLAN** = logical broadcast domain on a switch.

```
vlan 10
 name SALES
interface Fa0/1
 switchport mode access
 switchport access vlan 10
```

**Trunk** carries multiple VLANs (802.1Q tagging).""",
                "key_points": ["Native VLAN untagged on trunk", "DTP can negotiate trunk (exam: know manual config safer)", "One VLAN = one subnet typically"],
                "exam_trick": "Inter-VLAN routing needs router or L3 switch — switch alone won't route between VLANs.",
            },
            {
                "id": "router_on_stick",
                "title": "Router-on-a-Stick",
                "summary": "Sub-interfaces with dot1Q encapsulation.",
                "content": """```
interface Gi0/0.10
 encapsulation dot1Q 10
 ip address 192.168.10.1 255.255.255.0
```

Switch trunk to router. Each sub-interface = one VLAN gateway.""",
                "key_points": ["Sub-interface number often matches VLAN ID", "Trunk on switch port to router", "PC gateway = router sub-int IP"],
                "exam_trick": "Match VLAN ID in encapsulation dot1Q and switch access VLAN.",
            },
            {
                "id": "stp_security",
                "title": "STP & Port Security",
                "summary": "Loop prevention, BPDU, sticky MAC, SSH.",
                "content": """**STP** blocks redundant paths to prevent loops. Root bridge elected.

**Port security:** limit MACs, violation modes (shutdown, restrict, protect).

Always use **SSH** not Telnet for management.""",
                "key_points": ["Root port / designated port roles", "BPDU guard on access ports", "switchport port-security maximum 2"],
                "exam_trick": "Port security violation shutdown → err-disabled; `shutdown` + `no shutdown` to recover.",
            },
        ],
        "lab_ids": ["pt_vlsm_physical", "pt_troubleshoot_connectivity", "pt_ssh"],
        "quiz_topic": "switching",
    },
]


def get_all_modules() -> list[dict]:
    return [
        {k: v for k, v in m.items() if k != "steps"}
        | {"step_count": len(m["steps"])}
        for m in CURRICULUM
    ]


def get_module(module_id: str) -> dict | None:
    for m in CURRICULUM:
        if m["id"] == module_id:
            return m
    return None


def get_reteach_snippet(topic: str) -> dict | None:
    """Return a mini-lesson when student answers wrong in adaptive mode."""
    topic_map = {
        "subnetting": "subnetting",
        "routing": "routing",
        "switching": "vlans",
        "ipv6": "subnetting",
        "tcp_ip": "networking",
        "wan": "routing",
        "security": "vlans",
        "wireless": "networking",
        "general": "networking",
    }
    module_id = topic_map.get(topic, "networking")
    mod = get_module(module_id)
    if not mod or not mod["steps"]:
        return None
    step = mod["steps"][0]
    return {
        "module": mod["title"],
        "title": step["title"],
        "summary": step["summary"],
        "content": step["content"],
        "key_points": step["key_points"],
        "exam_trick": step["exam_trick"],
        "module_id": module_id,
    }


def get_progress(session: dict) -> dict:
    completed = session.get("ccna_curriculum_progress", {})
    total_steps = sum(len(m["steps"]) for m in CURRICULUM)
    done = sum(len(v) for v in completed.values())
    return {
        "completed_steps": done,
        "total_steps": total_steps,
        "percent": round(done / total_steps * 100) if total_steps else 0,
        "modules": completed,
    }


def mark_step_complete(session: dict, module_id: str, step_id: str) -> None:
    progress = session.setdefault("ccna_curriculum_progress", {})
    steps = progress.setdefault(module_id, [])
    if step_id not in steps:
        steps.append(step_id)