"""TF010: ingress newly opened to the whole internet (0.0.0.0/0 or ::/0).

Each extractor turns one side (before/after) of a resource into a set of :class:`Opening` tuples.
An opening after the change is reported only when the openings before the change, from the same
source, did not already cover it (same or broader protocol, port ranges merged), so existing exposure
and narrowing changes are not flagged.

Network ACLs (aws_network_acl, aws_network_acl_rule) are covered too, one severity level lower than
security groups: an ACL is stateless and coarse, traffic still has to pass a security group, and a
lower-numbered deny rule may block it.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any, NamedTuple

from ..model import Finding, Severity
from .plan import PlannedChange

WORLD_CIDRS = frozenset({"0.0.0.0/0", "::/0"})
_AZURE_WORLD = frozenset({"*", "0.0.0.0/0", "0.0.0.0", "::/0", "internet", "any"})

# Ports that should never face the internet. Opening any of them (or all ports) is CRITICAL.
ADMIN_PORTS: dict[int, str] = {
    22: "SSH", 23: "Telnet", 445: "SMB", 3389: "RDP", 5900: "VNC",
    3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 1521: "Oracle", 27017: "MongoDB",
    6379: "Redis", 11211: "Memcached", 9200: "Elasticsearch", 5984: "CouchDB",
    2375: "Docker API", 2376: "Docker API", 2379: "etcd", 10250: "kubelet",
}
WEB_PORTS = frozenset({80, 443})
_ICMP = frozenset({"icmp", "icmpv6", "1", "58"})
_ALL_PROTOCOLS = frozenset({"-1", "all", "*"})


class Opening(NamedTuple):
    protocol: str  # "all", "tcp", "udp", ...
    low: int
    high: int
    source: str


def _proto(value: Any) -> str:
    p = str(value if value is not None else "-1").lower()
    return {"6": "tcp", "17": "udp"}.get(p, "all" if p in _ALL_PROTOCOLS else p)


def _int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _port_span(protocol: str, low: Any, high: Any) -> tuple[int, int]:
    if protocol == "all":
        return 0, 65535
    lo, hi = _int(low, 0), _int(high, 65535)
    if lo <= 0 and hi <= 0:  # AWS uses 0/0 or -1/-1 for "all ports" with some protocols
        return 0, 65535
    return max(lo, 0), hi


def _parse_range(text: Any) -> tuple[int, int]:
    s = str(text).strip()
    if s in ("*", ""):
        return 0, 65535
    if "-" in s:
        lo, _, hi = s.partition("-")
        return _int(lo, 0), _int(hi, 65535)
    port = _int(s, -1)
    return (port, port) if port >= 0 else (0, 65535)


def _items(value: Any) -> list:
    return value if isinstance(value, list) else []


def _world(value: Any) -> bool:
    return isinstance(value, str) and value in WORLD_CIDRS


def _aws_rule(rule: Any) -> set[Opening]:
    if not isinstance(rule, dict):
        return set()
    protocol = _proto(rule.get("protocol"))
    low, high = _port_span(protocol, rule.get("from_port"), rule.get("to_port"))
    sources = [c for c in _items(rule.get("cidr_blocks")) + _items(rule.get("ipv6_cidr_blocks")) if _world(c)]
    return {Opening(protocol, low, high, c) for c in sources}


def _aws_security_group(state: dict) -> set[Opening]:
    out: set[Opening] = set()
    for rule in _items(state.get("ingress")):
        out |= _aws_rule(rule)
    return out


def _aws_security_group_rule(state: dict) -> set[Opening]:
    return _aws_rule(state) if state.get("type") == "ingress" else set()


def _aws_vpc_ingress_rule(state: dict) -> set[Opening]:
    protocol = _proto(state.get("ip_protocol"))
    low, high = _port_span(protocol, state.get("from_port"), state.get("to_port"))
    return {Opening(protocol, low, high, c) for c in (state.get("cidr_ipv4"), state.get("cidr_ipv6"))
            if _world(c)}


def _gcp_firewall(state: dict) -> set[Opening]:
    if str(state.get("direction") or "INGRESS").upper() != "INGRESS" or state.get("disabled") is True:
        return set()
    sources = [s for s in _items(state.get("source_ranges")) if _world(s)]
    out: set[Opening] = set()
    for allow in _items(state.get("allow")):
        if not isinstance(allow, dict):
            continue
        protocol = _proto(allow.get("protocol"))
        ranges = [_parse_range(p) for p in _items(allow.get("ports"))] or [(0, 65535)]
        out |= {Opening(protocol, lo, hi, src) for lo, hi in ranges for src in sources}
    return out


def _azure_rule(rule: Any) -> set[Opening]:
    if not isinstance(rule, dict):
        return set()
    if str(rule.get("direction", "")).lower() != "inbound" or str(rule.get("access", "")).lower() != "allow":
        return set()
    prefixes = [rule.get("source_address_prefix")] + _items(rule.get("source_address_prefixes"))
    sources = {str(p) for p in prefixes if isinstance(p, str) and p.lower() in _AZURE_WORLD}
    if not sources:
        return set()
    protocol = _proto(rule.get("protocol"))
    ports = [rule.get("destination_port_range")] + _items(rule.get("destination_port_ranges"))
    ranges = [_parse_range(p) for p in ports if p not in (None, "")] or [(0, 65535)]
    return {Opening(protocol, lo, hi, src) for lo, hi in ranges for src in sources}


def _azure_nsg(state: dict) -> set[Opening]:
    out: set[Opening] = set()
    for rule in _items(state.get("security_rule")):
        out |= _azure_rule(rule)
    return out


def _nacl_entry(entry: Any, action_key: str) -> set[Opening]:
    if not isinstance(entry, dict) or str(entry.get(action_key, "")).lower() != "allow":
        return set()
    protocol = _proto(entry.get("protocol"))
    low, high = _port_span(protocol, entry.get("from_port"), entry.get("to_port"))
    return {Opening(protocol, low, high, c) for c in (entry.get("cidr_block"), entry.get("ipv6_cidr_block"))
            if _world(c)}


def _aws_network_acl(state: dict) -> set[Opening]:
    out: set[Opening] = set()
    for entry in _items(state.get("ingress")):
        out |= _nacl_entry(entry, "action")
    return out


def _aws_network_acl_rule(state: dict) -> set[Opening]:
    return set() if state.get("egress") is True else _nacl_entry(state, "rule_action")


EXTRACTORS: dict[str, Callable[[dict], set[Opening]]] = {
    "aws_security_group": _aws_security_group,
    "aws_default_security_group": _aws_security_group,
    "aws_security_group_rule": _aws_security_group_rule,
    "aws_vpc_security_group_ingress_rule": _aws_vpc_ingress_rule,
    "google_compute_firewall": _gcp_firewall,
    "azurerm_network_security_rule": _azure_rule,
    "azurerm_network_security_group": _azure_nsg,
    "aws_network_acl": _aws_network_acl,
    "aws_default_network_acl": _aws_network_acl,
    "aws_network_acl_rule": _aws_network_acl_rule,
}
NACL_TYPES = frozenset({"aws_network_acl", "aws_default_network_acl", "aws_network_acl_rule"})


def _openings(ch: PlannedChange, side: str) -> set[Opening]:
    state = ch.before if side == "before" else ch.after
    return EXTRACTORS[ch.type](state) if isinstance(state, dict) else set()


def covered(o: Opening, before: Iterable[Opening]) -> bool:
    """True if openings from the same source with the same or a broader protocol cover o's ports."""
    spans = sorted((b.low, b.high) for b in before
                   if b.source == o.source and (b.protocol == "all" or b.protocol == o.protocol))
    reach = o.low
    for low, high in spans:
        if low > reach:
            break
        reach = max(reach, high + 1)
        if reach > o.high:
            return True
    return reach > o.high


def _admin_ports(o: Opening) -> list[int]:
    return [p for p in ADMIN_PORTS if o.low <= p <= o.high]


def _is_all(o: Opening) -> bool:
    return o.low <= 0 and o.high >= 65535


def _label(o: Opening) -> str:
    if _is_all(o):
        ports = "all ports"
    elif o.low == o.high:
        ports = f"port {o.low}"
    else:
        ports = f"ports {o.low}-{o.high}"
    proto = "all protocols" if o.protocol == "all" else o.protocol
    return f"{proto} {ports} from {o.source}"


def _severity(o: Opening) -> Severity | None:
    if o.protocol in _ICMP:
        return None
    if _is_all(o) or _admin_ports(o):
        return Severity.CRITICAL
    if o.low == o.high and o.low in WEB_PORTS:
        return None  # public HTTP/HTTPS is normal
    return Severity.HIGH


def _title(flagged: Iterable[Opening]) -> str:
    flagged = list(flagged)
    if any(_is_all(o) for o in flagged):
        return "All ports opened to the internet"
    admin = sorted({p for o in flagged for p in _admin_ports(o)})
    if admin:
        names = ", ".join(f"{ADMIN_PORTS[p]} ({p})" for p in admin[:4])
        return f"{names} opened to the internet"
    return "Ingress opened to the internet"


def world_ingress(ch: PlannedChange) -> list[Finding]:
    if ch.type not in EXTRACTORS or ch.action not in ("create", "update", "replace") or ch.deposed:
        return []
    before = _openings(ch, "before") if ch.action != "create" else set()
    new = [o for o in _openings(ch, "after") if not covered(o, before)]
    scored = [(o, _severity(o)) for o in new]
    flagged = sorted((o for o, s in scored if s is not None), key=lambda o: (o.low, o.high, o.protocol, o.source))
    if not flagged:
        return []
    severity = max(s for _, s in scored if s is not None)
    title = _title(flagged)
    detail = ("A new rule accepts connections from any address on the internet. Exposed admin and database "
              "ports are scanned and brute-forced within minutes.")
    if ch.type in NACL_TYPES:
        severity = Severity(max(severity - 1, Severity.LOW))
        title += " (network ACL)"
        detail = ("A network ACL now allows inbound traffic from any address. Security groups still apply, so "
                  "this is one level below the same opening on a security group, but the subnet-level guard "
                  "is gone.")
    return [Finding(
        rule_id="TF010", severity=severity, category="security", address=ch.address, title=title,
        detail=detail,
        evidence=[f"ingress: {_label(o)}" for o in flagged],
        remediation="Limit the source to known CIDR ranges or a security group, and reach admin ports through "
                    "a bastion, VPN or Session Manager instead.",
    )]
