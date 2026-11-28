"""CFN010: ingress newly opened to the whole internet (0.0.0.0/0 or ::/0).

Needs property values (``--include-property-values``): the openings in ``BeforeContext`` and
``AfterContext`` are compared and only new ones are reported, so existing exposure is not re-flagged.
"""

from __future__ import annotations

from typing import Any

from ..model import Finding, Severity
from ..terraform.network import ADMIN_PORTS, WEB_PORTS, WORLD_CIDRS, Opening
from ..terraform.values import MISSING
from .changeset import StackChange

_ICMP = frozenset({"icmp", "icmpv6", "1", "58"})
_ALL = frozenset({"-1", "all", "*"})


def _proto(value: Any) -> str:
    p = str(value if value is not None else "-1").lower()
    return {"6": "tcp", "17": "udp"}.get(p, "all" if p in _ALL else p)


def _int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _rule(rule: Any) -> set[Opening]:
    if not isinstance(rule, dict):
        return set()
    protocol = _proto(rule.get("IpProtocol"))
    if protocol == "all":
        low, high = 0, 65535
    else:
        low, high = _int(rule.get("FromPort"), 0), _int(rule.get("ToPort"), 65535)
        if low <= 0 and high <= 0:  # -1/-1 means all ports
            low, high = 0, 65535
        low = max(low, 0)
    sources = [c for c in (rule.get("CidrIp"), rule.get("CidrIpv6")) if c in WORLD_CIDRS]
    return {Opening(protocol, low, high, c) for c in sources}


def _openings(ch: StackChange, side: str) -> set[Opening] | None:
    """Openings on one side; None when the values are not in the change set."""
    if ch.type == "AWS::EC2::SecurityGroup":
        rules = ch.value(side, ("SecurityGroupIngress",))
        if rules is MISSING:
            return None
        out: set[Opening] = set()
        for rule in rules if isinstance(rules, list) else []:
            out |= _rule(rule)
        return out
    # AWS::EC2::SecurityGroupIngress: the rule properties sit at the top level.
    if side == "before" and ch.is_add:
        return set()
    if ch.before_context is None and ch.after_context is None:
        return None
    ctx = ch.before_context if side == "before" else ch.after_context
    props = ctx.get("Properties") if isinstance(ctx, dict) else None
    return _rule(props) if isinstance(props, dict) else set()


def _admin_ports(o: Opening) -> list[int]:
    return [p for p in ADMIN_PORTS if o.low <= p <= o.high]


def _is_all(o: Opening) -> bool:
    return o.low <= 0 and o.high >= 65535


def _severity(o: Opening) -> Severity | None:
    if o.protocol in _ICMP:
        return None
    if _is_all(o) or _admin_ports(o):
        return Severity.CRITICAL
    if o.low == o.high and o.low in WEB_PORTS:
        return None  # public HTTP/HTTPS is normal
    return Severity.HIGH


def _label(o: Opening) -> str:
    if _is_all(o):
        ports = "all ports"
    elif o.low == o.high:
        ports = f"port {o.low}"
    else:
        ports = f"ports {o.low}-{o.high}"
    proto = "all protocols" if o.protocol == "all" else o.protocol
    return f"{proto} {ports} from {o.source}"


def _title(flagged: list[Opening]) -> str:
    if any(_is_all(o) for o in flagged):
        return "All ports opened to the internet"
    admin = sorted({p for o in flagged for p in _admin_ports(o)})
    if admin:
        return ", ".join(f"{ADMIN_PORTS[p]} ({p})" for p in admin[:4]) + " opened to the internet"
    return "Ingress opened to the internet"


def world_ingress(ch: StackChange) -> list[Finding]:
    if ch.type not in ("AWS::EC2::SecurityGroup", "AWS::EC2::SecurityGroupIngress"):
        return []
    if ch.action not in ("Add", "Modify"):
        return []
    after, before = _openings(ch, "after"), _openings(ch, "before")
    if after is None or before is None:
        return []
    scored = [(o, _severity(o)) for o in after - before]
    flagged = sorted((o for o, s in scored if s is not None), key=lambda o: (o.low, o.high, o.protocol, o.source))
    if not flagged:
        return []
    return [Finding(
        rule_id="CFN010", severity=max(s for _, s in scored if s is not None), category="security",
        address=ch.address, title=_title(flagged),
        detail="A new rule accepts connections from any address on the internet. Exposed admin and database ports "
               "are scanned and brute-forced within minutes.",
        evidence=[f"SecurityGroupIngress: {_label(o)}" for o in flagged],
        remediation="Limit the source to known CIDR ranges or a source security group, and reach admin ports "
                    "through a bastion, VPN or Session Manager instead.",
    )]
