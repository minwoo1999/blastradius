"""K8S012: changes that expose services more widely or remove network controls."""

from __future__ import annotations

from collections.abc import Iterator

from ...model import Finding, Severity
from ..paths import ABSENT, describe, get, short
from .base import Context, finding

RULE_ID = "K8S012"
CATEGORY = "security"

EXPOSED_TYPES = ("NodePort", "LoadBalancer")
OPEN_RANGES = frozenset({"0.0.0.0/0", "::/0"})

# annotation -> values that mean "internal load balancer"
INTERNAL_LB_ANNOTATIONS = {
    "service.beta.kubernetes.io/aws-load-balancer-internal": {"true", "0.0.0.0/0"},
    "service.beta.kubernetes.io/aws-load-balancer-scheme": {"internal"},
    "service.beta.kubernetes.io/azure-load-balancer-internal": {"true"},
    "networking.gke.io/load-balancer-type": {"internal"},
    "cloud.google.com/load-balancer-type": {"internal"},
    "service.beta.kubernetes.io/oci-load-balancer-internal": {"true"},
}


def _internal(svc: dict | None) -> list[str]:
    hits = []
    for key, values in INTERNAL_LB_ANNOTATIONS.items():
        value = get(svc, ("metadata", "annotations", key))
        if value is not None and str(value).lower() in values:
            hits.append(key)
    return hits


def _ranges(svc: dict | None) -> list[str]:
    value = get(svc, "spec.loadBalancerSourceRanges")
    return [str(r) for r in value if isinstance(r, (str, int))] if isinstance(value, list) else []


def _service_type(ctx: Context) -> Iterator[Finding]:
    for pair in ctx.in_head("Service"):
        new = get(pair.head, "spec.type", "ClusterIP")
        old = get(pair.base, "spec.type", "ClusterIP") if pair.base is not None else ABSENT
        if new not in EXPOSED_TYPES or old == new or (old == "LoadBalancer"):
            continue
        internal = _internal(pair.head) if new == "LoadBalancer" else []
        if internal:
            yield finding(
                RULE_ID, Severity.LOW, CATEGORY, pair.address,
                "Service is now exposed through an internal load balancer",
                detail="The cloud provider creates a load balancer on private addresses only, reachable from the "
                       "VPC / virtual network and anything peered or connected to it, not from the internet.",
                evidence=[describe("spec.type", old, new)]
                + [describe(f"metadata.annotations[{k}]", ABSENT, get(pair.head, ("metadata", "annotations", k)))
                   for k in internal],
                remediation="Confirm which networks are connected to the VPC; restrict further with "
                            "loadBalancerSourceRanges if only some clients need access.",
            )
            continue
        reach = "outside the cluster through a cloud load balancer" if new == "LoadBalancer" else \
            "on a port of every node"
        yield finding(
            RULE_ID, Severity.MEDIUM, CATEGORY, pair.address, f"Service is now exposed as {new}",
            detail=f"The Service becomes reachable {reach}, possibly from the internet depending on the "
                   "network and load balancer settings.",
            evidence=[describe("spec.type", old, new)],
            remediation="Use ClusterIP behind an Ingress or Gateway, or restrict the load balancer with "
                        "loadBalancerSourceRanges / an internal-load-balancer annotation.",
        )


def _load_balancer_reach(ctx: Context) -> Iterator[Finding]:
    for pair in ctx.updated("Service"):
        if get(pair.head, "spec.type") != "LoadBalancer" or get(pair.base, "spec.type") != "LoadBalancer":
            continue
        old_ranges = _ranges(pair.base)
        new_ranges = _ranges(pair.head)
        opened = sorted(set(new_ranges) & OPEN_RANGES - set(old_ranges))
        if (old_ranges and not new_ranges) or opened:
            yield finding(
                RULE_ID, Severity.HIGH, CATEGORY, pair.address,
                "Load balancer source restriction is removed; it now accepts traffic from anywhere",
                detail="loadBalancerSourceRanges limited which client addresses could reach the load balancer. "
                       "Without it (or with 0.0.0.0/0) any address can connect.",
                evidence=[describe("spec.loadBalancerSourceRanges", old_ranges, new_ranges or ABSENT)],
                remediation="Keep the allow-list of client CIDRs.",
            )
        was, now = _internal(pair.base), _internal(pair.head)
        if was and not now:
            yield finding(
                RULE_ID, Severity.HIGH, CATEGORY, pair.address,
                "Load balancer switches from internal to internet-facing",
                detail="The annotation that kept the cloud load balancer on private addresses is gone, so the "
                       "provider creates a public one.",
                evidence=[describe(f"metadata.annotations[{k}]", get(pair.base, ("metadata", "annotations", k)),
                                   get(pair.head, ("metadata", "annotations", k), ABSENT)) for k in was],
                remediation="Restore the internal load balancer annotation.",
            )


def _network_policy_deleted(ctx: Context) -> Iterator[Finding]:
    for pair in ctx.deleted("NetworkPolicy"):
        yield finding(
            RULE_ID, Severity.HIGH, CATEGORY, pair.address, "NetworkPolicy is deleted; pod traffic is no longer "
            "restricted by it",
            detail="Pods it selected accept (or send) traffic that the policy used to block, unless another "
                   "policy still selects them.",
            evidence=[f"deleted: {pair.address}",
                      f"spec.podSelector: {short(get(pair.base, 'spec.podSelector') or {})}"],
            remediation="Keep the policy, or replace it with an equivalent one in the same change.",
        )


RULES = (_service_type, _load_balancer_reach, _network_policy_deleted)
