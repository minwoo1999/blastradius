"""K8S003: changes that interrupt traffic or take workloads down."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from ...model import Finding, Severity
from ..objects import ObjectKey
from ..paths import ABSENT, describe, get, short
from ..podspec import WORKLOAD_KINDS, containers, pod_labels
from .base import Context, finding

RULE_ID = "K8S003"
CATEGORY = "downtime"

DELETION_SEVERITY = {
    "Deployment": Severity.HIGH,
    "StatefulSet": Severity.HIGH,
    "DaemonSet": Severity.HIGH,
    "Service": Severity.HIGH,
    "Ingress": Severity.MEDIUM,
    "Gateway": Severity.MEDIUM,
    "HTTPRoute": Severity.MEDIUM,
    "GRPCRoute": Severity.MEDIUM,
    "TLSRoute": Severity.MEDIUM,
    "TCPRoute": Severity.MEDIUM,
}
SCALABLE_KINDS = ("Deployment", "StatefulSet", "ReplicaSet")

# Annotations whose change makes cloud controllers replace the load balancer.
LB_REPLACING_ANNOTATIONS = (
    "service.beta.kubernetes.io/aws-load-balancer-type",
    "service.beta.kubernetes.io/aws-load-balancer-scheme",
    "service.beta.kubernetes.io/aws-load-balancer-internal",
    "service.beta.kubernetes.io/azure-load-balancer-internal",
    "networking.gke.io/load-balancer-type",
    "cloud.google.com/load-balancer-type",
)


def _deletions(ctx: Context) -> Iterator[Finding]:
    for pair in ctx.deleted(*DELETION_SEVERITY):
        what = "routing rule" if pair.kind not in ("Deployment", "StatefulSet", "DaemonSet") else "workload"
        if pair.kind == "Service":
            what = "Service"
        yield finding(
            RULE_ID, DELETION_SEVERITY[pair.kind], CATEGORY, pair.address,
            f"{pair.kind} is deleted; traffic it serves stops",
            detail=f"This {what} exists in the base manifests and is gone in the head. Anything that still "
                   "sends requests to it gets errors as soon as the change is applied.",
            evidence=[f"deleted: {pair.address}"],
            remediation="Confirm nothing depends on it (DNS names, Ingress backends, other services). For a "
                        "move or rename, create the replacement first and remove the old one in a later change.",
        )


def _scale_to_zero(ctx: Context) -> Iterator[Finding]:
    for pair in ctx.updated(*SCALABLE_KINDS):
        old = get(pair.base, "spec.replicas", 1)
        new = get(pair.head, "spec.replicas", ABSENT)
        if new == 0 and old != 0:
            yield finding(
                RULE_ID, Severity.HIGH, CATEGORY, pair.address, f"{pair.kind} is scaled to zero replicas",
                detail="Every pod is terminated and nothing serves requests until it is scaled up again.",
                evidence=[describe("spec.replicas", old, new)],
                remediation="If this is intentional (decommissioning), remove the Service and routes too; "
                            "otherwise restore the replica count.",
            )


def _selects(selector: dict, labels: dict) -> bool:
    return bool(selector) and all(labels.get(k) == v for k, v in selector.items())


def _workloads(objs: dict[ObjectKey, dict], namespace: str) -> list[tuple[ObjectKey, dict]]:
    return [(k, o) for k, o in sorted(objs.items()) if k.namespace == namespace and k.kind in WORKLOAD_KINDS]


def _selected(objs: dict[ObjectKey, dict], namespace: str, selector: dict) -> list[tuple[ObjectKey, dict]]:
    return [(k, o) for k, o in _workloads(objs, namespace) if _selects(selector, pod_labels(o))]


def _service_selector(ctx: Context) -> Iterator[Finding]:
    for pair in ctx.updated("Service"):
        if get(pair.head, "spec.type") == "ExternalName":
            continue
        ns = pair.key.namespace
        base_sel = get(pair.base, "spec.selector") or {}
        head_sel = get(pair.head, "spec.selector") or {}
        matched_base = _selected(ctx.base, ns, base_sel)
        if not matched_base or _selected(ctx.head, ns, head_sel):
            continue
        if base_sel == head_sel:
            evidence = [f"spec.selector: {short(head_sel)} (unchanged)"]
        else:
            evidence = [describe("spec.selector", base_sel, head_sel or ABSENT)]
        head_by_loose = {k.loose: o for k, o in ctx.head.items()}
        for key, _ in matched_base:
            obj = head_by_loose.get(key.loose)
            if obj is None:
                evidence.append(f"{key.address}: deleted")
            else:
                evidence.append(f"{key.address} pod labels: {short(pod_labels(obj))}")
        yield finding(
            RULE_ID, Severity.HIGH, CATEGORY, pair.address,
            "Service selector no longer matches any pods; traffic will go nowhere",
            detail="In the base manifests this Service selected the pods of the workloads below. After the change "
                   "no workload in the namespace has pod labels matching the selector, so the Service has no "
                   "endpoints and every request to it fails.",
            evidence=evidence,
            remediation="Make the Service selector and the pod template labels agree again. When renaming labels, "
                        "add the new label to the pods first, switch the selector in a later change, then drop "
                        "the old label.",
        )


def _port_target(port: dict) -> Any:
    target = port.get("targetPort", port.get("port"))
    if isinstance(target, str) and target.isdigit():
        return int(target)
    return target


def _port_resolves(target: Any, workloads: list[tuple[ObjectKey, dict]]) -> bool | None:
    """True/False when we can tell; None when the pods declare no ports (numbers then still work)."""
    declared = []
    for _, obj in workloads:
        for c in containers(obj, ("containers",)).values():
            declared += [p for p in c.spec.get("ports") or [] if isinstance(p, dict)]
    if isinstance(target, int):
        if not declared:
            return None
        return any(p.get("containerPort") == target for p in declared)
    return any(p.get("name") == target for p in declared)


def _match_port(port: dict, ports: list[dict]) -> dict | None:
    for p in ports:
        if port.get("name") and p.get("name") == port.get("name"):
            return p
    for p in ports:
        if p.get("port") == port.get("port"):
            return p
    return None


def _service_target_port(ctx: Context) -> Iterator[Finding]:
    for pair in ctx.updated("Service"):
        ns = pair.key.namespace
        base_sel = get(pair.base, "spec.selector") or {}
        head_sel = get(pair.head, "spec.selector") or {}
        base_pods = _selected(ctx.base, ns, base_sel)
        head_pods = _selected(ctx.head, ns, head_sel)
        if not base_pods or not head_pods:
            continue  # the selector rule covers "no pods at all"
        base_ports = [p for p in get(pair.base, "spec.ports") or [] if isinstance(p, dict)]
        evidence = []
        for port in get(pair.head, "spec.ports") or []:
            if not isinstance(port, dict):
                continue
            old = _match_port(port, base_ports)
            if old is None or not _port_resolves(_port_target(old), base_pods):
                continue
            target = _port_target(port)
            if _port_resolves(target, head_pods) is False:
                label = port.get("name") or port.get("port")
                evidence.append(f"spec.ports[{label}].targetPort: {short(target)} matches no containerPort of "
                                f"{', '.join(k.address for k, _ in head_pods)}")
        if evidence:
            yield finding(
                RULE_ID, Severity.MEDIUM, CATEGORY, pair.address,
                "Service targetPort no longer matches a container port of the selected pods",
                detail="The pods still match the selector, but the port the Service forwards to is not declared "
                       "by their containers any more (a named targetPort that does not exist always fails).",
                evidence=evidence,
                remediation="Point targetPort at the container port the application now listens on, or keep the "
                            "port name stable when changing numbers.",
            )


def _load_balancer(ctx: Context) -> Iterator[Finding]:
    for pair in ctx.updated("Service"):
        if get(pair.base, "spec.type") != "LoadBalancer":
            continue
        evidence = []
        new_type = get(pair.head, "spec.type", "ClusterIP")
        if new_type != "LoadBalancer":
            evidence.append(describe("spec.type", "LoadBalancer", new_type))
        else:
            for f in ("loadBalancerIP", "loadBalancerClass"):
                old, new = get(pair.base, ("spec", f), ABSENT), get(pair.head, ("spec", f), ABSENT)
                if old != new:
                    evidence.append(describe(f"spec.{f}", old, new))
            for a in LB_REPLACING_ANNOTATIONS:
                path = ("metadata", "annotations", a)
                old, new = get(pair.base, path, ABSENT), get(pair.head, path, ABSENT)
                if old != new:
                    evidence.append(describe(f"metadata.annotations[{a}]", old, new))
        if evidence:
            yield finding(
                RULE_ID, Severity.MEDIUM, CATEGORY, pair.address,
                "Load balancer is removed or replaced; its external address will change",
                detail="The cloud load balancer behind this Service is deleted or re-created. Its IP or hostname "
                       "changes, so DNS records and client allow-lists pointing at it break until updated.",
                evidence=evidence,
                remediation="Create the new load balancer alongside (a second Service), move DNS, then remove the "
                            "old one. Reserve a static IP if clients depend on the address.",
            )


def _all_unavailable(obj: dict) -> bool:
    if get(obj, "spec.strategy.type", "RollingUpdate") != "RollingUpdate":
        return False
    replicas = get(obj, "spec.replicas", 1)
    value = get(obj, "spec.strategy.rollingUpdate.maxUnavailable", "25%")
    if isinstance(value, str) and value.endswith("%"):
        try:
            return float(value[:-1]) >= 100
        except ValueError:
            return False
    return isinstance(value, int) and isinstance(replicas, int) and replicas > 0 and value >= replicas


def _deployment_strategy(ctx: Context) -> Iterator[Finding]:
    for pair in ctx.updated("Deployment"):
        old = get(pair.base, "spec.strategy.type", "RollingUpdate")
        new = get(pair.head, "spec.strategy.type", "RollingUpdate")
        if new == "Recreate" and old != "Recreate":
            yield finding(
                RULE_ID, Severity.MEDIUM, CATEGORY, pair.address,
                "Deployment strategy changes to Recreate; every rollout stops all pods first",
                detail="With Recreate, all old pods are killed before new ones start, so each future rollout has "
                       "a gap with no running pods.",
                evidence=[describe("spec.strategy.type", old, new)],
                remediation="Keep RollingUpdate unless the application truly cannot run two versions at once "
                            "(for example a single writer on a ReadWriteOnce volume).",
            )
        elif _all_unavailable(pair.head) and not _all_unavailable(pair.base):
            yield finding(
                RULE_ID, Severity.MEDIUM, CATEGORY, pair.address,
                "Rolling update may take every pod down at once (maxUnavailable covers all replicas)",
                detail="maxUnavailable is at least the replica count, so a rollout is allowed to stop all pods "
                       "before replacements are ready.",
                evidence=[describe("spec.strategy.rollingUpdate.maxUnavailable",
                                   get(pair.base, "spec.strategy.rollingUpdate.maxUnavailable", ABSENT),
                                   get(pair.head, "spec.strategy.rollingUpdate.maxUnavailable", ABSENT)),
                          f"spec.replicas: {short(get(pair.head, 'spec.replicas', 1))}"],
                remediation="Lower maxUnavailable (for example 0 with maxSurge 1, or 25%) or run more replicas.",
            )


RULES = (_deletions, _scale_to_zero, _service_selector, _service_target_port, _load_balancer,
         _deployment_strategy)
