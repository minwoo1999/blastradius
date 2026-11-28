"""K8S020: removed safety nets (probes, resource requests, PDBs, pinned images)."""

from __future__ import annotations

from collections.abc import Iterator

from ...model import Finding, Severity
from ..paths import ABSENT, describe, get
from ..podspec import containers, pod_spec, pod_spec_path
from .base import Context, finding

RULE_ID = "K8S020"
CATEGORY = "reliability"

PROBES = {
    "readinessProbe": (Severity.MEDIUM, "Pods receive traffic before they are ready and keep receiving it "
                                        "while broken."),
    "livenessProbe": (Severity.MEDIUM, "Hung containers are no longer restarted automatically."),
}
# (section, resource) -> severity, consequence
RESOURCES = {
    ("requests", "memory"): (Severity.MEDIUM, "The scheduler no longer reserves memory, so pods can be packed onto "
                                              "nodes that run out and are evicted or OOM-killed first."),
    ("requests", "cpu"): (Severity.LOW, "The scheduler no longer reserves CPU, so the pods can be starved by "
                                        "neighbours."),
    ("limits", "memory"): (Severity.LOW, "A memory leak can now consume the whole node before anything stops it."),
}


def _floating_tag(image: object) -> bool:
    if not isinstance(image, str) or not image or "@" in image:
        return False
    last = image.rsplit("/", 1)[-1]
    return ":" not in last or last.rsplit(":", 1)[1] == "latest"


def _containers(ctx: Context) -> Iterator[Finding]:
    for pair in ctx.workloads():
        old_all = containers(pair.base, ("initContainers", "containers"))
        for key, new in containers(pair.head, ("initContainers", "containers")).items():
            old = old_all.get(key)
            image = new.spec.get("image")
            if _floating_tag(image) and (old is None or not _floating_tag(old.spec.get("image"))):
                yield finding(
                    RULE_ID, Severity.LOW, CATEGORY, pair.address,
                    f"{new.label.capitalize()} uses a floating image tag ({image})",
                    detail="':latest' or a missing tag resolves to whatever was pushed last; pods on different "
                           "nodes can run different code and rollbacks do not restore the old version.",
                    evidence=[describe(f"{new.path}.image", old.spec.get("image") if old else ABSENT, image)],
                    remediation="Pin a version tag or, better, an image digest (image@sha256:...).",
                )
            if old is None:
                continue
            if new.list_name == "containers":
                for probe, (severity, why) in PROBES.items():
                    if probe in old.spec and probe not in new.spec:
                        yield finding(
                            RULE_ID, severity, CATEGORY, pair.address,
                            f"{probe} removed from {new.label}",
                            detail=why, evidence=[f"{new.path}.{probe}: removed"],
                            remediation=f"Keep the {probe}; adjust its thresholds instead if it was flapping.",
                        )
            for (section, resource), (severity, why) in RESOURCES.items():
                path = ("resources", section, resource)
                if get(old.spec, path) is not None and get(new.spec, path) is None:
                    yield finding(
                        RULE_ID, severity, CATEGORY, pair.address,
                        f"{resource} {section[:-1]} removed from {new.label}",
                        detail=why,
                        evidence=[describe(f"{new.path}.resources.{section}.{resource}", get(old.spec, path),
                                           ABSENT)],
                        remediation=f"Keep a {resource} {section[:-1]} sized from observed usage.",
                    )


def _grace_period(ctx: Context) -> Iterator[Finding]:
    for pair in ctx.workloads(updated_only=True):
        old = (pod_spec(pair.base) or {}).get("terminationGracePeriodSeconds", 30)
        new = (pod_spec(pair.head) or {}).get("terminationGracePeriodSeconds", 30)
        if new == 0 and old != 0:
            yield finding(
                RULE_ID, Severity.LOW, CATEGORY, pair.address, "terminationGracePeriodSeconds drops to 0",
                detail="Pods are killed immediately on shutdown, so in-flight requests fail and data may not be "
                       "flushed.",
                evidence=[describe(f"{pod_spec_path(pair.head)}.terminationGracePeriodSeconds", old, new)],
                remediation="Give the process time to drain (the default is 30 seconds).",
            )


def _pdb_deleted(ctx: Context) -> Iterator[Finding]:
    for pair in ctx.deleted("PodDisruptionBudget"):
        yield finding(
            RULE_ID, Severity.MEDIUM, CATEGORY, pair.address, "PodDisruptionBudget is deleted",
            detail="Node drains and cluster upgrades may evict all replicas of the protected workload at once.",
            evidence=[f"deleted: {pair.address}", describe("spec.selector", get(pair.base, "spec.selector"), ABSENT)],
            remediation="Keep the PodDisruptionBudget (or replace it) while the workload exists.",
        )


def _disruption_allowance(value: object) -> tuple[str, float] | None:
    """("count", n) or ("percent", p) for an int-or-percent PDB field; None when unset or unparseable."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return ("count", float(value))
    if isinstance(value, str):
        text = value.strip()
        try:
            if text.endswith("%"):
                return ("percent", float(text[:-1]))
            return ("count", float(int(text)))
        except ValueError:
            return None
    return None


def _pdb_loosened(ctx: Context) -> Iterator[Finding]:
    for pair in ctx.updated("PodDisruptionBudget"):
        evidence = []
        old_min = _disruption_allowance(get(pair.base, "spec.minAvailable"))
        new_min = _disruption_allowance(get(pair.head, "spec.minAvailable"))
        if old_min and new_min and new_min[1] == 0 and old_min[1] > 0:
            evidence.append(describe("spec.minAvailable", get(pair.base, "spec.minAvailable"),
                                     get(pair.head, "spec.minAvailable")))
        old_max = _disruption_allowance(get(pair.base, "spec.maxUnavailable"))
        new_max = _disruption_allowance(get(pair.head, "spec.maxUnavailable"))
        if old_max and new_max and old_max[0] == new_max[0] and new_max[1] > old_max[1]:
            evidence.append(describe("spec.maxUnavailable", get(pair.base, "spec.maxUnavailable"),
                                     get(pair.head, "spec.maxUnavailable")))
        if evidence:
            yield finding(
                RULE_ID, Severity.MEDIUM, CATEGORY, pair.address, "PodDisruptionBudget allows more pods down at once",
                detail="Node drains, autoscaler scale-downs and cluster upgrades may now evict more replicas of the "
                       "protected workload at the same time (minAvailable 0 protects nothing).",
                evidence=evidence,
                remediation="Keep the previous budget unless the workload can serve with fewer replicas; to unblock "
                            "a stuck drain, add replicas rather than loosening the budget.",
            )


RULES = (_containers, _grace_period, _pdb_deleted, _pdb_loosened)
