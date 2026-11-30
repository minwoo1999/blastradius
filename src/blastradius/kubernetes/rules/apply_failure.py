"""K8S001: changes to immutable fields that the API server rejects on apply."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

from ...model import Finding, Severity
from ..catalog import lookup
from ..objects import recreated_as_hook
from ..paths import ABSENT, describe, describe_all, describe_paths, diff, get, parse_quantity
from .base import Context, finding

RULE_ID = "K8S001"

# Returns evidence lines (empty list = nothing immutable changed).
Finder = Callable[[dict, dict], list[str]]


def fields(*paths: str, defaults: dict[str, Any] | None = None, values: bool = True) -> Finder:
    """Any change under the given paths is rejected. ``values=False`` lists only the changed paths, for
    large subtrees (pod templates) whose values may hold credentials in env, args or command."""
    defaults = defaults or {}
    render = describe_all if values else describe_paths

    def find(base: dict, head: dict) -> list[str]:
        out: list[str] = []
        for p in paths:
            old = get(base, p, defaults.get(p, ABSENT))
            new = get(head, p, defaults.get(p, ABSENT))
            out += render(diff(old, new, p))
        return out

    return find


def spec_except(*mutable: str, defaults: dict[str, Any] | None = None) -> Finder:
    """Any change to a top-level spec field outside ``mutable`` is rejected."""
    defaults = defaults or {}

    def find(base: dict, head: dict) -> list[str]:
        b, h = _spec_of(base), _spec_of(head)
        out: list[str] = []
        for key in sorted(set(b) | set(h)):
            if key in mutable:
                continue
            old, new = b.get(key, defaults.get(key, ABSENT)), h.get(key, defaults.get(key, ABSENT))
            out += describe_all(diff(old, new, f"spec.{key}"))
        return out

    return find


def _job(base: dict, head: dict) -> list[str]:
    out = fields("spec.template", values=False)(base, head) + fields("spec.selector")(base, head)
    mode_old = get(base, "spec.completionMode", "NonIndexed")
    mode_new = get(head, "spec.completionMode", "NonIndexed")
    out += describe_all(diff(mode_old, mode_new, "spec.completionMode"))
    # completions may only change for Indexed Jobs (together with parallelism); otherwise it is fixed.
    if mode_old != "Indexed" or mode_new != "Indexed":
        out += describe_all(diff(get(base, "spec.completions", ABSENT), get(head, "spec.completions", ABSENT),
                                 "spec.completions"))
    return out


def _spec_of(obj: dict) -> dict:
    spec = obj.get("spec")
    return spec if isinstance(spec, dict) else {}


def _service(base: dict, head: dict) -> list[str]:
    b, h = _spec_of(base), _spec_of(head)
    out = []
    old_ip, new_ip = b.get("clusterIP"), h.get("clusterIP")
    if old_ip and new_ip and old_ip != new_ip:
        out.append(describe("spec.clusterIP", old_ip, new_ip))
    elif (old_ip == "None") != (new_ip == "None"):
        # Headless <-> virtual IP: adding None is rejected; dropping it leaves the Service headless.
        out.append(describe("spec.clusterIP", old_ip or ABSENT, new_ip or ABSENT) + " (headless Service)")
    for key in ("clusterIPs", "ipFamilies"):
        bv, hv = b.get(key), h.get(key)
        # Adding or removing a secondary entry is allowed; the primary one is fixed.
        if isinstance(bv, list) and isinstance(hv, list) and bv and hv and bv[0] != hv[0]:
            out.append(describe(f"spec.{key}[0]", bv[0], hv[0]))
    return out


def _pvc(base: dict, head: dict) -> list[str]:
    out = []
    for path, old, new in diff(_spec_of(base), _spec_of(head), "spec"):
        if path == "spec.volumeAttributesClassName":
            continue
        if path == "spec.resources.requests.storage":
            qo, qn = parse_quantity(old), parse_quantity(new)
            if qo is not None and qn is not None and qn > qo:
                continue  # expansion is allowed (if the StorageClass allows it)
            if qo is not None and qn is not None and qn < qo:
                out.append(describe(path, old, new) + " (claims cannot shrink)")
                continue
        out.append(describe(path, old, new))
    return out


def _immutable_data(base: dict, head: dict) -> list[str]:
    if base.get("immutable") is not True:
        return []
    out = []
    if head.get("immutable") is not True:
        out.append(describe("immutable", True, head.get("immutable", ABSENT)))
    for section in ("data", "binaryData", "stringData"):
        b, h = base.get(section) or {}, head.get(section) or {}
        for key in sorted(set(b) | set(h), key=str):
            if key not in h:
                out.append(f"{section}.{key} removed")
            elif key not in b:
                out.append(f"{section}.{key} added")
            elif b[key] != h[key]:
                out.append(f"{section}.{key} changed (value not shown)")
    return out


_RECREATE_WORKLOAD = (
    "Keep the old selector and only add labels to the pod template. If the selector really must change, "
    "delete and recreate the {kind}: its pods are deleted with it, so run a second {kind} under a new name "
    "first to avoid downtime, or orphan the existing pods (delete with --cascade=orphan) before applying."
)


@dataclass(frozen=True)
class ImmutableCheck:
    kinds: tuple[str, ...]
    what: str
    find: Finder
    remediation: str


CHECKS: tuple[ImmutableCheck, ...] = (
    ImmutableCheck(("Deployment", "ReplicaSet", "DaemonSet"), "pod selector", fields("spec.selector"),
                   _RECREATE_WORKLOAD),
    ImmutableCheck(
        ("StatefulSet",), "fields outside replicas/template/updateStrategy",
        spec_except("replicas", "template", "updateStrategy", "persistentVolumeClaimRetentionPolicy",
                    "minReadySeconds", "ordinals", "revisionHistoryLimit",
                    defaults={"podManagementPolicy": "OrderedReady"}),
        "Revert these fields, or delete the StatefulSet with --cascade=orphan so its pods and "
        "PersistentVolumeClaims stay, then apply the new spec. Changing volumeClaimTemplates never resizes "
        "existing claims: expand each PVC directly (if its StorageClass allows expansion).",
    ),
    ImmutableCheck(("Job",), "pod template, selector, completions or completionMode", _job,
                   "Jobs cannot be edited once created. Give the Job a new name (for example a hash or "
                   "version suffix) or delete the old Job before applying; completed Jobs can be cleaned up "
                   "with ttlSecondsAfterFinished."),
    ImmutableCheck(("Service",), "cluster IP (including headless clusterIP: None) or primary IP family",
                   _service,
                   "Drop the hard-coded clusterIP / headless / primary ipFamily change, or delete and recreate "
                   "the Service (or create a second Service under a new name). Recreating assigns a new virtual "
                   "IP, and clients that cached the old one break."),
    ImmutableCheck(("PersistentVolumeClaim",), "claim spec", _pvc,
                   "Only spec.resources.requests.storage may grow. For any other change create a new claim, "
                   "copy the data across, then switch workloads to it; deleting the claim may delete the data."),
    ImmutableCheck(("PersistentVolume",), "volume source",
                   spec_except("capacity", "persistentVolumeReclaimPolicy", "mountOptions", "accessModes",
                               "claimRef", "nodeAffinity", "storageClassName", "volumeAttributesClassName"),
                   "Create a new PersistentVolume for the new backing storage instead of editing this one. "
                   "Set persistentVolumeReclaimPolicy: Retain before deleting the old one so its data survives."),
    ImmutableCheck(("StorageClass",), "provisioner, parameters, reclaimPolicy or volumeBindingMode",
                   fields("provisioner", "parameters", "reclaimPolicy", "volumeBindingMode"),
                   "Create a StorageClass with a new name and point new claims at it. Deleting and recreating "
                   "this one does not change existing volumes."),
    ImmutableCheck(("ConfigMap", "Secret"), "data (marked immutable: true)", _immutable_data,
                   "Create the object under a new name (for example with a content hash suffix) and point "
                   "workloads at it, or delete and recreate it; pods only see the new data after a restart."),
    ImmutableCheck(("RoleBinding", "ClusterRoleBinding"), "roleRef", fields("roleRef"),
                   "Create a new binding with the new roleRef and delete the old one. While the binding is "
                   "missing its subjects lose the permissions it granted."),
)


def check(ctx: Context) -> Iterator[Finding]:
    for c in CHECKS:
        for pair in ctx.updated(*c.kinds):
            assert pair.base is not None and pair.head is not None
            if recreated_as_hook(pair.head):
                continue  # deleted and created again by Helm / Argo CD, never patched
            evidence = c.find(pair.base, pair.head)
            if not evidence:
                continue
            yield finding(
                RULE_ID, Severity.HIGH, "apply-failure", pair.address,
                f"{pair.kind} {c.what} cannot be changed in place; apply will be rejected",
                detail=(f"The API server treats the {c.what} of a {pair.kind} as immutable. kubectl apply, Helm "
                        "and GitOps controllers fail with 'field is immutable', and a Helm upgrade stops "
                        "part-way, leaving the release in a failed state."),
                evidence=evidence, remediation=c.remediation.format(kind=pair.kind),
            )


def check_custom(ctx: Context) -> Iterator[Finding]:
    """Changes to operator custom resources that the operator's admission webhook rejects (catalog.py)."""
    for pair in ctx.updated():
        entry = lookup(pair.key)
        if entry is None or entry.rejection is None:
            continue
        assert pair.base is not None and pair.head is not None
        evidence = entry.rejection.find(pair.base, pair.head)
        if not evidence:
            continue
        yield finding(
            RULE_ID, Severity.HIGH, "apply-failure", pair.address,
            f"{entry.noun} {entry.rejection.what} cannot be changed this way; the operator rejects the apply",
            detail=(f"The admission webhook of the operator behind {pair.kind} refuses this change. kubectl "
                    "apply, Helm and GitOps controllers fail with an admission error, and a Helm upgrade stops "
                    "part-way, leaving the release in a failed state."),
            evidence=evidence, remediation=entry.rejection.remediation,
        )


RULES = (check, check_custom)
