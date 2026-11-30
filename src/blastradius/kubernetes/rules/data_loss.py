"""K8S002: deletions that destroy stored data (built-in kinds here, operator custom resources in catalog.py)."""

from __future__ import annotations

from collections.abc import Iterator

from ...model import Finding, Severity
from ..catalog import CATALOG, lookup
from ..objects import ObjectPair
from ..paths import get
from .base import Context, finding

RULE_ID = "K8S002"
CATEGORY = "data-loss"
_KEEP = ("Add the annotation helm.sh/resource-policy: keep (Helm) or argocd.argoproj.io/sync-options: "
         "Delete=false (Argo CD) if the object should outlive the release, and take a backup before merging.")


def _sample(keys: list, limit: int = 5) -> list[str]:
    shown = [k.address for k in keys[:limit]]
    if len(keys) > limit:
        shown.append(f"... and {len(keys) - limit} more")
    return shown


def _pvc(ctx: Context, pair: ObjectPair) -> Finding:
    return finding(
        RULE_ID, Severity.CRITICAL, CATEGORY, pair.address, "PersistentVolumeClaim is deleted; its volume may be destroyed",
        detail=("Deleting a claim releases its PersistentVolume. Dynamically provisioned volumes default to "
                "reclaimPolicy Delete, so the underlying disk and all data on it are deleted."),
        evidence=[f"deleted: {pair.address}"],
        remediation="Keep the claim, or set the bound PersistentVolume's reclaimPolicy to Retain and snapshot it "
                    "first. " + _KEEP,
    )


def _pv(ctx: Context, pair: ObjectPair) -> Finding:
    policy = get(pair.base, "spec.persistentVolumeReclaimPolicy") or "(unset)"
    destroys = policy == "Delete"
    return finding(
        RULE_ID, Severity.CRITICAL if destroys else Severity.HIGH, CATEGORY, pair.address,
        "PersistentVolume is deleted" + (" with reclaimPolicy Delete; the disk is destroyed" if destroys else ""),
        detail=("With reclaimPolicy Delete the storage backend deletes the disk together with the object."
                if destroys else
                "The backing storage is retained, but the claim bound to it loses its volume and the disk must be "
                "re-attached by hand."),
        evidence=[f"spec.persistentVolumeReclaimPolicy: {policy}"],
        remediation="Set persistentVolumeReclaimPolicy: Retain and snapshot the disk before removing the object. "
                    + _KEEP,
    )


def _namespace(ctx: Context, pair: ObjectPair) -> Finding:
    inside = ctx.base_in_namespace(pair.key.name)
    stateful = [k for k in inside if (k.group, k.kind) in CATALOG]
    return finding(
        RULE_ID, Severity.CRITICAL, CATEGORY, pair.address,
        f"Namespace is deleted; everything in it is deleted too ({len(inside)} object(s) in the base manifests)",
        detail=("Deleting a namespace cascades to every object inside it, including PersistentVolumeClaims, "
                "Secrets and objects created outside these manifests."),
        evidence=[f"objects in namespace {pair.key.name}: {len(inside)}"] + _sample(inside)
        + ([f"stateful custom resources in the namespace: {len(stateful)}"] + _sample(stateful) if stateful else []),
        remediation="Do not delete the namespace as part of this change; move or remove its workloads "
                    "explicitly first. " + _KEEP,
    )


def _crd(ctx: Context, pair: ObjectPair) -> Finding:
    group = get(pair.base, "spec.group") or ""
    kind = get(pair.base, "spec.names.kind") or ""
    instances = sorted(k for k in ctx.base if k.kind == kind and k.group == group)
    return finding(
        RULE_ID, Severity.CRITICAL, CATEGORY, pair.address,
        f"CustomResourceDefinition is deleted; every {kind or 'custom'} object in the cluster is deleted",
        detail=("Removing a CRD deletes all custom resources of that type cluster-wide, not only the ones in "
                "these manifests. Operators that depend on them lose their state."),
        evidence=[f"spec.group: {group}", f"spec.names.kind: {kind}",
                  f"instances in the base manifests: {len(instances)}"] + _sample(instances),
        remediation="Keep the CRD (Helm keeps CRDs in the crds/ directory on uninstall) or back up the custom "
                    "resources first. " + _KEEP,
    )


def _statefulset(ctx: Context, pair: ObjectPair) -> Finding:
    when_deleted = get(pair.base, "spec.persistentVolumeClaimRetentionPolicy.whenDeleted") or "Retain"
    destroys = when_deleted == "Delete"
    return finding(
        RULE_ID, Severity.CRITICAL if destroys else Severity.HIGH, CATEGORY, pair.address,
        "StatefulSet is deleted" + ("; its PersistentVolumeClaims are deleted with it" if destroys
                                     else "; its claims are left orphaned"),
        detail=("persistentVolumeClaimRetentionPolicy.whenDeleted is Delete, so the claims (and with the usual "
                "reclaimPolicy, the disks) are removed." if destroys else
                "The pods stop. The claims created from volumeClaimTemplates remain but nothing uses them, and a "
                "renamed replacement will not pick them up."),
        evidence=[f"spec.persistentVolumeClaimRetentionPolicy.whenDeleted: {when_deleted}"],
        remediation="Confirm the data is no longer needed or back it up. " + _KEEP,
    )


def _custom(ctx: Context, pair: ObjectPair) -> Finding:
    entry = lookup(pair.key)
    assert entry is not None and pair.base is not None
    a = entry.assess(pair.key, pair.base, ctx.base)
    return finding(RULE_ID, a.severity, CATEGORY, pair.address, f"{entry.noun} is deleted; {a.outcome}",
                   detail=a.detail, evidence=a.evidence, remediation=entry.remediation + " " + _KEEP)


HANDLERS = {
    "PersistentVolumeClaim": _pvc,
    "PersistentVolume": _pv,
    "Namespace": _namespace,
    "CustomResourceDefinition": _crd,
    "StatefulSet": _statefulset,
}


def check(ctx: Context) -> Iterator[Finding]:
    for pair in ctx.deleted():
        if lookup(pair.key) is not None:
            yield _custom(ctx, pair)
        elif pair.kind in HANDLERS:
            yield HANDLERS[pair.kind](ctx, pair)


RULES = (check,)
