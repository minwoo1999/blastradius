"""Object identity, normalization and base/head pairing."""

from __future__ import annotations

import copy
from dataclasses import dataclass, field

from .paths import diff, safe

# Kinds that live outside any namespace. Unknown custom kinds are treated as namespaced;
# that is harmless because base and head are keyed the same way.
DEFAULT_NAMESPACE = "default"
CLUSTER_SCOPED_KINDS = frozenset({
    "APIService", "CSIDriver", "CSINode", "CertificateSigningRequest", "ClusterIssuer", "ClusterRole",
    "ClusterRoleBinding", "ComponentStatus", "CustomResourceDefinition", "FlowSchema", "IngressClass",
    "MutatingAdmissionPolicy", "MutatingAdmissionPolicyBinding", "MutatingWebhookConfiguration",
    "Namespace", "Node", "PersistentVolume", "PodSecurityPolicy", "PriorityClass",
    "PriorityLevelConfiguration", "RuntimeClass", "StorageClass", "ValidatingAdmissionPolicy",
    "ValidatingAdmissionPolicyBinding", "ValidatingWebhookConfiguration", "VolumeAttachment",
    "VolumeAttributesClass", "GatewayClass", "ClusterTrustBundle", "DeviceClass",
})

# Server-managed metadata that never reflects an intended change.
_VOLATILE_METADATA = ("managedFields", "resourceVersion", "uid", "creationTimestamp", "generation",
                      "selfLink", "deletionTimestamp", "deletionGracePeriodSeconds")
# May embed a full copy of the object, including Secret data.
_VOLATILE_ANNOTATIONS = ("kubectl.kubernetes.io/last-applied-configuration",)

MAX_REASONS = 5


def api_group(api_version: object) -> str:
    if not isinstance(api_version, str) or "/" not in api_version:
        return ""
    return api_version.split("/", 1)[0]


@dataclass(frozen=True, order=True)
class ObjectKey:
    group: str
    kind: str
    namespace: str
    name: str

    @property
    def address(self) -> str:
        if self.namespace:
            return safe(f"{self.kind}/{self.namespace}/{self.name}")
        return safe(f"{self.kind}/{self.name}")

    @property
    def loose(self) -> tuple[str, str, str]:
        """Identity without the API group, used to follow apiVersion migrations."""
        return (self.kind, self.namespace, self.name)


def object_key(doc: dict) -> ObjectKey:
    kind = doc["kind"]
    meta = doc.get("metadata") or {}
    # A namespaced object without metadata.namespace lands in the namespace it is applied to, which for
    # rendered manifests is "default"; keying both spellings the same avoids a phantom delete + create.
    namespace = "" if kind in CLUSTER_SCOPED_KINDS else str(meta.get("namespace") or DEFAULT_NAMESPACE)
    return ObjectKey(api_group(doc.get("apiVersion")), kind, namespace, str(meta["name"]))


def normalize(doc: dict) -> dict:
    out = copy.deepcopy(doc)
    out.pop("status", None)
    meta = out.get("metadata")
    if isinstance(meta, dict):
        for key in _VOLATILE_METADATA:
            meta.pop(key, None)
        annotations = meta.get("annotations")
        if isinstance(annotations, dict):
            for key in _VOLATILE_ANNOTATIONS:
                annotations.pop(key, None)
            if not annotations:
                meta.pop("annotations")
    return out


HELM_HOOK = "helm.sh/hook"
ARGOCD_HOOK = "argocd.argoproj.io/hook"
ARGOCD_HOOK_DELETE = "argocd.argoproj.io/hook-delete-policy"


def recreated_as_hook(doc: dict | None) -> bool:
    """True when the object is a Helm or Argo CD hook that is created anew on every run, never updated in place.

    Helm deletes a hook before creating it again unless told otherwise ("If no hook deletion policy annotation
    is specified, the before-hook-creation behavior applies by default"), and never upgrades a hook as part of
    the release. Argo CD does the same with BeforeHookCreation, its default when no deletion policy is set;
    with another explicit policy a named hook is created once and left alone, so it is not counted here.
    """
    meta = doc.get("metadata") if isinstance(doc, dict) else None
    annotations = meta.get("annotations") if isinstance(meta, dict) else None
    if not isinstance(annotations, dict):
        return False
    if annotations.get(HELM_HOOK):
        return True
    if annotations.get(ARGOCD_HOOK) and str(annotations.get(ARGOCD_HOOK)).strip() != "Skip":
        policy = annotations.get(ARGOCD_HOOK_DELETE)
        return policy is None or "BeforeHookCreation" in str(policy)
    return False


def index(docs: list[dict]) -> dict[ObjectKey, dict]:
    """Normalized objects by identity. Duplicates: the last document wins."""
    out: dict[ObjectKey, dict] = {}
    for doc in docs:
        key = object_key(doc)
        obj = normalize(doc)
        if key.namespace and isinstance(obj.get("metadata"), dict):
            obj["metadata"]["namespace"] = key.namespace  # missing -> "default", so it is not a diff
        out[key] = obj
    return out


@dataclass
class ObjectPair:
    key: ObjectKey               # head identity when the object exists in head
    base: dict | None
    head: dict | None
    reasons: list[str] = field(default_factory=list)

    @property
    def kind(self) -> str:
        return self.key.kind

    @property
    def address(self) -> str:
        return self.key.address

    @property
    def action(self) -> str:
        if self.base is None:
            return "create"
        if self.head is None:
            return "delete"
        return "update" if self.base != self.head else "no-op"


def changed_paths(base: dict, head: dict, limit: int = MAX_REASONS) -> list[str]:
    """Distinct changed paths, two levels deep (``spec.replicas``, ``data.config``)."""
    seen: list[str] = []
    for path, _, _ in diff(base, head):
        short_path = safe(".".join(path.split("[", 1)[0].split(".")[:2]))
        if short_path not in seen:
            seen.append(short_path)
    if len(seen) > limit:
        return seen[: limit - 1] + [f"+{len(seen) - limit + 1} more"]
    return seen


def pair_objects(base: dict[ObjectKey, dict], head: dict[ObjectKey, dict]) -> list[ObjectPair]:
    pairs: list[ObjectPair] = []
    unmatched_head = {k: v for k, v in head.items() if k not in base}
    by_loose: dict[tuple[str, str, str], ObjectKey] = {}
    for k in sorted(unmatched_head):
        by_loose.setdefault(k.loose, k)
    for key in sorted(base):
        if key in head:
            pairs.append(ObjectPair(key, base[key], head[key]))
            continue
        moved = by_loose.pop(key.loose, None)
        if moved is not None:
            unmatched_head.pop(moved)
            pairs.append(ObjectPair(moved, base[key], head[moved]))
        else:
            pairs.append(ObjectPair(key, base[key], None))
    for key in sorted(unmatched_head):
        pairs.append(ObjectPair(key, None, head[key]))
    for p in pairs:
        if p.action == "update":
            p.reasons = changed_paths(p.base or {}, p.head or {})
    pairs.sort(key=lambda p: (p.address, p.key.group))
    return pairs


__all__ = ["CLUSTER_SCOPED_KINDS", "DEFAULT_NAMESPACE", "ObjectKey", "ObjectPair", "index", "object_key",
           "normalize", "pair_objects", "changed_paths", "api_group", "recreated_as_hook"]
