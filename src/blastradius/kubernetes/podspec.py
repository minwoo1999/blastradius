"""Locate pod specs, pod template labels and containers inside workload objects."""

from __future__ import annotations

from dataclasses import dataclass

from .paths import get

_TEMPLATE = ("spec", "template")
POD_TEMPLATE_PATHS: dict[str, tuple[str, ...]] = {
    "Pod": (),
    "Deployment": _TEMPLATE,
    "StatefulSet": _TEMPLATE,
    "DaemonSet": _TEMPLATE,
    "ReplicaSet": _TEMPLATE,
    "ReplicationController": _TEMPLATE,
    "Job": _TEMPLATE,
    "CronJob": ("spec", "jobTemplate", "spec", "template"),
}
WORKLOAD_KINDS = frozenset(POD_TEMPLATE_PATHS)
CONTAINER_LISTS = ("initContainers", "containers", "ephemeralContainers")


def pod_spec_path(kind: str) -> str | None:
    if kind not in POD_TEMPLATE_PATHS:
        return None
    return ".".join(POD_TEMPLATE_PATHS[kind] + ("spec",))


def pod_spec(obj: dict | None) -> dict | None:
    if not obj or obj.get("kind") not in POD_TEMPLATE_PATHS:
        return None
    spec = get(obj, POD_TEMPLATE_PATHS[obj["kind"]] + ("spec",))
    return spec if isinstance(spec, dict) else None


def pod_labels(obj: dict | None) -> dict:
    if not obj or obj.get("kind") not in POD_TEMPLATE_PATHS:
        return {}
    labels = get(obj, POD_TEMPLATE_PATHS[obj["kind"]] + ("metadata", "labels"))
    return labels if isinstance(labels, dict) else {}


@dataclass(frozen=True)
class Container:
    list_name: str     # containers | initContainers | ephemeralContainers
    name: str
    spec: dict
    path: str          # e.g. spec.template.spec.containers[app]

    @property
    def label(self) -> str:
        kind = {"initContainers": "init container", "ephemeralContainers": "ephemeral container"}
        return f"{kind.get(self.list_name, 'container')} '{self.name}'"


def containers(obj: dict | None, lists: tuple[str, ...] = CONTAINER_LISTS) -> dict[tuple[str, str], Container]:
    spec = pod_spec(obj)
    if spec is None or obj is None:
        return {}
    base_path = pod_spec_path(obj["kind"])
    out: dict[tuple[str, str], Container] = {}
    for list_name in lists:
        items = spec.get(list_name)
        if not isinstance(items, list):
            continue
        for i, c in enumerate(items):
            if not isinstance(c, dict):
                continue
            name = str(c.get("name") or i)
            out[(list_name, name)] = Container(list_name, name, c, f"{base_path}.{list_name}[{name}]")
    return out
