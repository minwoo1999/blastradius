"""K8S010: pod and container settings that newly weaken isolation from the node."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from ...model import Finding, Severity
from ..objects import ObjectPair
from ..paths import ABSENT, describe, get
from ..podspec import Container, containers, pod_spec, pod_spec_path
from .base import Context, finding

RULE_ID = "K8S010"
CATEGORY = "security"

DANGEROUS_CAPABILITIES = frozenset({
    "ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "SYS_RAWIO", "DAC_READ_SEARCH",
    "DAC_OVERRIDE", "NET_RAW", "BPF", "PERFMON", "SYS_BOOT", "SYS_TIME", "MAC_ADMIN", "MAC_OVERRIDE",
    "SETFCAP", "SYSLOG",
})

# Host paths that hand over the node (or container runtime) to the pod.
DANGEROUS_HOST_PATHS = frozenset({"/", "/var/run", "/run", "/var/lib/docker", "/run/containerd", "/home",
                                  "/boot", "/var/log"})
DANGEROUS_HOST_PREFIXES = ("/proc", "/sys", "/etc", "/root", "/dev", "/var/lib/kubelet", "/var/run/secrets")

HOST_NAMESPACES = {
    "hostNetwork": "the node's network stack (can sniff traffic and reach node-local services)",
    "hostPID": "the node's process table (can see and signal every process on the node)",
    "hostIPC": "the node's IPC namespace (shared memory of other processes)",
}

_LEAST_PRIVILEGE = ("Remove the setting unless the workload really needs it. If it does, document why, run it in "
                    "a dedicated namespace with Pod Security Admission 'privileged', and keep it off shared nodes.")


def _effective(container: dict, pod: dict, field: str) -> Any:
    value = get(container, ("securityContext", field), ABSENT)
    return value if value is not ABSENT else get(pod, ("securityContext", field), ABSENT)


def _caps(container: dict) -> set[str]:
    added = get(container, "securityContext.capabilities.add") or []
    return {str(c).upper().removeprefix("CAP_") for c in added if isinstance(c, str)}


def _dangerous_path(path: str) -> bool:
    p = path.rstrip("/") or "/"
    return (p in DANGEROUS_HOST_PATHS or p.endswith(".sock")
            or any(p == x or p.startswith(x + "/") for x in DANGEROUS_HOST_PREFIXES))


def _host_paths(spec: dict | None) -> dict[str, str]:
    out = {}
    for v in (spec or {}).get("volumes") or []:
        if isinstance(v, dict) and isinstance(v.get("hostPath"), dict) and v["hostPath"].get("path"):
            out[str(v["hostPath"]["path"])] = str(v.get("name", ""))
    return out


def _most_permissive(base: dict[tuple[str, str], Container], base_pod: dict) -> dict:
    """A stand-in for a container that has no same-named predecessor (renamed or added): the loosest
    settings any container of the base workload already had, so a rename is not reported as new access."""
    specs = [c.spec for c in base.values()]
    sc: dict[str, Any] = {}
    if any(get(c, "securityContext.privileged") is True for c in specs):
        sc["privileged"] = True
    if any(get(c, "securityContext.allowPrivilegeEscalation") is True for c in specs):
        sc["allowPrivilegeEscalation"] = True
    if any(_effective(c, base_pod, "runAsUser") == 0 for c in specs):
        sc["runAsUser"] = 0
    caps = sorted(set().union(*(_caps(c) for c in specs))) if specs else []
    if caps:
        sc["capabilities"] = {"add": caps}
    return {"securityContext": sc} if sc else {}


def _container_checks(pair: ObjectPair, new: Container, old: Container | None,
                      head_pod: dict, base_pod: dict, fallback: dict) -> Iterator[Finding]:
    c, o = new.spec, (old.spec if old else fallback)
    sc = f"{new.path}.securityContext"

    if get(c, "securityContext.privileged") is True and get(o, "securityContext.privileged") is not True:
        yield finding(
            RULE_ID, Severity.CRITICAL, CATEGORY, pair.address,
            f"{new.label.capitalize()} now runs privileged (full access to the node)",
            detail="A privileged container has every capability and can access all host devices; escaping to the "
                   "node is trivial.",
            evidence=[describe(f"{sc}.privileged", get(o, "securityContext.privileged", ABSENT), True)],
            remediation=_LEAST_PRIVILEGE,
        )
    if (get(c, "securityContext.allowPrivilegeEscalation") is True
            and get(o, "securityContext.allowPrivilegeEscalation") is not True):
        yield finding(
            RULE_ID, Severity.HIGH, CATEGORY, pair.address,
            f"{new.label.capitalize()} now allows privilege escalation",
            detail="Processes can gain more privileges than their parent (setuid binaries, file capabilities).",
            evidence=[describe(f"{sc}.allowPrivilegeEscalation",
                               get(o, "securityContext.allowPrivilegeEscalation", ABSENT), True)],
            remediation="Set allowPrivilegeEscalation: false.",
        )
    user_new, user_old = _effective(c, head_pod, "runAsUser"), _effective(o, base_pod, "runAsUser")
    if user_new == 0 and user_old != 0:
        yield finding(
            RULE_ID, Severity.HIGH, CATEGORY, pair.address, f"{new.label.capitalize()} now runs as root (UID 0)",
            detail="Root in a container is root on the node if anything else (a mount, a kernel bug) lets it out.",
            evidence=[describe(f"{sc}.runAsUser (effective)", user_old, 0)],
            remediation="Run as a non-zero UID and set runAsNonRoot: true.",
        )
    nonroot_new, nonroot_old = _effective(c, head_pod, "runAsNonRoot"), _effective(o, base_pod, "runAsNonRoot")
    if old is not None and nonroot_old is True and nonroot_new is not True:
        yield finding(
            RULE_ID, Severity.HIGH, CATEGORY, pair.address,
            f"{new.label.capitalize()} no longer enforces runAsNonRoot",
            detail="The kubelet stops refusing to start the container as root, so an image that defaults to root "
                   "now runs as root.",
            evidence=[describe(f"{sc}.runAsNonRoot (effective)", True, nonroot_new)],
            remediation="Keep runAsNonRoot: true.",
        )
    added = sorted((_caps(c) - _caps(o)) & DANGEROUS_CAPABILITIES)
    if added:
        yield finding(
            RULE_ID, Severity.HIGH, CATEGORY, pair.address,
            f"{new.label.capitalize()} gains dangerous Linux capabilities: {', '.join(added)}",
            detail="These capabilities let the container change networking, trace other processes, load kernel "
                   "modules or bypass file permissions, depending on which ones are added.",
            evidence=[f"{sc}.capabilities.add: +{cap}" for cap in added],
            remediation="Drop ALL capabilities and add back only the narrow ones the process needs "
                        "(for example NET_BIND_SERVICE).",
        )


def _pod_checks(pair: ObjectPair, head_pod: dict, base_pod: dict) -> Iterator[Finding]:
    base_path = pod_spec_path(pair.head)
    for field, what in HOST_NAMESPACES.items():
        if head_pod.get(field) is True and base_pod.get(field) is not True:
            yield finding(
                RULE_ID, Severity.HIGH, CATEGORY, pair.address,
                f"Pods now use the node's {field[4:].lower()} namespace ({field}: true)",
                detail=f"The pods join {what}.",
                evidence=[describe(f"{base_path}.{field}", base_pod.get(field, ABSENT), True)],
                remediation=_LEAST_PRIVILEGE,
            )
    old_paths = _host_paths(base_pod)
    for path, volume in sorted(_host_paths(head_pod).items()):
        if path in old_paths:
            continue
        dangerous = _dangerous_path(path)
        yield finding(
            RULE_ID, Severity.CRITICAL if dangerous else Severity.HIGH, CATEGORY, pair.address,
            f"Pods now mount host path {path} from the node",
            detail=("This path exposes the node's root filesystem, kernel interfaces, credentials or the container "
                    "runtime socket; write access is equivalent to root on the node." if dangerous else
                    "hostPath volumes bypass storage isolation and tie pods to node contents."),
            evidence=[f"{base_path}.volumes[{volume}].hostPath.path: {path}"],
            remediation="Use a PersistentVolumeClaim, ConfigMap, emptyDir or a CSI driver instead. If host access "
                        "is unavoidable, mount the narrowest path read-only.",
        )
    if base_pod.get("automountServiceAccountToken") is False and head_pod.get("automountServiceAccountToken") \
            is not False:
        yield finding(
            RULE_ID, Severity.MEDIUM, CATEGORY, pair.address, "Pods now get a service account token mounted",
            detail="automountServiceAccountToken was false; the token is now mounted (unless the ServiceAccount "
                   "disables it), so code in the pod can call the Kubernetes API with that account's rights.",
            evidence=[describe(f"{base_path}.automountServiceAccountToken", False,
                               head_pod.get("automountServiceAccountToken", ABSENT))],
            remediation="Keep automountServiceAccountToken: false unless the pod talks to the Kubernetes API.",
        )


def check(ctx: Context) -> Iterator[Finding]:
    for pair in ctx.workloads():
        head_pod = pod_spec(pair.head) or {}
        base_pod = pod_spec(pair.base) or {}
        yield from _pod_checks(pair, head_pod, base_pod)
        old_containers = containers(pair.base)
        fallback = _most_permissive(old_containers, base_pod)
        for key, new in containers(pair.head).items():
            yield from _container_checks(pair, new, old_containers.get(key), head_pod, base_pod, fallback)


RULES = (check,)
