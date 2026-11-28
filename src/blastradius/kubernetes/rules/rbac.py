"""K8S011: RBAC permissions or bindings that newly widen access."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass

from ...model import Finding, Severity
from ..objects import ObjectPair
from ..paths import get, short
from .base import Context, finding

RULE_ID = "K8S011"
CATEGORY = "security"

# (apiGroup, resource, verb, restricted_to_resourceNames)
Atom = tuple[str, str, str, bool]

ESCALATION_VERBS = frozenset({"escalate", "bind", "impersonate"})
READ_VERBS = frozenset({"get", "list", "watch", "*"})
SENSITIVE_SUBRESOURCES = {
    "pods/exec": "run commands inside any pod",
    "pods/attach": "attach to running containers",
    "pods/portforward": "open tunnels into pods",
    "nodes/proxy": "reach the kubelet API (and exec into pods) on every node",
    "serviceaccounts/token": "mint tokens for service accounts",
}
ANONYMOUS_SUBJECTS = frozenset({"system:anonymous", "system:unauthenticated"})
PUBLIC_SUBJECTS = ANONYMOUS_SUBJECTS | {"system:authenticated"}
ADMIN_ROLES = frozenset({"cluster-admin"})
# Built-in ClusterRoles that only expose discovery / self-review information; Kubernetes itself binds
# them to system:authenticated (and public-info-viewer to system:unauthenticated).
DISCOVERY_ROLES = frozenset({"system:discovery", "system:basic-user", "system:public-info-viewer"})
WRITE_ROLES = frozenset({"cluster-admin", "admin", "edit"})
WRITE_VERBS = frozenset({"create", "update", "patch", "delete", "deletecollection", "*"})
AGGREGATE_LABEL = "aggregate-to-"


def _strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    return [str(v) for v in value if v is not None] if isinstance(value, list) else []


def _atoms(rules: object) -> set[Atom]:
    out: set[Atom] = set()
    for rule in rules if isinstance(rules, list) else []:
        if not isinstance(rule, dict):
            continue
        named = bool(rule.get("resourceNames"))
        for group in _strings(rule.get("apiGroups")) or [""]:
            for resource in _strings(rule.get("resources")):
                for verb in _strings(rule.get("verbs")):
                    out.add((str(group), str(resource), str(verb).lower(), named))
    return out


def _covers(have: Atom, want: Atom) -> bool:
    return (all(h == "*" or h == w for h, w in zip(have[:3], want[:3], strict=True))
            and (not have[3] or want[3]))


def _render(atom: Atom) -> str:
    group = atom[0] or '""'
    suffix = " (resourceNames only)" if atom[3] else ""
    return f"rules: apiGroups={group} resources={atom[1]} verbs={atom[2]}{suffix}"


@dataclass(frozen=True)
class AtomCheck:
    name: str
    matches: Callable[[Atom], bool]
    severity: Callable[[str, list[Atom]], Severity]
    title: str
    detail: str
    remediation: str


def _is_secret_read(a: Atom) -> bool:
    return a[0] in ("", "*") and a[1] in ("secrets", "*") and a[2] in READ_VERBS


ATOM_CHECKS: tuple[AtomCheck, ...] = (
    AtomCheck(
        "wildcard", lambda a: "*" in a[:3],
        lambda kind, atoms: (Severity.CRITICAL if kind == "ClusterRole"
                             and any(a[:3] == ("*", "*", "*") and not a[3] for a in atoms) else Severity.HIGH),
        "{kind} gains wildcard (*) permissions",
        "Wildcards grant every current and future resource or verb in scope, including ones added later by CRDs.",
        "List the exact apiGroups, resources and verbs the subject needs.",
    ),
    AtomCheck(
        "escalation", lambda a: a[2] in ESCALATION_VERBS,
        lambda kind, atoms: Severity.HIGH,
        "{kind} gains privilege-escalation verbs (escalate / bind / impersonate)",
        "These verbs let the holder grant themselves, or act as, any role, which bypasses RBAC entirely.",
        "Remove escalate, bind and impersonate unless this role is for an RBAC-managing controller.",
    ),
    AtomCheck(
        "subresource", lambda a: a[1] in SENSITIVE_SUBRESOURCES,
        lambda kind, atoms: Severity.HIGH,
        "{kind} gains access to sensitive subresources ({names})",
        "Allows the holder to {what}, reading any data or credentials those pods hold.",
        "Grant these subresources only to break-glass roles, scoped to a namespace.",
    ),
    AtomCheck(
        "secrets", _is_secret_read,
        lambda kind, atoms: Severity.HIGH if kind == "ClusterRole" else Severity.MEDIUM,
        "{kind} gains read access to Secrets",
        "Reading Secrets exposes credentials; list and watch return every Secret's contents in the scope.",
        "Restrict to specific Secrets with resourceNames, or mount the needed Secret into the pod instead.",
    ),
)


def _role_findings(pair: ObjectPair) -> Iterator[Finding]:
    old = _atoms(get(pair.base, "rules"))
    new = sorted(a for a in _atoms(get(pair.head, "rules")) if not any(_covers(b, a) for b in old))
    remaining = list(new)
    for c in ATOM_CHECKS:
        hits = [a for a in remaining if c.matches(a)]
        if not hits:
            continue
        remaining = [a for a in remaining if a not in hits]
        subresources = sorted({a[1] for a in hits if a[1] in SENSITIVE_SUBRESOURCES})
        yield finding(
            RULE_ID, c.severity(pair.kind, hits), CATEGORY, pair.address,
            c.title.format(kind=pair.kind, names=", ".join(subresources)),
            detail=c.detail.format(what="; ".join(SENSITIVE_SUBRESOURCES[s] for s in subresources)),
            evidence=[_render(a) for a in hits], remediation=c.remediation,
        )


def _subjects(obj: dict | None) -> set[tuple[str, str, str]]:
    out = set()
    for s in get(obj, "subjects") or []:
        if isinstance(s, dict):
            out.add((str(s.get("kind", "")), str(s.get("name", "")), str(s.get("namespace", ""))))
    return out


def _subject(s: tuple[str, str, str]) -> str:
    return f"subjects: {s[0]}/{s[2] + '/' if s[2] else ''}{s[1]}"


def _is_admin(obj: dict | None) -> bool:
    return get(obj, "roleRef.kind") == "ClusterRole" and get(obj, "roleRef.name") in ADMIN_ROLES


def _public_severity(subject: str, binding: dict | None) -> Severity:
    """How bad binding ``subject`` (a public group) to the binding's role is."""
    builtin = get(binding, "roleRef.kind") == "ClusterRole"
    role = get(binding, "roleRef.name") if builtin else None
    if role in WRITE_ROLES:
        return Severity.CRITICAL
    if role in DISCOVERY_ROLES:
        return Severity.MEDIUM
    if role == "view":
        return Severity.CRITICAL if subject in ANONYMOUS_SUBJECTS else Severity.MEDIUM
    return Severity.CRITICAL


def _binding_findings(pair: ObjectPair) -> Iterator[Finding]:
    old = _subjects(pair.base)
    added = sorted(_subjects(pair.head) - old)
    if _is_admin(pair.head):
        newly = sorted(_subjects(pair.head)) if not _is_admin(pair.base) else added
        if newly:
            scope = "the whole cluster" if pair.kind == "ClusterRoleBinding" else "the namespace"
            yield finding(
                RULE_ID, Severity.CRITICAL, CATEGORY, pair.address, f"New subjects get cluster-admin on {scope}",
                detail="cluster-admin allows every action on every resource. A compromised subject means a "
                       "compromised cluster.",
                evidence=[f"roleRef: ClusterRole/{get(pair.head, 'roleRef.name')}"] + [_subject(s) for s in newly],
                remediation="Bind a narrower role that lists only the permissions needed; keep cluster-admin for "
                            "break-glass human access.",
            )
    public = [s for s in added if s[1] in PUBLIC_SUBJECTS]
    if public:
        severity = max(_public_severity(s[1], pair.head) for s in public)
        yield finding(
            RULE_ID, severity, CATEGORY, pair.address,
            f"{pair.kind} grants permissions to anonymous or all authenticated users",
            detail="system:anonymous and system:unauthenticated include unauthenticated requests; "
                   "system:authenticated includes every account in the cluster and, on some providers, any "
                   "account of the cloud identity provider.",
            evidence=[f"roleRef: {get(pair.head, 'roleRef.kind')}/{get(pair.head, 'roleRef.name')}"]
            + [_subject(s) for s in public],
            remediation="Bind specific users, groups or service accounts instead.",
        )


def _aggregate_labels(obj: dict | None) -> set[str]:
    labels = get(obj, "metadata.labels")
    if not isinstance(labels, dict):
        return set()
    return {str(k) for k, v in labels.items() if AGGREGATE_LABEL in str(k) and str(v).lower() == "true"}


def _selectors(obj: dict | None) -> list[str]:
    raw = get(obj, "aggregationRule.clusterRoleSelectors")
    if not isinstance(raw, list):
        return []
    return sorted({short(s) for s in raw})


def _is_wide(atom: Atom) -> bool:
    return atom[2] in WRITE_VERBS or any(c.matches(atom) for c in ATOM_CHECKS)


def _aggregation_findings(pair: ObjectPair) -> Iterator[Finding]:
    new_labels = sorted(_aggregate_labels(pair.head) - _aggregate_labels(pair.base))
    wide = sorted(a for a in _atoms(get(pair.head, "rules")) if _is_wide(a))
    if new_labels and wide:
        yield finding(
            RULE_ID, Severity.HIGH, CATEGORY, pair.address,
            "ClusterRole now aggregates its rules into other ClusterRoles",
            detail="An aggregate-to-* label makes the controller copy this role's rules into every ClusterRole "
                   "that selects the label (aggregate-to-view/edit/admin feed the built-in view, edit and admin "
                   "roles). Every subject already bound to those roles gains these permissions, without any new "
                   "binding in this change.",
            evidence=[f"metadata.labels[{label}]: (unset) -> true" for label in new_labels]
            + [_render(a) for a in wide],
            remediation="Drop the label, or narrow the rules to what every holder of the aggregating role "
                        "should have. Grant broader access with a dedicated role and binding instead.",
        )
    added = sorted(set(_selectors(pair.head)) - set(_selectors(pair.base)))
    if added:
        yield finding(
            RULE_ID, Severity.HIGH, CATEGORY, pair.address,
            "ClusterRole now aggregates rules from other ClusterRoles",
            detail="With aggregationRule the controller fills this role with the rules of every ClusterRole whose "
                   "labels match the selectors, including roles created later by other charts or operators. "
                   "Subjects bound to it gain whatever those roles allow.",
            evidence=[f"aggregationRule.clusterRoleSelectors: +{sel}" for sel in added],
            remediation="Prefer an explicit rules list. If aggregation is needed, use a label specific to this "
                        "role so unrelated ClusterRoles cannot match it.",
        )


def check(ctx: Context) -> Iterator[Finding]:
    for pair in ctx.in_head("Role", "ClusterRole"):
        yield from _role_findings(pair)
    for pair in ctx.in_head("ClusterRole"):
        yield from _aggregation_findings(pair)
    for pair in ctx.in_head("RoleBinding", "ClusterRoleBinding"):
        yield from _binding_findings(pair)


RULES = (check,)
