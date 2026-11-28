"""TF011: access widened through IAM.

AWS policy documents are compared statement by statement, and only statements that are new in the
plan (not byte-for-byte present before, after normalization) are judged. GCP and Azure bindings are
compared as (role, member) pairs.
"""

from __future__ import annotations

import json
import re
from typing import Any

from ..model import Finding, Severity
from .plan import PlannedChange
from .values import MISSING, render_path, safe_label, truncate

# type -> policy document attributes. Policies with a Principal are resource or trust policies.
POLICY_ATTRIBUTES: dict[str, tuple[str, ...]] = {
    "aws_iam_policy": ("policy",),
    "aws_iam_role_policy": ("policy",),
    "aws_iam_user_policy": ("policy",),
    "aws_iam_group_policy": ("policy",),
    "aws_iam_role": ("assume_role_policy",),
    "aws_s3_bucket_policy": ("policy",),
    "aws_s3_bucket": ("policy",),
    "aws_kms_key": ("policy",),
    "aws_sqs_queue_policy": ("policy",),
    "aws_sqs_queue": ("policy",),
    "aws_sns_topic_policy": ("policy",),
    "aws_sns_topic": ("policy",),
    "aws_ecr_repository_policy": ("policy",),
    "aws_secretsmanager_secret_policy": ("policy",),
    "aws_secretsmanager_secret": ("policy",),
    "aws_glacier_vault": ("access_policy",),
    "aws_opensearch_domain_policy": ("access_policies",),
    "aws_opensearch_domain": ("access_policies",),
}

POLICY_ATTACHMENTS: dict[str, str] = {
    "aws_iam_role_policy_attachment": "policy_arn",
    "aws_iam_user_policy_attachment": "policy_arn",
    "aws_iam_group_policy_attachment": "policy_arn",
    "aws_iam_policy_attachment": "policy_arn",
    "aws_ssoadmin_managed_policy_attachment": "managed_policy_arn",
}
# Managed policies that amount to (nearly) full control of the account.
ADMIN_POLICIES = frozenset({"AdministratorAccess", "IAMFullAccess", "PowerUserAccess"})


def admin_policy_detail(name: str) -> str:
    if name == "PowerUserAccess":
        return ("PowerUserAccess gives the principal full access to every AWS service except IAM and "
                "Organizations management, including all data in the account.")
    return (f"{name} gives the principal full control over the account (directly or by letting it grant "
            "itself any permission).")


# Policy attributes that are the point of the resource. When one of them is unknown at plan time the
# rule says so (INFO) instead of staying silent. Optional computed policy attributes on buckets,
# queues, topics and so on are unknown on every create and are skipped.
REQUIRED_POLICY_ATTRIBUTES = frozenset({
    ("aws_iam_policy", "policy"), ("aws_iam_role_policy", "policy"), ("aws_iam_user_policy", "policy"),
    ("aws_iam_group_policy", "policy"), ("aws_iam_role", "assume_role_policy"),
    ("aws_s3_bucket_policy", "policy"), ("aws_sqs_queue_policy", "policy"), ("aws_sns_topic_policy", "policy"),
    ("aws_ecr_repository_policy", "policy"), ("aws_secretsmanager_secret_policy", "policy"),
    ("aws_opensearch_domain_policy", "access_policies"),
})

GCP_PRIMITIVE_ROLES = frozenset({"roles/owner", "roles/editor"})
GCP_PUBLIC_MEMBERS = frozenset({"allUsers", "allAuthenticatedUsers"})
_GCP_IAM = re.compile(r"^google_.+_iam_(member|binding|policy)$")

AZURE_ADMIN_ROLES = frozenset({"Owner", "User Access Administrator"})

_SERVICE_WILDCARD = re.compile(r"^[a-z0-9-]+:\*$", re.IGNORECASE)
_ESCALATION_SERVICES = frozenset({"iam:*", "sts:*", "organizations:*"})

_REMEDIATION = ("Grant only the actions and resources the workload needs, and add Condition keys "
                "(aws:SourceArn, aws:PrincipalOrgID, aws:SourceVpce) to resource policies.")


def _as_list(value: Any) -> list:
    if value is None or value is MISSING:
        return []
    return value if isinstance(value, list) else [value]


def _load_policy(raw: Any) -> dict | None:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError:
            return None
        return doc if isinstance(doc, dict) else None
    return None


def _statements(doc: dict | None) -> list[dict]:
    if not doc:
        return []
    return [s for s in _as_list(doc.get("Statement")) if isinstance(s, dict)]


def _canonical(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _canonical(v) for k, v in sorted(value.items())}
    if isinstance(value, list):
        items = [_canonical(v) for v in value]
        return items[0] if len(items) == 1 else sorted(items, key=lambda v: json.dumps(v, sort_keys=True))
    return value


def _key(stmt: dict) -> str:
    return json.dumps(_canonical({k: v for k, v in stmt.items() if k != "Sid"}), sort_keys=True)


def _public_principal(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        return any("*" in _as_list(v) for v in principal.values())
    return False


def _judge(stmt: dict) -> tuple[Severity, str] | None:
    """Severity and a short description for one new statement, or None if it is acceptable."""
    if str(stmt.get("Effect", "")).lower() != "allow":
        return None
    if "Principal" in stmt and _public_principal(stmt["Principal"]) and not stmt.get("Condition"):
        return Severity.CRITICAL, 'Principal "*" without a Condition'
    resources = [str(r) for r in _as_list(stmt.get("Resource"))]
    if "*" not in resources:
        return None
    actions = [str(a) for a in _as_list(stmt.get("Action"))]
    if any(a in ("*", "*:*") for a in actions):
        return Severity.CRITICAL, 'Action "*" on Resource "*"'
    if "NotAction" in stmt:
        return Severity.HIGH, 'Allow with NotAction on Resource "*"'
    escalation = sorted(a for a in actions if a.lower() in _ESCALATION_SERVICES)
    if escalation:
        return Severity.CRITICAL, f'Action "{escalation[0]}" on Resource "*"'
    wildcard = sorted(a for a in actions if _SERVICE_WILDCARD.match(a))
    if wildcard:
        return Severity.HIGH, f'Action "{wildcard[0]}" on Resource "*"'
    return None


def _document_paths(ch: PlannedChange, side: str) -> list[tuple]:
    """Paths of every policy document on one side: the type's attributes plus aws_iam_role inline policies."""
    paths: list[tuple] = [(attr,) for attr in POLICY_ATTRIBUTES[ch.type]]
    if ch.type == "aws_iam_role":
        inline = ch.value(side, ("inline_policy",))
        if isinstance(inline, list):
            paths += [("inline_policy", i, "policy") for i in range(len(inline))]
    return paths


def _policy_findings(ch: PlannedChange) -> list[Finding]:
    results: list[tuple[Severity, str]] = []
    unknown: list[str] = []
    trust = ch.type == "aws_iam_role"
    before_keys: set[str] = set()
    if ch.action != "create":
        for path in _document_paths(ch, "before"):
            before_keys |= {_key(s) for s in _statements(_load_policy(ch.value("before", path)))}
    for path in _document_paths(ch, "after"):
        label = render_path(path)
        if ch.unknown(path):
            if (ch.type, path[0]) in REQUIRED_POLICY_ATTRIBUTES or path[0] == "inline_policy":
                unknown.append(label)
            continue  # the document is only known at apply time
        hidden = ch.sensitive("after", path)
        for stmt in _statements(_load_policy(ch.value("after", path))):
            if _key(stmt) in before_keys:
                continue
            verdict = _judge(stmt)
            if verdict is None:
                continue
            severity, what = verdict
            sid = stmt.get("Sid")
            sid_label = f" {safe_label(sid)}" if isinstance(sid, str) and safe_label(sid) and not hidden else ""
            results.append((severity, f"{label} statement{sid_label}: " + ("(sensitive)" if hidden else what)))
    findings: list[Finding] = []
    if results:
        severity = max(s for s, _ in results)
        principal = any("Principal" in e for _, e in results)
        if trust and principal:
            title = "Role can be assumed by any AWS principal"
        elif principal:
            title = "Resource policy grants access to everyone"
        elif severity is Severity.CRITICAL:
            title = "IAM policy grants administrator-level access"
        else:
            title = "IAM policy grants wildcard permissions"
        findings.append(Finding(rule_id="TF011", severity=severity, category="security", address=ch.address,
                                title=title,
                                detail="A new policy statement widens access far beyond what a single workload needs.",
                                evidence=[e for _, e in results], remediation=_REMEDIATION))
    if unknown:
        findings.append(Finding(
            rule_id="TF011", severity=Severity.INFO, category="security", address=ch.address,
            title="Policy cannot be analyzed until apply",
            detail="The policy document depends on values that are only known at apply time, so it was not "
                   "checked for wildcard or public access.",
            evidence=[f"{label}: (known after apply)" for label in unknown],
            remediation="Review the rendered policy in the plan output, or build it from values known at plan "
                        "time (for example aws_iam_policy_document with static inputs)."))
    return findings


def _attachment_findings(ch: PlannedChange) -> list[Finding]:
    path = (POLICY_ATTACHMENTS[ch.type],)
    if ch.unknown(path):
        return []
    arn = ch.value("after", path)
    before = ch.value("before", path) if ch.action != "create" else None
    if not isinstance(arn, str) or arn == before:
        return []
    name = arn.rsplit(":policy/", 1)[-1].rsplit("/", 1)[-1]
    if name not in ADMIN_POLICIES:
        return []
    return [Finding(rule_id="TF011", severity=Severity.HIGH, category="security", address=ch.address,
                    title=f"{name} policy attached",
                    detail=admin_policy_detail(name),
                    evidence=[f"{path[0]}: policy/{name}"],
                    remediation="Attach a policy scoped to what the principal needs; keep admin access for "
                                "break-glass roles behind MFA.")]


def _role_managed_arns(ch: PlannedChange) -> list[Finding]:
    path = ("managed_policy_arns",)
    if ch.type != "aws_iam_role" or ch.unknown(path):
        return []
    after = {a for a in _as_list(ch.value("after", path)) if isinstance(a, str)}
    before = {a for a in _as_list(ch.value("before", path)) if isinstance(a, str)} if ch.action != "create" else set()
    names = sorted({a.rsplit("/", 1)[-1] for a in after - before} & ADMIN_POLICIES)
    if not names:
        return []
    return [Finding(rule_id="TF011", severity=Severity.HIGH, category="security", address=ch.address,
                    title=f"{names[0]} policy attached",
                    detail=admin_policy_detail(names[0]),
                    evidence=[f"managed_policy_arns: + policy/{n}" for n in names], remediation=_REMEDIATION)]


def _member_kind(member: str) -> str:
    """Print the member type only (user, group, serviceAccount, ...), never the identity itself."""
    if member in GCP_PUBLIC_MEMBERS:
        return member
    return member.split(":", 1)[0] + ":…" if ":" in member else "member"


def _gcp_pairs(ch: PlannedChange, side: str) -> set[tuple[str, str]]:
    state = ch.before if side == "before" else ch.after
    if not isinstance(state, dict):
        return set()
    if ch.type.endswith("_iam_policy"):
        doc = _load_policy(state.get("policy_data"))
        bindings = _as_list(doc.get("bindings")) if doc else []
        return {(str(b.get("role")), str(m)) for b in bindings if isinstance(b, dict)
                for m in _as_list(b.get("members"))}
    role = str(state.get("role"))
    members = _as_list(state.get("members")) if ch.type.endswith("_iam_binding") else _as_list(state.get("member"))
    return {(role, str(m)) for m in members}


def _gcp_findings(ch: PlannedChange) -> list[Finding]:
    attr = "policy_data" if ch.type.endswith("_iam_policy") else "role"
    if ch.unknown((attr,)) or ch.unknown(("members",)) or ch.unknown(("member",)):
        return []
    new = _gcp_pairs(ch, "after") - (_gcp_pairs(ch, "before") if ch.action != "create" else set())
    bad = sorted((r, m) for r, m in new if r in GCP_PRIMITIVE_ROLES or m in GCP_PUBLIC_MEMBERS)
    if not bad:
        return []
    public = any(m in GCP_PUBLIC_MEMBERS for _, m in bad)
    return [Finding(rule_id="TF011", severity=Severity.CRITICAL, category="security", address=ch.address,
                    title="IAM grants access to everyone" if public else "Primitive owner/editor role granted",
                    detail=("allUsers/allAuthenticatedUsers make the resource available to anyone with (or "
                            "without) a Google account." if public else
                            "roles/owner and roles/editor grant broad control over every resource in scope."),
                    evidence=[f"{truncate(r, 60)} → {_member_kind(m)}" for r, m in bad][:10],
                    remediation="Grant a predefined or custom role scoped to the task, to specific identities.")]


def _azure_findings(ch: PlannedChange) -> list[Finding]:
    path = ("role_definition_name",)
    if ch.unknown(path):
        return []
    role = ch.value("after", path)
    before = ch.value("before", path) if ch.action != "create" else None
    if role not in AZURE_ADMIN_ROLES or role == before:
        return []
    return [Finding(rule_id="TF011", severity=Severity.HIGH, category="security", address=ch.address,
                    title=f"{role} role assigned",
                    detail=f"{role} can manage access for everything in the assignment scope.",
                    evidence=[f"role_definition_name: {role}"],
                    remediation="Assign a narrower built-in role, or use PIM for just-in-time elevation.")]


def iam_widening(ch: PlannedChange) -> list[Finding]:
    if ch.action not in ("create", "update", "replace") or ch.deposed:
        return []
    findings: list[Finding] = []
    if ch.type in POLICY_ATTRIBUTES:
        findings += _policy_findings(ch)
    if ch.type in POLICY_ATTACHMENTS:
        findings += _attachment_findings(ch)
    findings += _role_managed_arns(ch)
    if _GCP_IAM.match(ch.type):
        findings += _gcp_findings(ch)
    if ch.type == "azurerm_role_assignment":
        findings += _azure_findings(ch)
    return findings
