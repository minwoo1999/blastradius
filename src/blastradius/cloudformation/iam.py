"""CFN011: access widened through IAM and resource policies.

Policy documents are compared statement by statement; only statements that are new (not present
before, after normalization) are judged. Needs property values (``--include-property-values``).
"""

from __future__ import annotations

import json
import re
from typing import Any

from ..model import Finding, Severity
from ..terraform.iam import ADMIN_POLICIES
from ..terraform.values import MISSING, truncate
from .changeset import StackChange

# type -> properties that hold one policy document. Documents with a Principal are trust or resource policies.
POLICY_PROPERTIES: dict[str, tuple[str, ...]] = {
    "AWS::IAM::Policy": ("PolicyDocument",),
    "AWS::IAM::ManagedPolicy": ("PolicyDocument",),
    "AWS::IAM::RolePolicy": ("PolicyDocument",),
    "AWS::IAM::UserPolicy": ("PolicyDocument",),
    "AWS::IAM::GroupPolicy": ("PolicyDocument",),
    "AWS::IAM::Role": ("AssumeRolePolicyDocument",),
    "AWS::S3::BucketPolicy": ("PolicyDocument",),
    "AWS::KMS::Key": ("KeyPolicy",),
    "AWS::SQS::QueuePolicy": ("PolicyDocument",),
    "AWS::SNS::TopicPolicy": ("PolicyDocument",),
    "AWS::SecretsManager::ResourcePolicy": ("ResourcePolicy",),
    "AWS::ECR::Repository": ("RepositoryPolicyText",),
    "AWS::OpenSearchService::Domain": ("AccessPolicies",),
    "AWS::Elasticsearch::Domain": ("AccessPolicies",),
}
# Types with inline Policies: [{PolicyName, PolicyDocument}] and ManagedPolicyArns.
INLINE_POLICY_TYPES = frozenset({"AWS::IAM::Role", "AWS::IAM::User", "AWS::IAM::Group"})

_SERVICE_WILDCARD = re.compile(r"^[a-z0-9-]+:\*$", re.IGNORECASE)
_ESCALATION = frozenset({"iam:*", "sts:*", "organizations:*"})
_REMEDIATION = ("Grant only the actions and resources the workload needs, and add Condition keys "
                "(aws:SourceArn, aws:PrincipalOrgID, aws:SourceVpce) to resource policies.")


def _as_list(value: Any) -> list:
    if value is None or value is MISSING:
        return []
    return value if isinstance(value, list) else [value]


def _load(raw: Any) -> dict | None:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError:
            return None
        return doc if isinstance(doc, dict) else None
    return None


def _statements(raw: Any) -> list[dict]:
    doc = _load(raw)
    return [s for s in _as_list(doc.get("Statement")) if isinstance(s, dict)] if doc else []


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


def judge(stmt: dict) -> tuple[Severity, str] | None:
    """Severity and a short description for one new statement, or None if it is acceptable."""
    if str(stmt.get("Effect", "")).lower() != "allow":
        return None
    if "Principal" in stmt and _public_principal(stmt["Principal"]) and not stmt.get("Condition"):
        return Severity.CRITICAL, 'Principal "*" without a Condition'
    if "*" not in [str(r) for r in _as_list(stmt.get("Resource"))]:
        return None
    actions = [str(a) for a in _as_list(stmt.get("Action"))]
    if any(a in ("*", "*:*") for a in actions):
        return Severity.CRITICAL, 'Action "*" on Resource "*"'
    if "NotAction" in stmt:
        return Severity.HIGH, 'Allow with NotAction on Resource "*"'
    escalation = sorted(a for a in actions if a.lower() in _ESCALATION)
    if escalation:
        return Severity.CRITICAL, f'Action "{escalation[0]}" on Resource "*"'
    wildcard = sorted(a for a in actions if _SERVICE_WILDCARD.match(a))
    if wildcard:
        return Severity.HIGH, f'Action "{wildcard[0]}" on Resource "*"'
    return None


def _documents(ch: StackChange, side: str) -> dict[str, Any] | None:
    """label -> raw policy document on one side; None when the values are not in the change set."""
    out: dict[str, Any] = {}
    known = False
    for prop in POLICY_PROPERTIES.get(ch.type, ()):
        value = ch.value(side, (prop,))
        if value is not MISSING:
            known = True
            if value is not None:
                out[prop] = value
    if ch.type in INLINE_POLICY_TYPES:
        policies = ch.value(side, ("Policies",))
        if policies is not MISSING:
            known = True
            for i, p in enumerate(_as_list(policies)):
                if isinstance(p, dict):
                    name = p.get("PolicyName")
                    label = f"Policies[{truncate(name, 40)}]" if isinstance(name, str) else f"Policies[{i}]"
                    out[label] = p.get("PolicyDocument")
    return out if known else None


def _policy_findings(ch: StackChange) -> list[Finding]:
    after = _documents(ch, "after")
    before = _documents(ch, "before")
    if after is None or before is None:
        return []
    before_keys = {_key(s) for doc in before.values() for s in _statements(doc)}
    results: list[tuple[Severity, str]] = []
    for label, doc in after.items():
        for stmt in _statements(doc):
            if _key(stmt) in before_keys:
                continue
            verdict = judge(stmt)
            if verdict is None:
                continue
            severity, what = verdict
            sid = stmt.get("Sid")
            sid_label = f" {truncate(sid, 40)}" if isinstance(sid, str) and sid else ""
            results.append((severity, f"{label} statement{sid_label}: {what}"))
    if not results:
        return []
    severity = max(s for s, _ in results)
    public = any("Principal" in e for _, e in results)
    if public and ch.type == "AWS::IAM::Role":
        title = "Role can be assumed by any AWS principal"
    elif public:
        title = "Resource policy grants access to everyone"
    elif severity is Severity.CRITICAL:
        title = "IAM policy grants administrator-level access"
    else:
        title = "IAM policy grants wildcard permissions"
    return [Finding(rule_id="CFN011", severity=severity, category="security", address=ch.address, title=title,
                    detail="A new policy statement widens access far beyond what a single workload needs.",
                    evidence=[e for _, e in results], remediation=_REMEDIATION)]


def _arn_names(value: Any) -> set[str]:
    return {a.rsplit("/", 1)[-1] for a in _as_list(value) if isinstance(a, str)}


def _managed_arn_findings(ch: StackChange) -> list[Finding]:
    if ch.type not in INLINE_POLICY_TYPES:
        return []
    after, before = ch.value("after", ("ManagedPolicyArns",)), ch.value("before", ("ManagedPolicyArns",))
    if after is MISSING or before is MISSING:
        return []
    names = sorted((_arn_names(after) - _arn_names(before)) & ADMIN_POLICIES)
    if not names:
        return []
    return [Finding(rule_id="CFN011", severity=Severity.HIGH, category="security", address=ch.address,
                    title=f"{names[0]} policy attached",
                    detail=f"{names[0]} gives the principal full control over the account (directly or by letting it "
                           "grant itself any permission).",
                    evidence=[f"ManagedPolicyArns: + policy/{n}" for n in names],
                    remediation="Attach a policy scoped to what the principal needs; keep admin access for "
                                "break-glass roles behind MFA.")]


def iam_widening(ch: StackChange) -> list[Finding]:
    if ch.action not in ("Add", "Modify"):
        return []
    return _policy_findings(ch) + _managed_arn_findings(ch)
