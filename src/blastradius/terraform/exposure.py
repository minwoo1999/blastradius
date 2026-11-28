"""TF012: public exposure that needs more than a single-attribute comparison.

Single-attribute cases (publicly_accessible, public access block flags) live in checks.py.
"""

from __future__ import annotations

from typing import Any

from ..model import Finding, Severity
from .network import WORLD_CIDRS
from .plan import PlannedChange
from .values import get_path

# Canned ACLs that grant access outside the account, with their severity.
PUBLIC_ACLS: dict[str, Severity] = {
    "public-read": Severity.HIGH,
    "authenticated-read": Severity.HIGH,  # any AWS account
    "public-read-write": Severity.CRITICAL,
}
_PUBLIC_GRANTEES = ("/global/AllUsers", "/global/AuthenticatedUsers")
_WRITE_PERMISSIONS = frozenset({"WRITE", "WRITE_ACP", "FULL_CONTROL"})


def _list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _public_grants(state: Any) -> set[tuple[str, str]]:
    out: set[tuple[str, str]] = set()
    for policy in _list(get_path(state, ("access_control_policy",))):
        for grant in _list(policy.get("grant") if isinstance(policy, dict) else None):
            if not isinstance(grant, dict):
                continue
            for grantee in _list(grant.get("grantee")):
                uri = grantee.get("uri") if isinstance(grantee, dict) else None
                if isinstance(uri, str) and uri.endswith(_PUBLIC_GRANTEES):
                    out.add((uri.rsplit("/", 1)[-1], str(grant.get("permission"))))
    return out


def _s3_acl(ch: PlannedChange) -> list[Finding]:
    evidence: list[str] = []
    severity = None
    acl_after = ch.value("after", ("acl",))
    acl_before = ch.value("before", ("acl",)) if ch.action != "create" else None
    if isinstance(acl_after, str) and acl_after in PUBLIC_ACLS and acl_after != acl_before \
            and not ch.unknown(("acl",)):
        severity = PUBLIC_ACLS[acl_after]
        evidence.append(ch.transition(("acl",)))
    if ch.type == "aws_s3_bucket_acl" and not ch.unknown(("access_control_policy",)):
        new = _public_grants(ch.after) - (_public_grants(ch.before) if ch.action != "create" else set())
        for group, permission in sorted(new):
            grant_sev = Severity.CRITICAL if permission in _WRITE_PERMISSIONS else Severity.HIGH
            severity = grant_sev if severity is None else max(severity, grant_sev)
            evidence.append(f"access_control_policy: grant {permission} to {group}")
    if severity is None:
        return []
    return [Finding(rule_id="TF012", severity=severity, category="security", address=ch.address,
                    title="S3 bucket ACL grants public access",
                    detail="The ACL lets anyone (or any AWS account) read, and possibly write, objects in the bucket.",
                    evidence=evidence,
                    remediation="Use the private ACL with object ownership BucketOwnerEnforced, and serve public "
                                "content through a CDN with origin access control.")]


def _cloudsql_networks(ch: PlannedChange) -> list[Finding]:
    path = ("settings", 0, "ip_configuration", 0, "authorized_networks")
    if ch.unknown(path):
        return []

    def world(state: Any) -> set[str]:
        nets = _list(get_path(state, path))
        return {n["value"] for n in nets
                if isinstance(n, dict) and isinstance(n.get("value"), str) and n["value"] in WORLD_CIDRS}

    new = world(ch.after) - (world(ch.before) if ch.action != "create" else set())
    if not new:
        return []
    return [Finding(rule_id="TF012", severity=Severity.CRITICAL, category="security", address=ch.address,
                    title="Cloud SQL instance accepts connections from the whole internet",
                    detail="An authorized network of 0.0.0.0/0 lets any address reach the database port.",
                    evidence=[f"settings[0].ip_configuration[0].authorized_networks: + {v}" for v in sorted(new)],
                    remediation="Use private IP or the Cloud SQL Auth Proxy, and authorize specific CIDR ranges only.")]


_PAB_FLAGS = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")


def _open_public_access_block(ch: PlannedChange) -> list[Finding]:
    """A public access block created with every setting off does not block anything."""
    if ch.action != "create" or any(ch.unknown((flag,)) for flag in _PAB_FLAGS):
        return []
    values = [ch.value("after", (flag,)) for flag in _PAB_FLAGS]
    if any(v is True for v in values):
        return []
    return [Finding(rule_id="TF012", severity=Severity.HIGH, category="security", address=ch.address,
                    title="S3 public access block created with every setting off",
                    detail="All four settings are false, so public ACLs and bucket policies take effect.",
                    evidence=[f"{flag}: {ch.describe('after', (flag,))}" for flag in _PAB_FLAGS],
                    remediation="Set all four public access block settings to true. Serve public content "
                                "through a CDN with origin access control instead.")]


def public_exposure(ch: PlannedChange) -> list[Finding]:
    if ch.action not in ("create", "update", "replace") or ch.deposed:
        return []
    if ch.type in ("aws_s3_bucket_public_access_block", "aws_s3_account_public_access_block"):
        return _open_public_access_block(ch)
    if ch.type in ("aws_s3_bucket", "aws_s3_bucket_acl"):
        return _s3_acl(ch)
    if ch.type == "google_sql_database_instance":
        return _cloudsql_networks(ch)
    return []
