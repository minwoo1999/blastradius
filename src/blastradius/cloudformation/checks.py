"""Table-driven property checks.

``PROPERTY_CHECKS`` compare one property before and after a change (CFN002 safeguards removed,
CFN012 public exposure, CFN013 encryption disabled, CFN014 logging and redundancy reduced).
``REMOVE_CHECKS`` fire when a resource that provides a control is removed from the stack.

Templates often carry booleans and numbers as strings ("true", "7"), so values are coerced before
they are compared. Add a row to extend coverage; no other code needs to change.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from ..model import Finding, Severity
from ..terraform.values import MISSING, render_path
from .catalog import STATEFUL
from .changeset import StackChange, describe_value, is_unknown

Predicate = Callable[[Any, Any], bool]


def as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in ("true", "false"):
        return value.strip().lower() == "true"
    return None


def as_number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            return None
    return None


def turned_off(before: Any, after: Any) -> bool:
    return as_bool(before) is True and as_bool(after) is not True


def turned_on(before: Any, after: Any) -> bool:
    return as_bool(before) is not True and as_bool(after) is True


def dropped_to_zero(before: Any, after: Any) -> bool:
    b, a = as_number(before), as_number(after)
    return b is not None and b > 0 and (after is None or a == 0)


def removed(before: Any, after: Any) -> bool:
    return before not in (None, "", [], {}) and after in (None, "", [], {})


def left(value: str) -> Predicate:
    def check(before: Any, after: Any) -> bool:
        return isinstance(before, str) and before.lower() == value.lower() and not (
            isinstance(after, str) and after.lower() == value.lower())
    return check


def became(*values: str) -> Predicate:
    wanted = {v.lower() for v in values}

    def check(before: Any, after: Any) -> bool:
        return isinstance(after, str) and after.lower() in wanted and not (
            isinstance(before, str) and before.lower() == after.lower())
    return check


@dataclass(frozen=True)
class PropertyCheck:
    rule_id: str
    severity: Severity
    category: str
    types: frozenset[str] | None  # None = any resource type that has the property
    path: tuple
    trigger: Predicate
    title: str
    detail: str
    remediation: str
    on_create: bool = False  # also fire for new resources (before = nothing)


@dataclass(frozen=True)
class RemoveCheck:
    rule_id: str
    severity: Severity
    category: str
    types: frozenset[str]
    title: str
    detail: str
    remediation: str


def _t(*names: str) -> frozenset[str]:
    return frozenset(names)


_DB_PROTECTION = _t("AWS::RDS::DBInstance", "AWS::RDS::DBCluster", "AWS::DocDB::DBCluster", "AWS::Neptune::DBCluster",
                    "AWS::QLDB::Ledger", "AWS::Logs::LogGroup")
_PUBLIC_DB = _t("AWS::RDS::DBInstance", "AWS::Redshift::Cluster", "AWS::DMS::ReplicationInstance")
_STORAGE_ENCRYPTED = _t("AWS::RDS::DBInstance", "AWS::RDS::DBCluster", "AWS::DocDB::DBCluster",
                        "AWS::Neptune::DBCluster")
_ENCRYPTED = _t("AWS::EC2::Volume", "AWS::EFS::FileSystem", "AWS::Redshift::Cluster")
_OPENSEARCH = _t("AWS::OpenSearchService::Domain", "AWS::Elasticsearch::Domain")
_SAFEGUARD_FIX = "Keep the safeguard on. If you are retiring the resource on purpose, do it in a separate, reviewed change."
_PROTECTION_DETAIL = "With deletion protection off, a later removal or replacement goes through without a guard."

PROPERTY_CHECKS: tuple[PropertyCheck, ...] = (
    # ---- CFN002: data-loss safeguards removed ----
    PropertyCheck("CFN002", Severity.HIGH, "data-loss", _DB_PROTECTION, ("DeletionProtection",), turned_off,
                  "Deletion protection turned off", _PROTECTION_DETAIL, _SAFEGUARD_FIX),
    PropertyCheck("CFN002", Severity.HIGH, "data-loss", _DB_PROTECTION, ("DeletionProtectionEnabled",), turned_off,
                  "Deletion protection turned off", _PROTECTION_DETAIL, _SAFEGUARD_FIX),
    PropertyCheck("CFN002", Severity.HIGH, "data-loss", _t("AWS::DynamoDB::Table"), ("DeletionProtectionEnabled",),
                  turned_off, "Deletion protection turned off",
                  "The table can now be deleted, with all of its items, by a later change.", _SAFEGUARD_FIX),
    PropertyCheck("CFN002", Severity.HIGH, "data-loss", _t("AWS::Cognito::UserPool"), ("DeletionProtection",),
                  left("ACTIVE"), "Deletion protection turned off",
                  "The user pool can now be deleted together with all of its users.", _SAFEGUARD_FIX),
    PropertyCheck("CFN002", Severity.HIGH, "data-loss", _t("AWS::RDS::DBInstance", "AWS::RDS::DBCluster"),
                  ("BackupRetentionPeriod",), dropped_to_zero, "Automated backups disabled",
                  "With a retention period of 0 there are no automated backups and no point-in-time recovery.",
                  "Keep BackupRetentionPeriod above 0 (7 days or more is common)."),
    PropertyCheck("CFN002", Severity.HIGH, "data-loss", _t("AWS::Redshift::Cluster"),
                  ("AutomatedSnapshotRetentionPeriod",), dropped_to_zero, "Automated snapshots disabled",
                  "The cluster will no longer take automated snapshots.", "Keep the retention period above 0."),
    PropertyCheck("CFN002", Severity.HIGH, "data-loss",
                  _t("AWS::ElastiCache::ReplicationGroup", "AWS::ElastiCache::CacheCluster"),
                  ("SnapshotRetentionLimit",), dropped_to_zero, "Automatic snapshots disabled",
                  "The cache will no longer take automatic snapshots.", "Keep SnapshotRetentionLimit above 0."),
    PropertyCheck("CFN002", Severity.HIGH, "data-loss", _t("AWS::DynamoDB::Table"),
                  ("PointInTimeRecoverySpecification", "PointInTimeRecoveryEnabled"), turned_off,
                  "Point-in-time recovery disabled",
                  "Continuous backups stop and existing recovery points are discarded.",
                  "Keep PointInTimeRecoveryEnabled true."),
    PropertyCheck("CFN002", Severity.HIGH, "data-loss", _t("AWS::S3::Bucket"), ("VersioningConfiguration", "Status"),
                  left("Enabled"), "Bucket versioning suspended",
                  "Overwritten and deleted objects will no longer keep previous versions.",
                  "Keep VersioningConfiguration Status Enabled."),
    PropertyCheck("CFN002", Severity.HIGH, "data-loss", _t("AWS::ECR::Repository"), ("EmptyOnDelete",), turned_on,
                  "EmptyOnDelete enabled",
                  "Removing the repository will now also delete every image in it instead of failing.",
                  "Leave EmptyOnDelete off unless you are deleting the images on purpose."),
    # ---- CFN012: public exposure ----
    PropertyCheck("CFN012", Severity.HIGH, "security", _PUBLIC_DB, ("PubliclyAccessible",), turned_on,
                  "Database becomes reachable from the internet",
                  "PubliclyAccessible gives the instance a public address; only security groups stand between it "
                  "and the internet.",
                  "Keep PubliclyAccessible false and reach the database through private networking.", on_create=True),
    PropertyCheck("CFN012", Severity.HIGH, "security", _t("AWS::S3::Bucket"), ("AccessControl",),
                  became("PublicRead", "AuthenticatedRead"), "S3 bucket ACL grants public read access",
                  "The canned ACL lets anyone (or any AWS account) list and read objects in the bucket.",
                  "Use the Private ACL with ObjectOwnership BucketOwnerEnforced, and serve public content through a "
                  "CDN with origin access control.", on_create=True),
    PropertyCheck("CFN012", Severity.CRITICAL, "security", _t("AWS::S3::Bucket"), ("AccessControl",),
                  became("PublicReadWrite"), "S3 bucket ACL grants public write access",
                  "Anyone on the internet can write, overwrite and delete objects in the bucket.",
                  "Use the Private ACL with ObjectOwnership BucketOwnerEnforced.", on_create=True),
    PropertyCheck("CFN012", Severity.MEDIUM, "security", _t("AWS::Lambda::Url"), ("AuthType",), became("NONE"),
                  "Lambda function URL without authentication",
                  "Anyone on the internet can invoke the function through its URL.",
                  "Use AuthType AWS_IAM unless the function is meant to be public.", on_create=True),
    # ---- CFN013: encryption disabled ----
    PropertyCheck("CFN013", Severity.MEDIUM, "security", _STORAGE_ENCRYPTED, ("StorageEncrypted",), turned_off,
                  "Storage encryption disabled",
                  "Data at rest will no longer be encrypted (and this change requires a replacement).",
                  "Keep StorageEncrypted true."),
    PropertyCheck("CFN013", Severity.MEDIUM, "security", _ENCRYPTED, ("Encrypted",), turned_off,
                  "Encryption at rest disabled", "Data at rest will no longer be encrypted.", "Keep Encrypted true."),
    PropertyCheck("CFN013", Severity.MEDIUM, "security", _t("AWS::S3::Bucket"), ("BucketEncryption",), removed,
                  "Bucket encryption configuration removed",
                  "New objects fall back to the default SSE-S3 encryption; any KMS key or bucket-key setting is dropped.",
                  "Keep the BucketEncryption configuration."),
    PropertyCheck("CFN013", Severity.MEDIUM, "security", _t("AWS::ElastiCache::ReplicationGroup"),
                  ("AtRestEncryptionEnabled",), turned_off, "Encryption at rest disabled",
                  "Cache data on disk and in backups will no longer be encrypted.", "Keep AtRestEncryptionEnabled true."),
    PropertyCheck("CFN013", Severity.MEDIUM, "security", _t("AWS::ElastiCache::ReplicationGroup"),
                  ("TransitEncryptionEnabled",), turned_off, "Encryption in transit disabled",
                  "Clients will talk to the cache in plain text.", "Keep TransitEncryptionEnabled true."),
    PropertyCheck("CFN013", Severity.MEDIUM, "security", _OPENSEARCH, ("EncryptionAtRestOptions", "Enabled"),
                  turned_off, "Encryption at rest disabled", "Index data will no longer be encrypted at rest.",
                  "Keep EncryptionAtRestOptions Enabled true."),
    PropertyCheck("CFN013", Severity.MEDIUM, "security", _OPENSEARCH, ("NodeToNodeEncryptionOptions", "Enabled"),
                  turned_off, "Node-to-node encryption disabled", "Traffic between cluster nodes is no longer encrypted.",
                  "Keep NodeToNodeEncryptionOptions Enabled true."),
    PropertyCheck("CFN013", Severity.MEDIUM, "security", _OPENSEARCH, ("DomainEndpointOptions", "EnforceHTTPS"),
                  turned_off, "HTTPS no longer enforced", "The domain endpoint will accept plain HTTP requests.",
                  "Keep EnforceHTTPS true."),
    PropertyCheck("CFN013", Severity.MEDIUM, "security", _t("AWS::Kinesis::Stream"), ("StreamEncryption",), removed,
                  "Stream encryption disabled", "Records will no longer be encrypted with KMS.",
                  "Keep StreamEncryption with EncryptionType KMS."),
    PropertyCheck("CFN013", Severity.MEDIUM, "security", _t("AWS::SNS::Topic"), ("KmsMasterKeyId",), removed,
                  "Topic encryption disabled", "Messages will no longer be encrypted at rest.",
                  "Keep KmsMasterKeyId set."),
    PropertyCheck("CFN013", Severity.MEDIUM, "security", _t("AWS::SQS::Queue"), ("SqsManagedSseEnabled",),
                  turned_off, "Queue encryption disabled", "Messages will no longer be encrypted at rest.",
                  "Keep SqsManagedSseEnabled true, or use KmsMasterKeyId."),
    PropertyCheck("CFN013", Severity.MEDIUM, "security", _t("AWS::ElasticLoadBalancingV2::Listener"), ("Protocol",),
                  left("HTTPS"), "Listener no longer uses HTTPS", "Clients will connect over plain HTTP.",
                  "Keep the HTTPS listener and redirect HTTP to it."),
    PropertyCheck("CFN013", Severity.MEDIUM, "security", _t("AWS::ElasticLoadBalancingV2::Listener"), ("Protocol",),
                  left("TLS"), "Listener no longer uses TLS", "Clients will connect over plain TCP.",
                  "Keep the TLS listener."),
    # ---- CFN014: logging and redundancy reduced ----
    PropertyCheck("CFN014", Severity.HIGH, "reliability", _t("AWS::CloudTrail::Trail"), ("IsLogging",), turned_off,
                  "CloudTrail logging stopped",
                  "API activity will no longer be recorded, which leaves gaps in the audit trail.",
                  "Keep IsLogging true."),
    PropertyCheck("CFN014", Severity.MEDIUM, "reliability", _t("AWS::CloudTrail::Trail"), ("IsMultiRegionTrail",),
                  turned_off, "CloudTrail no longer covers all regions",
                  "Activity in other regions will not be recorded.", "Keep IsMultiRegionTrail true."),
    PropertyCheck("CFN014", Severity.MEDIUM, "reliability", _t("AWS::CloudTrail::Trail"),
                  ("EnableLogFileValidation",), turned_off, "CloudTrail log file validation disabled",
                  "Tampering with delivered log files can no longer be detected.",
                  "Keep EnableLogFileValidation true."),
    PropertyCheck("CFN014", Severity.MEDIUM, "reliability", _t("AWS::RDS::DBInstance"), ("MultiAZ",), turned_off,
                  "Multi-AZ disabled", "The database loses its standby; an AZ failure or maintenance means downtime.",
                  "Keep MultiAZ true for production databases."),
    PropertyCheck("CFN014", Severity.MEDIUM, "reliability", _t("AWS::ElastiCache::ReplicationGroup"),
                  ("MultiAZEnabled",), turned_off, "Multi-AZ disabled", "The cache loses cross-AZ failover.",
                  "Keep MultiAZEnabled true."),
    PropertyCheck("CFN014", Severity.MEDIUM, "reliability", _t("AWS::ElastiCache::ReplicationGroup"),
                  ("AutomaticFailoverEnabled",), turned_off, "Automatic failover disabled",
                  "A primary failure will no longer promote a replica automatically.",
                  "Keep AutomaticFailoverEnabled true."),
    PropertyCheck("CFN014", Severity.MEDIUM, "reliability", _t("AWS::GuardDuty::Detector"), ("Enable",), turned_off,
                  "GuardDuty detector disabled", "Threats in this account and region will no longer be detected.",
                  "Keep Enable true."),
)

REMOVE_CHECKS: tuple[RemoveCheck, ...] = (
    RemoveCheck("CFN014", Severity.HIGH, "reliability", _t("AWS::CloudTrail::Trail"), "CloudTrail trail deleted",
                "API activity covered by this trail will no longer be recorded.",
                "Keep the trail, or make sure another trail covers the same accounts and regions first."),
    RemoveCheck("CFN014", Severity.MEDIUM, "reliability", _t("AWS::EC2::FlowLog"), "VPC flow log deleted",
                "Network traffic for this VPC, subnet or interface will no longer be logged.",
                "Keep the flow log, or replace it with one that covers the same scope."),
    RemoveCheck("CFN014", Severity.MEDIUM, "reliability",
                _t("AWS::Config::ConfigurationRecorder", "AWS::GuardDuty::Detector", "AWS::SecurityHub::Hub"),
                "Security monitoring service disabled",
                "Configuration changes or threats in this account and region will no longer be detected.",
                "Keep the service enabled."),
)

REMOVE_CHECK_TYPES: frozenset[str] = frozenset(t for c in REMOVE_CHECKS for t in c.types)
DELETE_CHECK_TYPES = REMOVE_CHECK_TYPES  # name used by the lifecycle rules

_PAB_FLAGS = ("BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets")
_STRONG_POLICIES = ("Retain", "Snapshot", "RetainExceptOnCreate")
# DeletionPolicy when the template sets none (RDS clusters and standalone instances default to Snapshot).
_DEFAULT_POLICY = {"AWS::RDS::DBCluster": "Snapshot", "AWS::RDS::DBInstance": "Snapshot"}


def run_property_checks(ch: StackChange) -> list[Finding]:
    if ch.action not in ("Modify", "Add"):
        return []
    findings: list[Finding] = []
    for check in PROPERTY_CHECKS:
        if check.types is not None and ch.type not in check.types:
            continue
        if ch.is_add and not check.on_create:
            continue
        after = ch.value("after", check.path)
        before = ch.value("before", check.path)
        if after is MISSING or before is MISSING or is_unknown(after):
            continue
        if not check.trigger(before, after):
            continue
        findings.append(Finding(
            rule_id=check.rule_id, severity=check.severity, category=check.category, address=ch.address,
            title=check.title, detail=check.detail,
            evidence=[ch.transition(check.path) if not ch.is_add
                      else f"{render_path(check.path)}: {describe_value(check.path, after)}"],
            remediation=check.remediation,
        ))
    return findings


def public_access_block(ch: StackChange) -> list[Finding]:
    """CFN012: S3 PublicAccessBlockConfiguration weakened (one finding for all four flags)."""
    if ch.type != "AWS::S3::Bucket" or ch.action != "Modify":
        return []
    weakened = []
    for flag in _PAB_FLAGS:
        path = ("PublicAccessBlockConfiguration", flag)
        before, after = ch.value("before", path), ch.value("after", path)
        if before is MISSING or after is MISSING:
            continue
        if turned_off(before, after):
            weakened.append(ch.transition(path))
    if not weakened:
        return []
    return [Finding(rule_id="CFN012", severity=Severity.HIGH, category="security", address=ch.address,
                    title="S3 public access block weakened",
                    detail="With these settings off, public ACLs or bucket policies on the bucket can take effect.",
                    evidence=weakened,
                    remediation="Keep all four PublicAccessBlockConfiguration settings true. Serve public content "
                                "through a CDN with origin access control instead.")]


def deletion_policy(ch: StackChange) -> list[Finding]:
    """CFN002: DeletionPolicy changed from Retain/Snapshot to Delete on a resource that holds data."""
    if ch.action != "Modify" or ch.type not in STATEFUL:
        return []
    if "DeletionPolicy" not in ch.scope and not any(d.attribute == "DeletionPolicy" for d in ch.details):
        return []
    before, after = ch.policy("before"), ch.policy("after")
    if before is MISSING or after is MISSING:
        return [Finding(rule_id="CFN002", severity=Severity.MEDIUM, category="data-loss", address=ch.address,
                        title="DeletionPolicy changed (values not in the change set)",
                        detail="The change set reports a DeletionPolicy change but not the old and new values. If it "
                               "moved from Retain or Snapshot to Delete, a later removal deletes the data.",
                        evidence=["scope: DeletionPolicy"],
                        remediation="Check the template diff; keep DeletionPolicy Retain or Snapshot on resources "
                                    "that hold data.")]
    default = _DEFAULT_POLICY.get(ch.type, "Delete")
    before, after = before or default, after or default
    if before in _STRONG_POLICIES and after == "Delete":
        return [Finding(rule_id="CFN002", severity=Severity.HIGH, category="data-loss", address=ch.address,
                        title="DeletionPolicy no longer protects the data",
                        detail="A later removal of this resource from the stack will delete it and its data.",
                        evidence=[f"DeletionPolicy: {before} → {after}"],
                        remediation="Keep DeletionPolicy Retain or Snapshot (CDK: RemovalPolicy.RETAIN or SNAPSHOT).")]
    return []


def run_remove_checks(ch: StackChange) -> list[Finding]:
    if not ch.is_remove or ch.type not in REMOVE_CHECK_TYPES:
        return []
    return [
        Finding(rule_id=c.rule_id, severity=c.severity, category=c.category, address=ch.address, title=c.title,
                detail=c.detail, evidence=[f"{ch.type} will be removed from the stack"], remediation=c.remediation)
        for c in REMOVE_CHECKS
        if ch.type in c.types
    ]
