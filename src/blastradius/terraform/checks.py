"""Table-driven attribute checks.

``ATTRIBUTE_CHECKS`` compare one attribute before and after an update (TF002 safeguards removed,
TF012 public exposure, TF013 encryption disabled, TF014 logging and redundancy reduced).
``DELETE_CHECKS`` fire when a resource that provides a control is destroyed.

Add a row to extend coverage; no other code needs to change.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from ..model import Finding, Severity
from .plan import PlannedChange
from .values import MISSING, get_path

Predicate = Callable[[Any, Any], bool]


def turned_off(before: Any, after: Any) -> bool:
    return before is True and after is not True


def turned_on(before: Any, after: Any) -> bool:
    return before is not True and after is True


def dropped_to_zero(before: Any, after: Any) -> bool:
    return isinstance(before, (int, float)) and before > 0 and after in (0, None)


def left(value: str) -> Predicate:
    """Value was ``value`` (case-insensitive) and is now something else."""
    def check(before: Any, after: Any) -> bool:
        return isinstance(before, str) and before.lower() == value.lower() and not (
            isinstance(after, str) and after.lower() == value.lower())
    return check


def became(value: str) -> Predicate:
    def check(before: Any, after: Any) -> bool:
        return isinstance(after, str) and after.lower() == value.lower() and not (
            isinstance(before, str) and before.lower() == value.lower())
    return check


@dataclass(frozen=True)
class AttributeCheck:
    rule_id: str
    severity: Severity
    category: str
    types: frozenset[str] | None  # None = any resource type that has the attribute
    path: tuple
    trigger: Predicate
    title: str
    detail: str
    remediation: str
    on_create: bool = False  # also fire for new resources (before = nothing)


@dataclass(frozen=True)
class DeleteCheck:
    rule_id: str
    severity: Severity
    category: str
    types: frozenset[str]
    title: str
    detail: str
    remediation: str
    when: Callable[[PlannedChange], bool] = lambda ch: True


def _t(*names: str) -> frozenset[str]:
    return frozenset(names)


_SNAPSHOT_TYPES = _t("aws_db_instance", "aws_rds_cluster", "aws_docdb_cluster", "aws_neptune_cluster",
                     "aws_redshift_cluster")
_FORCE_DESTROY_TYPES = _t("aws_s3_bucket", "google_storage_bucket", "aws_route53_zone")
_PUBLIC_DB_TYPES = _t("aws_db_instance", "aws_rds_cluster_instance", "aws_redshift_cluster",
                      "aws_dms_replication_instance")
_PAB_TYPES = _t("aws_s3_bucket_public_access_block", "aws_s3_account_public_access_block")
_STORAGE_ENCRYPTED_TYPES = _t("aws_db_instance", "aws_rds_cluster", "aws_docdb_cluster", "aws_neptune_cluster")
_ENCRYPTED_TYPES = _t("aws_ebs_volume", "aws_efs_file_system", "aws_redshift_cluster")

_SAFEGUARD_FIX = "Keep the safeguard on. If you are retiring the resource on purpose, do it in a separate, reviewed change."

ATTRIBUTE_CHECKS: tuple[AttributeCheck, ...] = (
    # ---- TF002: data-loss safeguards removed ----
    AttributeCheck("TF002", Severity.HIGH, "data-loss", None, ("deletion_protection",), turned_off,
                   "Deletion protection turned off",
                   "With deletion protection off, a later destroy or replacement goes through without a guard.",
                   _SAFEGUARD_FIX),
    AttributeCheck("TF002", Severity.HIGH, "data-loss", None, ("deletion_protection_enabled",), turned_off,
                   "Deletion protection turned off",
                   "With deletion protection off, a later destroy or replacement goes through without a guard.",
                   _SAFEGUARD_FIX),
    AttributeCheck("TF002", Severity.HIGH, "data-loss", _t("aws_lb", "aws_alb"), ("enable_deletion_protection",),
                   turned_off, "Deletion protection turned off",
                   "The load balancer can now be deleted, by Terraform or by hand, without a guard.",
                   _SAFEGUARD_FIX),
    AttributeCheck("TF002", Severity.HIGH, "data-loss", _t("aws_cognito_user_pool"), ("deletion_protection",),
                   left("ACTIVE"), "Deletion protection turned off",
                   "The user pool can now be deleted together with all of its users.", _SAFEGUARD_FIX),
    AttributeCheck("TF002", Severity.HIGH, "data-loss", _t("google_sql_database_instance"),
                   ("settings", 0, "deletion_protection_enabled"), turned_off,
                   "Deletion protection turned off",
                   "The instance-level deletion protection that guards against deletion from any tool is off.",
                   _SAFEGUARD_FIX),
    AttributeCheck("TF002", Severity.HIGH, "data-loss", _SNAPSHOT_TYPES, ("skip_final_snapshot",), turned_on,
                   "Final snapshot on delete disabled",
                   "If the database is destroyed later, no final snapshot is taken, so its data cannot be restored.",
                   "Keep skip_final_snapshot = false and set final_snapshot_identifier."),
    AttributeCheck("TF002", Severity.HIGH, "data-loss", _FORCE_DESTROY_TYPES, ("force_destroy",), turned_on,
                   "force_destroy enabled",
                   "Destroying this resource will now also delete everything inside it instead of failing.",
                   "Leave force_destroy off unless you are deleting the contents on purpose."),
    AttributeCheck("TF002", Severity.HIGH, "data-loss", _t("aws_ecr_repository"), ("force_delete",), turned_on,
                   "force_delete enabled",
                   "Destroying the repository will now also delete every image in it instead of failing.",
                   "Leave force_delete off unless you are deleting the images on purpose."),
    AttributeCheck("TF002", Severity.HIGH, "data-loss", _t("aws_db_instance", "aws_rds_cluster"),
                   ("backup_retention_period",), dropped_to_zero, "Automated backups disabled",
                   "With a retention period of 0 there are no automated backups and no point-in-time recovery.",
                   "Keep backup_retention_period above 0 (7 days or more is common)."),
    AttributeCheck("TF002", Severity.HIGH, "data-loss", _t("aws_redshift_cluster"),
                   ("automated_snapshot_retention_period",), dropped_to_zero, "Automated snapshots disabled",
                   "The cluster will no longer take automated snapshots.", "Keep the retention period above 0."),
    AttributeCheck("TF002", Severity.HIGH, "data-loss", _t("aws_elasticache_replication_group",
                                                            "aws_elasticache_cluster"),
                   ("snapshot_retention_limit",), dropped_to_zero, "Automatic snapshots disabled",
                   "The cache will no longer take automatic snapshots.", "Keep snapshot_retention_limit above 0."),
    AttributeCheck("TF002", Severity.HIGH, "data-loss", _t("aws_dynamodb_table"),
                   ("point_in_time_recovery", 0, "enabled"), turned_off, "Point-in-time recovery disabled",
                   "Continuous backups stop and existing recovery points are discarded.",
                   "Keep point_in_time_recovery enabled."),
    AttributeCheck("TF002", Severity.HIGH, "data-loss", _t("google_sql_database_instance"),
                   ("settings", 0, "backup_configuration", 0, "enabled"), turned_off, "Automated backups disabled",
                   "Cloud SQL stops taking automated backups.", "Keep backup_configuration.enabled = true."),
    AttributeCheck("TF002", Severity.HIGH, "data-loss", _t("google_sql_database_instance"),
                   ("settings", 0, "backup_configuration", 0, "point_in_time_recovery_enabled"), turned_off,
                   "Point-in-time recovery disabled", "Cloud SQL can no longer restore to an arbitrary point in time.",
                   "Keep point_in_time_recovery_enabled = true."),
    AttributeCheck("TF002", Severity.HIGH, "data-loss", _t("aws_s3_bucket_versioning"),
                   ("versioning_configuration", 0, "status"), left("Enabled"), "Bucket versioning suspended",
                   "Overwritten and deleted objects will no longer keep previous versions.",
                   "Keep versioning Enabled."),
    AttributeCheck("TF002", Severity.HIGH, "data-loss", _t("aws_s3_bucket", "google_storage_bucket"),
                   ("versioning", 0, "enabled"), turned_off, "Bucket versioning disabled",
                   "Overwritten and deleted objects will no longer keep previous versions.",
                   "Keep versioning enabled."),
    # ---- TF012: public exposure ----
    AttributeCheck("TF012", Severity.HIGH, "security", _PUBLIC_DB_TYPES, ("publicly_accessible",), turned_on,
                   "Database becomes reachable from the internet",
                   "publicly_accessible gives the instance a public address; only security groups stand between "
                   "it and the internet.",
                   "Keep publicly_accessible = false and reach the database through private networking.",
                   on_create=True),
    *(
        AttributeCheck("TF012", Severity.HIGH, "security", _PAB_TYPES, (flag,), turned_off,
                       "S3 public access block weakened",
                       f"{flag} is turned off, so public ACLs or policies on the bucket can take effect.",
                       "Keep all four public access block settings true. Serve public content through a CDN "
                       "with origin access control instead.")
        for flag in ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
    ),
    AttributeCheck("TF012", Severity.MEDIUM, "security", _t("aws_lambda_function_url"), ("authorization_type",),
                   became("NONE"), "Lambda function URL without authentication",
                   "Anyone on the internet can invoke the function through its URL.",
                   "Use authorization_type = \"AWS_IAM\" unless the function is meant to be public.",
                   on_create=True),
    # ---- TF013: encryption disabled ----
    AttributeCheck("TF013", Severity.MEDIUM, "security", _STORAGE_ENCRYPTED_TYPES, ("storage_encrypted",),
                   turned_off, "Storage encryption disabled",
                   "Data at rest will no longer be encrypted (and this change usually forces a replacement).",
                   "Keep storage_encrypted = true."),
    AttributeCheck("TF013", Severity.MEDIUM, "security", _ENCRYPTED_TYPES, ("encrypted",), turned_off,
                   "Encryption at rest disabled", "Data at rest will no longer be encrypted.",
                   "Keep encrypted = true."),
    AttributeCheck("TF013", Severity.MEDIUM, "security", _t("aws_elasticache_replication_group"),
                   ("at_rest_encryption_enabled",), turned_off, "Encryption at rest disabled",
                   "Cache data on disk and in backups will no longer be encrypted.",
                   "Keep at_rest_encryption_enabled = true."),
    AttributeCheck("TF013", Severity.MEDIUM, "security", _t("aws_elasticache_replication_group"),
                   ("transit_encryption_enabled",), turned_off, "Encryption in transit disabled",
                   "Clients will talk to the cache in plain text.", "Keep transit_encryption_enabled = true."),
    AttributeCheck("TF013", Severity.MEDIUM, "security", _t("aws_opensearch_domain", "aws_elasticsearch_domain"),
                   ("encrypt_at_rest", 0, "enabled"), turned_off, "Encryption at rest disabled",
                   "Index data will no longer be encrypted at rest.", "Keep encrypt_at_rest enabled."),
    AttributeCheck("TF013", Severity.MEDIUM, "security", _t("aws_kinesis_stream"), ("encryption_type",),
                   left("KMS"), "Stream encryption disabled", "Records will no longer be encrypted with KMS.",
                   "Keep encryption_type = \"KMS\"."),
    AttributeCheck("TF013", Severity.MEDIUM, "security", _t("azurerm_storage_account"),
                   ("https_traffic_only_enabled",), turned_off, "HTTPS-only access disabled",
                   "The storage account will accept unencrypted HTTP requests.",
                   "Keep https_traffic_only_enabled = true."),
    AttributeCheck("TF013", Severity.MEDIUM, "security", _t("azurerm_storage_account"),
                   ("enable_https_traffic_only",), turned_off, "HTTPS-only access disabled",
                   "The storage account will accept unencrypted HTTP requests.",
                   "Keep enable_https_traffic_only = true."),
    # ---- TF014: logging and redundancy reduced ----
    AttributeCheck("TF014", Severity.HIGH, "reliability", _t("aws_cloudtrail"), ("enable_logging",), turned_off,
                   "CloudTrail logging stopped",
                   "API activity will no longer be recorded, which leaves gaps in the audit trail.",
                   "Keep enable_logging = true."),
    AttributeCheck("TF014", Severity.MEDIUM, "reliability", _t("aws_cloudtrail"), ("is_multi_region_trail",),
                   turned_off, "CloudTrail no longer covers all regions",
                   "Activity in other regions will not be recorded.", "Keep is_multi_region_trail = true."),
    AttributeCheck("TF014", Severity.MEDIUM, "reliability", _t("aws_cloudtrail"),
                   ("enable_log_file_validation",), turned_off, "CloudTrail log file validation disabled",
                   "Tampering with delivered log files can no longer be detected.",
                   "Keep enable_log_file_validation = true."),
    AttributeCheck("TF014", Severity.MEDIUM, "reliability", _t("aws_db_instance"), ("multi_az",), turned_off,
                   "Multi-AZ disabled", "The database loses its standby; an AZ failure or maintenance means downtime.",
                   "Keep multi_az = true for production databases."),
    AttributeCheck("TF014", Severity.MEDIUM, "reliability", _t("aws_elasticache_replication_group"),
                   ("multi_az_enabled",), turned_off, "Multi-AZ disabled",
                   "The cache loses cross-AZ failover.", "Keep multi_az_enabled = true."),
    AttributeCheck("TF014", Severity.MEDIUM, "reliability", _t("aws_elasticache_replication_group"),
                   ("automatic_failover_enabled",), turned_off, "Automatic failover disabled",
                   "A primary failure will no longer promote a replica automatically.",
                   "Keep automatic_failover_enabled = true."),
    AttributeCheck("TF014", Severity.MEDIUM, "reliability", _t("google_sql_database_instance"),
                   ("settings", 0, "availability_type"), left("REGIONAL"), "High availability disabled",
                   "The instance moves from a regional (HA) to a zonal setup.",
                   "Keep availability_type = \"REGIONAL\" for production."),
)


def _versioning_enabled(ch: PlannedChange) -> bool:
    status = get_path(ch.before, ("versioning_configuration", 0, "status"))
    return isinstance(status, str) and status.lower() == "enabled"


DELETE_CHECKS: tuple[DeleteCheck, ...] = (
    DeleteCheck("TF002", Severity.HIGH, "data-loss", _t("aws_s3_bucket_versioning"),
                "Bucket versioning will be suspended",
                "Destroying aws_s3_bucket_versioning suspends versioning on the bucket; previous object versions "
                "are no longer kept for new writes.",
                "Keep the versioning resource, or move it with a moved block if you are refactoring.",
                when=_versioning_enabled),
    DeleteCheck("TF012", Severity.HIGH, "security", _PAB_TYPES, "S3 public access block removed",
                "Without the public access block, public ACLs or bucket policies can expose objects.",
                "Keep the public access block with all four settings true."),
    DeleteCheck("TF013", Severity.MEDIUM, "security",
                _t("aws_s3_bucket_server_side_encryption_configuration"),
                "Bucket encryption configuration removed",
                "New objects fall back to the default SSE-S3 encryption; any KMS key or bucket-key setting "
                "is dropped.",
                "Keep the encryption configuration."),
    DeleteCheck("TF014", Severity.HIGH, "reliability", _t("aws_cloudtrail"), "CloudTrail trail deleted",
                "API activity covered by this trail will no longer be recorded.",
                "Keep the trail, or make sure another trail covers the same accounts and regions first."),
    DeleteCheck("TF014", Severity.MEDIUM, "reliability", _t("aws_flow_log"), "VPC flow log deleted",
                "Network traffic for this VPC, subnet or interface will no longer be logged.",
                "Keep the flow log, or replace it with one that covers the same scope."),
    DeleteCheck("TF014", Severity.MEDIUM, "reliability", _t("aws_s3_bucket_logging"),
                "S3 access logging disabled", "Requests to the bucket will no longer be logged.",
                "Keep access logging for buckets that hold sensitive data."),
    DeleteCheck("TF014", Severity.MEDIUM, "reliability",
                _t("aws_config_configuration_recorder", "aws_guardduty_detector", "aws_securityhub_account"),
                "Security monitoring service disabled",
                "Configuration changes or threats in this account and region will no longer be detected.",
                "Keep the service enabled."),
)

DELETE_CHECK_TYPES: frozenset[str] = frozenset(t for c in DELETE_CHECKS for t in c.types)


def run_attribute_checks(ch: PlannedChange) -> list[Finding]:
    if ch.action not in ("update", "replace", "create") or ch.deposed:
        return []
    findings: list[Finding] = []
    for check in ATTRIBUTE_CHECKS:
        if check.types is not None and ch.type not in check.types:
            continue
        if ch.action == "create" and not check.on_create:
            continue
        if ch.unknown(check.path):
            continue
        after = ch.value("after", check.path)
        if after is MISSING:
            continue
        before = None if ch.action == "create" else ch.value("before", check.path)
        if not check.trigger(None if before is MISSING else before, after):
            continue
        findings.append(Finding(
            rule_id=check.rule_id, severity=check.severity, category=check.category, address=ch.address,
            title=check.title, detail=check.detail, evidence=[ch.transition(check.path)],
            remediation=check.remediation,
        ))
    return findings


def run_delete_checks(ch: PlannedChange) -> list[Finding]:
    if ch.action != "delete" or ch.deposed or ch.type not in DELETE_CHECK_TYPES:
        return []
    return [
        Finding(rule_id=c.rule_id, severity=c.severity, category=c.category, address=ch.address, title=c.title,
                detail=c.detail, evidence=[f"{ch.type} will be destroyed"], remediation=c.remediation)
        for c in DELETE_CHECKS
        if ch.type in c.types and c.when(ch)
    ]
