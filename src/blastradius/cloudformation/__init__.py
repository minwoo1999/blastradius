"""CloudFormation / AWS CDK change set analyzer.

    from blastradius.cloudformation import analyze, load_changeset
    report = analyze(load_changeset("changeset.json"))
    # aws cloudformation describe-change-set --stack-name S --change-set-name C --include-property-values

Rules (all deterministic):

    CFN001  data-loss      stateful resource removed or replaced (softened by Retain / Snapshot policies)
    CFN002  data-loss      deletion protection, backups, PITR, versioning or DeletionPolicy weakened
    CFN003  downtime       traffic-bearing resource replaced, DNS record or entry point removed
    CFN004  downtime       any other replacement (medium) or removal (low)
    CFN005  apply-failure  replacement of a resource with a fixed custom name (the update fails)
    CFN010  security       ingress newly opened to 0.0.0.0/0 or ::/0
    CFN011  security       IAM widened: wildcard actions, public principals, admin managed policies
    CFN012  security       public exposure: public databases, public S3 ACLs, public access block, open URLs
    CFN013  security       encryption at rest or in transit disabled
    CFN014  reliability    audit logging stopped, trail or flow log removed, Multi-AZ / failover reduced
    CFN090  reliability    (info) nested stack change set not included in the input

Rules that compare property values need ``--include-property-values``; without it they stay silent
and only the replacement and removal rules run.
"""

from __future__ import annotations

from collections.abc import Callable

from ..model import Finding, Report
from .changeset import StackChange, load_changeset, loaded_change_set_ids, merge_changesets, parse_changeset
from .checks import deletion_policy, public_access_block, run_property_checks, run_remove_checks
from .iam import iam_widening
from .lifecycle import data_loss, downtime, fixed_name, generic, nested_stacks
from .network import world_ingress

__all__ = ["RULES", "analyze", "load_changeset", "merge_changesets", "parse_changeset"]

Rule = Callable[[StackChange], list[Finding]]

RULES: tuple[Rule, ...] = (
    data_loss,            # CFN001
    deletion_policy,      # CFN002 (DeletionPolicy attribute)
    run_property_checks,  # CFN002, CFN012, CFN013, CFN014 (property changes)
    run_remove_checks,    # CFN014 (control resources removed)
    downtime,             # CFN003
    generic,              # CFN004
    fixed_name,           # CFN005
    world_ingress,        # CFN010
    iam_widening,         # CFN011
    public_access_block,  # CFN012
)


def analyze(doc: dict | list) -> Report:
    """Analyze describe-change-set output (one response, or a list of pages / nested change sets)."""
    merged = merge_changesets(doc)
    changes = parse_changeset(merged)
    loaded = frozenset(loaded_change_set_ids(merged))
    report = Report(source="cloudformation", changes=[c.to_resource_change() for c in changes])
    for change in changes:
        for rule in RULES:
            report.findings.extend(rule(change))
        report.findings.extend(nested_stacks(change, loaded))
    return report
