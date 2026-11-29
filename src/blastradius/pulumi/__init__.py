"""Pulumi preview analyzer.

    from blastradius.pulumi import analyze, load_preview
    report = analyze(load_preview("preview.json"))  # pulumi preview --json > preview.json

Rules (all deterministic):

    PUL001  data-loss    stateful resource deleted or replaced (softened by protect / retainOnDelete)
    PUL002  data-loss    deletion protection, final snapshots, backups, versioning, protect or retainOnDelete off
    PUL003  downtime     traffic-bearing resource replaced, DNS record or entry point deleted
    PUL004  downtime     any other replacement (medium) or deletion (low), including unknown types
    PUL010  security     ingress newly opened to 0.0.0.0/0 or ::/0
    PUL011  security     IAM widened: wildcard actions, public principals, admin policies, primitive roles
    PUL012  security     public exposure: public databases, public S3 ACLs, public access block removed
    PUL013  security     encryption at rest or in transit disabled
    PUL014  reliability  audit logging stopped, flow logs deleted, Multi-AZ / HA reduced

Resource types are mapped to the Terraform catalogs through an explicit table (``catalog.py``).
PUL002 and PUL010 to PUL014 run the Terraform attribute rules on bridged providers (pulumi-aws,
pulumi-gcp, pulumi-azure), whose inputs follow the Terraform schema (``translate.py``).
"""

from __future__ import annotations

from collections.abc import Callable

from ..model import Finding, Report
from .lifecycle import data_loss, downtime, generic, safeguards_removed
from .preview import PulumiChange, load_preview, looks_like_preview, parse_preview, parse_preview_text
from .translate import terraform_findings

__all__ = ["RULES", "analyze", "load_preview", "looks_like_preview", "parse_preview", "parse_preview_text"]

Rule = Callable[[PulumiChange], list[Finding]]

RULES: tuple[Rule, ...] = (
    data_loss,           # PUL001
    safeguards_removed,  # PUL002 (protect, retainOnDelete)
    terraform_findings,  # PUL002, PUL010 to PUL014 (inputs of bridged providers)
    downtime,            # PUL003
    generic,             # PUL004
)


def analyze(doc: dict | list) -> Report:
    """Analyze ``pulumi preview --json`` output (or a list of engine events) and return a Report."""
    changes = parse_preview(doc)
    report = Report(source="pulumi", changes=[c.to_resource_change() for c in changes])
    for change in changes:
        for rule in RULES:
            report.findings.extend(rule(change))
    return report
