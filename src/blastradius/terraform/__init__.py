"""Terraform plan analyzer.

    from blastradius.terraform import analyze
    report = analyze(json.load(open("plan.json")))  # terraform show -json plan.out

Rules (all deterministic):

    TF001  data-loss    stateful resource destroyed or replaced
    TF002  data-loss    deletion protection, final snapshots, backups or versioning turned off
    TF003  downtime     traffic-bearing resource replaced, DNS record or entry point deleted
    TF004  downtime     any other replacement (medium) or deletion (low)
    TF010  security     ingress newly opened to 0.0.0.0/0 or ::/0
    TF011  security     IAM widened: wildcard actions, public principals, admin policies, primitive roles
    TF012  security     public exposure: public databases, public S3 ACLs, public access block removed
    TF013  security     encryption at rest or in transit disabled
    TF014  reliability  audit logging stopped, flow logs deleted, Multi-AZ / HA reduced
"""

from __future__ import annotations

from collections.abc import Callable

from ..model import Finding, Report
from .checks import run_attribute_checks, run_delete_checks
from .exposure import public_exposure
from .iam import iam_widening
from .lifecycle import data_loss, downtime, generic
from .network import world_ingress
from .plan import PlannedChange, parse_plan

__all__ = ["RULES", "analyze", "parse_plan"]

Rule = Callable[[PlannedChange], list[Finding]]

RULES: tuple[Rule, ...] = (
    data_loss,             # TF001
    run_attribute_checks,  # TF002, TF012, TF013, TF014 (attribute changes)
    run_delete_checks,     # TF002, TF012, TF013, TF014 (control resources deleted)
    downtime,              # TF003
    generic,               # TF004
    world_ingress,         # TF010
    iam_widening,          # TF011
    public_exposure,       # TF012
)


def analyze(plan: dict) -> Report:
    """Analyze a parsed ``terraform show -json`` plan and return a Report."""
    changes = parse_plan(plan)
    report = Report(source="terraform", changes=[c.to_resource_change() for c in changes])
    for change in changes:
        for rule in RULES:
            report.findings.extend(rule(change))
    return report
