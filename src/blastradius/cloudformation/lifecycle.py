"""Remove and replace rules.

CFN001 data loss, CFN003 downtime, CFN004 everything else, CFN005 replacement that cannot succeed
because of a fixed custom name, CFN090 nested stack change set not included in the input.

CloudFormation replaces a resource by creating the new one first and deleting the old one during
cleanup. ``PolicyAction`` tells what happens to the old (or removed) resource: Delete, Retain or
Snapshot, as set by DeletionPolicy / UpdateReplacePolicy.
"""

from __future__ import annotations

from ..model import Finding, Severity
from ..terraform.values import MISSING, is_safe_to_print, truncate
from .catalog import DNS_RECORDS, INERT, NAME_PROPERTIES, NESTED_STACK, STATEFUL, TRAFFIC
from .changeset import StackChange, describe_value, is_secret_property, is_unknown
from .checks import DELETE_CHECK_TYPES

_RETAIN = ("Retain", "ReplaceAndRetain")
_SNAPSHOT = ("Snapshot", "ReplaceAndSnapshot")


def _recreation_lines(ch: StackChange) -> list[str]:
    evidence: list[str] = []
    for d in ch.recreating():
        values = ""
        if d.path:
            b, a = ch.value("before", d.path), ch.value("after", d.path)
            if b is not MISSING and a is not MISSING:
                # Any property can force a replacement; print values only for harmless identifiers.
                if all(is_unknown(v) or is_safe_to_print(d.path, v) for v in (b, a)) \
                        and not is_secret_property(d.path):
                    values = f": {describe_value(d.path, b)} → {describe_value(d.path, a)}"
                else:
                    values = " changed"
        via = ""
        if d.source == "ParameterReference" and d.causing_entity:
            via = f", via parameter {truncate(d.causing_entity, 60)}"
        elif d.source in ("ResourceReference", "ResourceAttribute") and d.causing_entity:
            via = f", via {truncate(d.causing_entity, 60)}"
        evaluation = ", only known at execution" if d.evaluation == "Dynamic" else ""
        evidence.append(f"{d.name}{values} (requires recreation: {d.recreation}{via}{evaluation})")
    return evidence


def _replace_evidence(ch: StackChange) -> list[str]:
    evidence = _recreation_lines(ch)
    if not evidence:
        evidence.append("change set does not say which property forces the replacement")
    evidence.append(f"replacement: {ch.replacement}")
    if ch.policy_action:
        evidence.append(f"policy action: {ch.policy_action}")
    if ch.physical_id:
        evidence.append(f"physical id: {truncate(ch.physical_id, 80)}")
    return evidence


def _remove_evidence(ch: StackChange) -> list[str]:
    evidence = [f"{ch.type} will be removed from the stack"]
    if ch.policy_action:
        evidence.append(f"policy action: {ch.policy_action}")
    if ch.physical_id:
        evidence.append(f"physical id: {truncate(ch.physical_id, 80)}")
    return evidence


def _forced_by(ch: StackChange) -> str:
    names = [d.name for d in ch.recreating()]
    return f" because {', '.join(names)} cannot be changed in place" if names else ""


def _will(ch: StackChange) -> str:
    return "may be" if ch.conditional else "will be"


def _conditional_note(ch: StackChange) -> str:
    if not ch.conditional:
        return ""
    return (" CloudFormation reports the replacement as Conditional: it depends on the new value or on a value "
            "only known while the change set executes. Check the property's update behavior in the resource "
            "reference.")


def data_loss(ch: StackChange) -> list[Finding]:
    """CFN001: a stateful resource is removed or replaced."""
    if ch.type not in STATEFUL or not (ch.is_remove or ch.is_replace):
        return []
    noun, note, base = STATEFUL[ch.type]
    retained, snapshot = ch.policy_action in _RETAIN, ch.policy_action in _SNAPSHOT
    severity = min(base, Severity.HIGH) if (retained or snapshot) else base

    if ch.is_replace:
        detail = (f"CloudFormation {_will(ch)} replace {ch.address}{_forced_by(ch)}. The new resource starts "
                  "empty; existing data is not copied over.")
        if retained:
            title = f"{noun} {_will(ch)} replaced; the old one is retained (orphaned)"
            detail += (" UpdateReplacePolicy Retain keeps the old resource and its data, but the stack and "
                       "everything that references it switch to the new, empty one. The old resource is no "
                       "longer managed by CloudFormation and keeps costing money.")
        elif snapshot:
            title = f"{noun} {_will(ch)} replaced; the old one is snapshotted, then deleted"
            detail += (" A final snapshot of the old resource is taken, so data can be restored, but the new "
                       "resource starts empty and writes made after the snapshot are lost.")
        else:
            title = f"{noun} {_will(ch)} replaced (data loss)"
            detail += " The old resource is deleted after the new one is created."
        remediation = ("Change the property in a way CloudFormation can update without replacement, or migrate "
                       "the data (snapshot and restore) in a planned change. Set UpdateReplacePolicy and "
                       "DeletionPolicy to Retain or Snapshot on stateful resources (CDK: "
                       "removalPolicy: RemovalPolicy.RETAIN or SNAPSHOT).")
        evidence = _replace_evidence(ch)
    else:
        if retained:
            title = f"{noun} will be removed from the stack and retained (orphaned)"
            detail = (f"DeletionPolicy Retain keeps {ch.address} and its data, but CloudFormation stops managing "
                      "it. It keeps costing money, and creating a resource with the same name later fails.")
        elif snapshot:
            title = f"{noun} will be deleted after a final snapshot"
            detail = (f"CloudFormation takes a final snapshot of {ch.address}, then deletes it. The data can be "
                      "restored from the snapshot, but not without downtime and a new endpoint.")
        else:
            title = f"{noun} will be deleted (data loss)"
            detail = f"CloudFormation will delete {ch.address} and the data stored in it."
        remediation = ("If the resource only moved or its logical ID changed (CDK construct renamed or moved), "
                       "keep the old logical ID (CDK: overrideLogicalId) or import the resource into its new "
                       "place. Set DeletionPolicy Retain or Snapshot and take a backup before deleting on purpose.")
        evidence = _remove_evidence(ch)
    detail += _conditional_note(ch)
    if note:
        detail += " " + note
    return [Finding(rule_id="CFN001", severity=severity, category="data-loss", address=ch.address,
                    title=title, detail=detail, evidence=evidence, remediation=remediation)]


def downtime(ch: StackChange) -> list[Finding]:
    """CFN003: traffic-bearing resources replaced, or DNS records / traffic resources removed."""
    dns = ch.type in DNS_RECORDS
    if not dns and ch.type not in TRAFFIC:
        return []
    if not (ch.is_remove or ch.is_replace):
        return []
    noun = "DNS record" if dns else TRAFFIC[ch.type]
    if ch.is_replace:
        if dns:
            detail = (f"{ch.address} is replaced, which deletes the old record. If the name changes, clients "
                      "resolving the old name fail once cached answers expire.")
        else:
            detail = (f"CloudFormation creates a new {noun.lower()} and deletes the old one{_forced_by(ch)}. "
                      "Its identifiers (IP address, DNS name, ARN, ID) change, so anything pinned to the old ones "
                      "breaks, and open connections drop when the old one is deleted.")
        return [Finding(rule_id="CFN003", severity=Severity.HIGH, category="downtime", address=ch.address,
                        title=f"{noun} {_will(ch)} replaced (traffic interruption)",
                        detail=detail + _conditional_note(ch), evidence=_replace_evidence(ch),
                        remediation="Avoid changing properties that require replacement, or add the new resource "
                                    "next to the old one, move traffic, then remove the old one in a later change.")]
    if dns:
        return [Finding(rule_id="CFN003", severity=Severity.HIGH, category="downtime", address=ch.address,
                        title="DNS record will be deleted (name stops resolving)",
                        detail="Clients resolving this name will fail once cached answers expire.",
                        evidence=_remove_evidence(ch),
                        remediation="Confirm nothing still uses the name. If only the logical ID changed, keep the "
                                    "old one (CDK: overrideLogicalId).")]
    return [Finding(rule_id="CFN003", severity=Severity.MEDIUM, category="downtime", address=ch.address,
                    title=f"{noun} will be deleted",
                    detail="Anything still sending traffic to it, or depending on its address, will fail.",
                    evidence=_remove_evidence(ch),
                    remediation="Confirm traffic has moved elsewhere first. If only the logical ID changed, keep the "
                                "old one (CDK: overrideLogicalId).")]


def generic(ch: StackChange) -> list[Finding]:
    """CFN004: replacement (MEDIUM) or removal (LOW) of anything not covered by a more specific rule."""
    if ch.type in INERT or ch.type in STATEFUL or ch.type in TRAFFIC or ch.type in DNS_RECORDS:
        return []
    if ch.is_replace:
        return [Finding(rule_id="CFN004", severity=Severity.MEDIUM, category="downtime", address=ch.address,
                        title=f"{ch.type} {_will(ch)} replaced",
                        detail=f"{ch.address} cannot be updated in place{_forced_by(ch)}. Its physical ID changes "
                               "and resources that reference it are updated or replaced too." + _conditional_note(ch),
                        evidence=_replace_evidence(ch),
                        remediation="Check that the replacement is intended and that nothing outside this stack "
                                    "refers to the old physical ID.")]
    if ch.is_remove and ch.type not in DELETE_CHECK_TYPES:
        return [Finding(rule_id="CFN004", severity=Severity.LOW, category="downtime", address=ch.address,
                        title=f"{ch.type} will be removed", detail=f"{ch.address} is removed from the stack.",
                        evidence=_remove_evidence(ch),
                        remediation="If the construct was renamed or moved (new logical ID), keep the old logical "
                                    "ID instead.")]
    return []


def fixed_name(ch: StackChange) -> list[Finding]:
    """CFN005: replacement of a resource whose custom name does not change; the update will fail."""
    prop = NAME_PROPERTIES.get(ch.type)
    if not prop or not ch.is_replace:
        return []
    before, after = ch.value("before", (prop,)), ch.value("after", (prop,))
    if not isinstance(after, str) or not after or is_unknown(after) or before != after:
        return []
    return [Finding(
        rule_id="CFN005", severity=Severity.HIGH, category="apply-failure", address=ch.address,
        title=f"Replacement {'may fail' if ch.conditional else 'will fail'}: {prop} is a fixed custom name",
        detail=("CloudFormation creates the replacement before deleting the old resource, and the new one needs "
                f"the same {prop}. The update fails with \"CloudFormation cannot update a stack when a custom-named "
                "resource requires replacing\" and the stack rolls back."),
        evidence=[f"{prop}: {describe_value((prop,), after)} (unchanged)", *_recreation_lines(ch)],
        remediation=f"Change {prop} together with the replacing property (or remove it and let CloudFormation "
                    "generate a name), or avoid the change that requires replacement.",
    )]


def nested_stacks(ch: StackChange, loaded: frozenset[str]) -> list[Finding]:
    """CFN090: a nested stack has its own change set that is not part of the input."""
    if ch.type != NESTED_STACK or not ch.nested_change_set or ch.nested_change_set in loaded:
        return []
    return [Finding(
        rule_id="CFN090", severity=Severity.INFO, category="reliability", address=ch.address,
        title="Nested stack changes are not included in this report",
        detail="The nested stack has its own change set. Resources changed inside it were not analyzed.",
        evidence=[f"nested change set: {truncate(ch.nested_change_set, 120)}"],
        remediation="Describe the nested change set with --include-property-values as well and pass all of them "
                    "in one file (a JSON array, or the responses written one after another).",
    )]

