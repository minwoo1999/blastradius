"""Destroy and replace rules: TF001 data loss, TF003 downtime, TF004 everything else."""

from __future__ import annotations

from ..model import Finding, Severity
from .catalog import INERT, STATEFUL, STATEFUL_SEVERITY, TRAFFIC, is_dns_record
from .checks import DELETE_CHECK_TYPES
from .plan import ACTION_REASONS, PlannedChange
from .values import render_path


def _replace_evidence(ch: PlannedChange) -> list[str]:
    evidence = [ch.replace_line(p) for p in ch.replace_paths]
    reason = ACTION_REASONS.get(ch.action_reason or "")
    if reason and not (ch.action_reason == "replace_because_cannot_update" and evidence):
        evidence.append(f"reason: {reason}")
    if not evidence:
        evidence.append("plan does not say which attribute forces the replacement")
    evidence.append("order: create new, then destroy old (create_before_destroy)" if ch.create_before_destroy
                    else "order: destroy old, then create new")
    return evidence


def _delete_evidence(ch: PlannedChange) -> list[str]:
    reason = ACTION_REASONS.get(ch.action_reason or "")
    return [f"reason: {reason}"] if reason else [f"{ch.type} will be destroyed"]


def _forced_by(ch: PlannedChange) -> str:
    names = [render_path(p) for p in ch.replace_paths]
    return f" because {', '.join(names)} cannot be changed in place" if names else ""


def data_loss(ch: PlannedChange) -> list[Finding]:
    """TF001: a stateful resource is destroyed or replaced."""
    if ch.type not in STATEFUL or ch.action not in ("delete", "replace"):
        return []
    noun, note = STATEFUL[ch.type]
    severity = STATEFUL_SEVERITY.get(ch.type, Severity.CRITICAL)
    if ch.deposed:
        if ch.action != "delete":
            return []
        return [Finding(
            rule_id="TF001", severity=min(severity, Severity.HIGH), category="data-loss", address=ch.address,
            title=f"Old copy of a {noun.lower()} will be destroyed (data loss)",
            detail=("This is the old copy left by a failed create_before_destroy replacement. It may still hold "
                    "data that was never copied to the new object; destroying it deletes that data."),
            evidence=[f"deposed object {ch.deposed} will be destroyed"],
            remediation=("Check whether the old copy still holds data the new one lacks, and back it up or "
                         "migrate it before applying."))]
    if ch.action == "replace":
        title = f"{noun} will be destroyed and recreated (data loss)"
        detail = (f"Terraform will replace {ch.address}{_forced_by(ch)}. The new resource starts empty; "
                  "existing data is not copied over.")
        if ch.create_before_destroy:
            detail += (" create_before_destroy only changes the order: the old resource and its data are "
                       "still destroyed, and fixed names or identifiers may collide during the apply.")
        evidence = _replace_evidence(ch)
        remediation = ("Change the attribute in a way the provider can update in place, or migrate the data "
                       "(snapshot and restore) in a planned change. Add lifecycle { prevent_destroy = true } "
                       "to stop accidental replacements.")
    else:
        title = f"{noun} will be destroyed (data loss)"
        detail = f"Terraform will destroy {ch.address} and the data stored in it."
        evidence = _delete_evidence(ch)
        remediation = ("If the resource only moved, add a moved block. To stop managing it without deleting it, "
                       "use a removed block with destroy = false. Take a backup before deleting on purpose.")
    if note:
        detail += " " + note
    return [Finding(rule_id="TF001", severity=severity, category="data-loss", address=ch.address,
                    title=title, detail=detail, evidence=evidence, remediation=remediation)]


def downtime(ch: PlannedChange) -> list[Finding]:
    """TF003: traffic-bearing resources replaced, or DNS records / traffic resources deleted."""
    if ch.deposed or ch.action not in ("delete", "replace"):
        return []
    dns = is_dns_record(ch.type)
    if not dns and ch.type not in TRAFFIC:
        return []
    noun = "DNS record" if dns else TRAFFIC[ch.type]

    if ch.action == "replace":
        if ch.create_before_destroy:
            severity = Severity.MEDIUM
            detail = (f"{ch.address} is replaced with create_before_destroy, so the new one exists before the old "
                      "one goes away, but identifiers such as IP addresses, DNS names or ARNs change and anything "
                      "pinned to the old ones breaks.")
        else:
            severity = Severity.HIGH
            detail = (f"{ch.address} is destroyed before its replacement exists{_forced_by(ch)}. Requests fail "
                      "until the new resource is ready, and its identifiers (IP, DNS name, ARN) change.")
        return [Finding(rule_id="TF003", severity=severity, category="downtime", address=ch.address,
                        title=f"{noun} will be replaced (traffic interruption)", detail=detail,
                        evidence=_replace_evidence(ch),
                        remediation=("Update anything that refers to the old address, IP or DNS name, and plan "
                                     "a cut-over window." if ch.create_before_destroy else
                                     "Avoid changing attributes that force replacement, or set "
                                     "lifecycle { create_before_destroy = true } and plan a cut-over window."))]

    if dns:
        return [Finding(rule_id="TF003", severity=Severity.HIGH, category="downtime", address=ch.address,
                        title="DNS record will be deleted (name stops resolving)",
                        detail="Clients resolving this name will fail once cached answers expire.",
                        evidence=_delete_evidence(ch),
                        remediation="Confirm nothing still uses the name. If the record only moved, add a "
                                    "moved block.")]
    return [Finding(rule_id="TF003", severity=Severity.MEDIUM, category="downtime", address=ch.address,
                    title=f"{noun} will be deleted",
                    detail="Anything still sending traffic to it, or depending on its address, will fail.",
                    evidence=_delete_evidence(ch),
                    remediation="Confirm traffic has moved elsewhere first. If it only moved, add a moved block.")]


def generic(ch: PlannedChange) -> list[Finding]:
    """TF004: replace (MEDIUM) or delete (LOW) of anything not covered by a more specific rule."""
    if ch.deposed or ch.action not in ("delete", "replace") or ch.type in INERT:
        return []
    if ch.type in STATEFUL or ch.type in TRAFFIC or is_dns_record(ch.type):
        return []
    if ch.action == "replace":
        return [Finding(rule_id="TF004", severity=Severity.MEDIUM, category="downtime", address=ch.address,
                        title=f"{ch.type} will be destroyed and recreated",
                        detail=f"{ch.address} cannot be updated in place{_forced_by(ch)}. Its ID changes and "
                               "dependent resources may be updated or replaced too.",
                        evidence=_replace_evidence(ch),
                        remediation="Check that the replacement is intended and that nothing outside Terraform "
                                    "refers to the old ID.")]
    if ch.type in DELETE_CHECK_TYPES:
        return []
    return [Finding(rule_id="TF004", severity=Severity.LOW, category="downtime", address=ch.address,
                    title=f"{ch.type} will be destroyed", detail=f"{ch.address} is removed.",
                    evidence=_delete_evidence(ch),
                    remediation="If the resource was renamed or moved into a module, add a moved block instead.")]
