"""Delete and replace rules.

PUL001 data loss, PUL002 protect / retainOnDelete removed from a stateful resource, PUL003 downtime,
PUL004 everything else (including types blastradius does not know).

Pulumi replaces a resource by creating the new one first and deleting the old one afterwards, unless
the resource sets ``deleteBeforeReplace``. ``retainOnDelete`` keeps the cloud resource when Pulumi
deletes it (like CloudFormation's DeletionPolicy Retain); ``protect`` makes ``pulumi up`` refuse to
delete or replace it at all.
"""

from __future__ import annotations

from ..model import Finding, Severity
from ..terraform.catalog import INERT, STATEFUL, STATEFUL_SEVERITY, TRAFFIC, is_dns_record
from ..terraform.checks import DELETE_CHECK_TYPES
from .preview import PulumiChange, render_path
from .translate import pulumi_text

_PROTECT_NOTE = (" The resource is protected (protect: true), so pulumi up stops with an error instead; the data "
                 "is safe until someone removes protect.")
_RETAIN_FIX = ("Set protect: true and retainOnDelete: true on resources that hold data, so a replacement or "
               "deletion stops the update or leaves the data in place.")
_ALIAS_FIX = ("If the resource was renamed or moved under another parent, add an alias (aliases resource option) "
              "so Pulumi keeps it instead of deleting it.")


def _order(ch: PulumiChange) -> str:
    if ch.delete_first is True:
        return "order: delete old, then create new (deleteBeforeReplace)"
    if ch.delete_first is False:
        return "order: create new, then delete old"
    return ("order: not shown in this preview; Pulumi creates the new resource first unless deleteBeforeReplace "
            "is set (pulumi preview --show-replacement-steps shows it)")


def _replace_evidence(ch: PulumiChange) -> list[str]:
    evidence = [ch.replace_line(p) for p in ch.replace_paths]
    if not evidence:
        evidence.append("preview does not say which input forces the replacement")
    evidence.append(_order(ch))
    evidence += _flags(ch)
    return evidence


def _delete_evidence(ch: PulumiChange) -> list[str]:
    return [f"{ch.type} will be deleted", *_flags(ch)]


def _flags(ch: PulumiChange) -> list[str]:
    out = []
    if ch.protected:
        out.append("protect: true")
    if ch.retained:
        out.append("retainOnDelete: true")
    return out


def _forced_by(ch: PulumiChange) -> str:
    names = [render_path(p) for p in ch.replace_paths]
    return f" because {', '.join(names)} cannot be changed in place" if names else ""


def _softened(ch: PulumiChange, severity: Severity) -> Severity:
    return min(severity, Severity.HIGH) if (ch.protected or ch.retained) else severity


def data_loss(ch: PulumiChange) -> list[Finding]:
    """PUL001: a stateful resource is deleted or replaced."""
    if ch.tf_type not in STATEFUL or ch.action not in ("delete", "replace"):
        return []
    noun, note = STATEFUL[ch.tf_type]
    severity = _softened(ch, STATEFUL_SEVERITY.get(ch.tf_type, Severity.CRITICAL))
    if ch.action == "replace":
        detail = (f"Pulumi will replace {ch.address}{_forced_by(ch)}. The new resource starts empty; existing data "
                  "is not copied over.")
        if ch.protected:
            title = f"{noun} would be replaced, but it is protected (update will fail)"
            detail += _PROTECT_NOTE
        elif ch.retained:
            title = f"{noun} will be replaced; the old one is retained (orphaned)"
            detail += (" retainOnDelete keeps the old resource and its data, but the stack and everything that "
                       "references it switch to the new, empty one. The old resource is no longer managed by Pulumi "
                       "and keeps costing money.")
        else:
            title = f"{noun} will be replaced (data loss)"
            detail += (" The old resource is deleted first (deleteBeforeReplace)." if ch.delete_first else
                       " Creating the new resource first only changes the order; the old one is still deleted.")
        remediation = ("Change the input in a way the provider can update in place, or migrate the data (snapshot and "
                       "restore) in a planned change. " + _RETAIN_FIX)
        evidence = _replace_evidence(ch)
    else:
        if ch.protected:
            title = f"{noun} would be deleted, but it is protected (update will fail)"
            detail = f"Pulumi would delete {ch.address} and the data stored in it." + _PROTECT_NOTE
        elif ch.retained:
            title = f"{noun} will be removed from the stack and retained (orphaned)"
            detail = (f"retainOnDelete keeps {ch.address} and its data, but Pulumi stops managing it. It keeps "
                      "costing money, and creating a resource with the same name later may fail.")
        else:
            title = f"{noun} will be deleted (data loss)"
            detail = f"Pulumi will delete {ch.address} and the data stored in it."
        remediation = (_ALIAS_FIX + " To stop managing it without deleting it, set retainOnDelete: true first or "
                       "run pulumi state delete. Take a backup before deleting on purpose.")
        evidence = _delete_evidence(ch)
    if note:
        detail += " " + pulumi_text(note, ch)
    return [Finding(rule_id="PUL001", severity=severity, category="data-loss", address=ch.address,
                    title=title, detail=detail, evidence=evidence, remediation=remediation)]


def safeguards_removed(ch: PulumiChange) -> list[Finding]:
    """PUL002: protect or retainOnDelete turned off on a resource that holds data."""
    if ch.tf_type not in STATEFUL or ch.old is None or ch.new is None:
        return []
    evidence = []
    if ch.old.protect and not ch.new.protect:
        evidence.append("protect: true → false")
    if ch.old.retain_on_delete and not ch.new.retain_on_delete:
        evidence.append("retainOnDelete: true → false")
    if not evidence:
        return []
    return [Finding(rule_id="PUL002", severity=Severity.HIGH, category="data-loss", address=ch.address,
                    title="Resource option no longer protects the data",
                    detail="A later deletion or replacement of this resource will now delete it and its data "
                           "without stopping the update.",
                    evidence=evidence, remediation="Keep protect and retainOnDelete on resources that hold data.")]


def downtime(ch: PulumiChange) -> list[Finding]:
    """PUL003: traffic-bearing resources replaced, or DNS records / traffic resources deleted."""
    if ch.action not in ("delete", "replace") or not ch.tf_type:
        return []
    dns = is_dns_record(ch.tf_type)
    if not dns and ch.tf_type not in TRAFFIC:
        return []
    noun = "DNS record" if dns else TRAFFIC[ch.tf_type]
    if ch.action == "replace":
        if ch.delete_first:
            severity = Severity.HIGH
            detail = (f"{ch.address} is deleted before its replacement exists (deleteBeforeReplace){_forced_by(ch)}. "
                      "Requests fail until the new resource is ready, and its identifiers (IP, DNS name, ID) change.")
            remediation = ("Avoid changing inputs that force replacement, or drop deleteBeforeReplace so the new "
                           "resource exists first, and plan a cut-over window.")
        else:
            severity = Severity.MEDIUM
            detail = (f"Pulumi creates a new {noun.lower()} and then deletes the old one{_forced_by(ch)}. Identifiers "
                      "such as IP addresses, DNS names or IDs change, and anything pinned to the old ones breaks.")
            remediation = "Update anything that refers to the old address, IP or DNS name, and plan a cut-over window."
        return [Finding(rule_id="PUL003", severity=_softened(ch, severity), category="downtime", address=ch.address,
                        title=f"{noun} will be replaced (traffic interruption)", detail=detail,
                        evidence=_replace_evidence(ch), remediation=remediation)]
    if dns:
        return [Finding(rule_id="PUL003", severity=_softened(ch, Severity.HIGH), category="downtime",
                        address=ch.address, title="DNS record will be deleted (name stops resolving)",
                        detail="Clients resolving this name will fail once cached answers expire.",
                        evidence=_delete_evidence(ch),
                        remediation="Confirm nothing still uses the name. " + _ALIAS_FIX)]
    return [Finding(rule_id="PUL003", severity=Severity.MEDIUM, category="downtime", address=ch.address,
                    title=f"{noun} will be deleted",
                    detail="Anything still sending traffic to it, or depending on its address, will fail.",
                    evidence=_delete_evidence(ch),
                    remediation="Confirm traffic has moved elsewhere first. " + _ALIAS_FIX)]


def generic(ch: PulumiChange) -> list[Finding]:
    """PUL004: replace (MEDIUM) or delete (LOW) of anything not covered by a more specific rule."""
    if ch.action not in ("delete", "replace") or ch.inert or ch.tf_type in INERT:
        return []
    if ch.tf_type and (ch.tf_type in STATEFUL or ch.tf_type in TRAFFIC or is_dns_record(ch.tf_type)):
        return []
    if ch.action == "replace":
        return [Finding(rule_id="PUL004", severity=Severity.MEDIUM, category="downtime", address=ch.address,
                        title=f"{ch.type} will be replaced",
                        detail=f"{ch.address} cannot be updated in place{_forced_by(ch)}. Its ID changes and "
                               "resources that depend on it may be updated or replaced too.",
                        evidence=_replace_evidence(ch),
                        remediation="Check that the replacement is intended and that nothing outside this stack "
                                    "refers to the old ID.")]
    if ch.bridged and ch.tf_type in DELETE_CHECK_TYPES:
        return []
    return [Finding(rule_id="PUL004", severity=Severity.LOW, category="downtime", address=ch.address,
                    title=f"{ch.type} will be deleted", detail=f"{ch.address} is removed from the stack.",
                    evidence=_delete_evidence(ch), remediation=_ALIAS_FIX)]
