"""Optional .blastradius.yml: ignore rules, override severities, set the failure threshold.

    fail_on: high
    ignore:
      - TF010                      # rule everywhere
      - TF001:aws_s3_bucket.logs   # rule on one address; * and ? are wildcards, [ ] are literal
      - TF001:aws_db_instance.a[*] # every instance of a count/for_each resource
    severity:
      K8S020: low
    protect:                       # sacred resources: BR001 when one is deleted or replaced
      - address: "module.prod.aws_db_instance.*"
        reason: "Orders database; restore takes 4h"
    deny:                          # changes that must not happen here: BR002
      - type: "aws_iam_*"
        actions: [create, update]
        reason: "IAM changes go through the platform team"

See docs/policy.md for protect and deny.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .model import Finding, Report, ResourceChange, Severity

DEFAULT_FILE = ".blastradius.yml"


def address_matches(pattern: str, address: str) -> bool:
    """Exact match, or a glob where only * and ? are wildcards.

    Terraform addresses contain [0] and ["key"], so square brackets are literal (unlike fnmatch).
    """
    if pattern == address:
        return True
    regex = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.fullmatch(regex, address, flags=re.DOTALL) is not None


POLICY_ACTIONS = ("create", "update", "delete", "replace")
_POLICY_KEYS = ("address", "type", "actions", "severity", "reason")


def _bare_address(address: str, stack: str) -> str:
    # With several stacks the address is "<stack>: <address>"; a pattern may match either form.
    return address[len(stack) + 2:] if stack and address.startswith(f"{stack}: ") else address


@dataclass
class PolicyRule:
    """One entry of `protect` (rule BR001) or `deny` (rule BR002)."""

    address: str = ""
    type: str = ""
    actions: tuple[str, ...] = POLICY_ACTIONS
    severity: Severity = Severity.CRITICAL
    reason: str = ""

    def matches(self, change: ResourceChange) -> bool:
        if change.action not in self.actions:
            return False
        if self.type and not address_matches(self.type, change.type):
            return False
        if self.address:
            bare = _bare_address(change.address, change.stack)
            return address_matches(self.address, change.address) or address_matches(self.address, bare)
        return True


def _parse_policy(raw: Any, key: str, name: str, default_actions: tuple[str, ...],
                  default_severity: Severity) -> list[PolicyRule]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError(f"{name}: {key} must be a list of entries with address and/or type")
    rules = []
    for i, entry in enumerate(raw):
        where = f"{name}: {key}[{i}]"
        if not isinstance(entry, dict):
            raise ValueError(f"{where}: expected a mapping with address and/or type")
        unknown = sorted(str(k) for k in entry if k not in _POLICY_KEYS)
        if unknown:
            raise ValueError(f"{where}: unknown key {unknown[0]!r} (allowed: {', '.join(_POLICY_KEYS)})")
        for k in ("address", "type", "reason", "severity"):
            if entry.get(k) is not None and not isinstance(entry[k], str):
                raise ValueError(f"{where}: {k} must be a string, not {entry[k]!r}")
        address = (entry.get("address") or "").strip()
        rtype = (entry.get("type") or "").strip()
        if not address and not rtype:
            raise ValueError(f"{where}: needs address and/or type, otherwise it would match every resource")
        actions = entry.get("actions")
        if actions is None:
            actions = default_actions
        elif not isinstance(actions, list) or not actions or not all(isinstance(a, str) for a in actions):
            raise ValueError(f"{where}: actions must be a non-empty list such as [delete, replace]")
        bad = [a for a in actions if a not in POLICY_ACTIONS]
        if bad:
            raise ValueError(f"{where}: unknown action {bad[0]!r} (choose from {', '.join(POLICY_ACTIONS)})")
        try:
            severity = Severity.parse(entry["severity"]) if entry.get("severity") else default_severity
        except ValueError as exc:
            raise ValueError(f"{where}: {exc}") from None
        rules.append(PolicyRule(address=address, type=rtype, actions=tuple(actions), severity=severity,
                                reason=(entry.get("reason") or "").strip()))
    return rules


def _describe(rule: PolicyRule) -> str:
    return " and ".join(p for p in (f"address {rule.address}" if rule.address else "",
                                    f"type {rule.type}" if rule.type else "") if p)


@dataclass
class Config:
    fail_on: Severity | None = None
    ignore: list[str] = field(default_factory=list)
    severity: dict[str, Severity] = field(default_factory=dict)
    protect: list[PolicyRule] = field(default_factory=list)
    deny: list[PolicyRule] = field(default_factory=list)

    @classmethod
    def load(cls, path: str | None) -> Config:
        p = Path(path) if path else Path(DEFAULT_FILE)
        if not p.exists():
            if path:
                raise FileNotFoundError(f"config file not found: {path}")
            return cls()
        try:
            raw = yaml.safe_load(p.read_text())
        except yaml.YAMLError as exc:
            mark = getattr(exc, "problem_mark", None)
            where = f" (line {mark.line + 1})" if mark is not None else ""
            raise ValueError(f"{p}: invalid YAML{where}") from None
        return cls.from_dict(raw or {}, str(p))

    @classmethod
    def from_dict(cls, raw: Any, name: str = DEFAULT_FILE) -> Config:
        if not isinstance(raw, dict):
            raise ValueError(f"{name}: expected a mapping at top level")
        fail_on = raw.get("fail_on")
        if fail_on is not None and not isinstance(fail_on, str):
            raise ValueError(f"{name}: fail_on must be a severity name such as high, not {fail_on!r}")
        ignore = raw.get("ignore")
        if ignore is None:
            ignore = []
        if not isinstance(ignore, list) or not all(isinstance(x, str) for x in ignore):
            raise ValueError(f"{name}: ignore must be a list of strings such as [TF010, \"TF001:aws_s3_bucket.logs\"]")
        severity = raw.get("severity")
        if severity is None:
            severity = {}
        if not isinstance(severity, dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in severity.items()):
            raise ValueError(f"{name}: severity must map rule ids to severity names, e.g. {{K8S020: low}}")
        unknown = sorted(str(k) for k in raw if k not in ("fail_on", "ignore", "severity", "protect", "deny"))
        if unknown:
            raise ValueError(f"{name}: unknown key {unknown[0]!r} (allowed: fail_on, ignore, severity, protect, deny)")
        protect = _parse_policy(raw.get("protect"), "protect", name, ("delete", "replace"), Severity.CRITICAL)
        deny = _parse_policy(raw.get("deny"), "deny", name, POLICY_ACTIONS, Severity.HIGH)
        try:
            return cls(
                fail_on=Severity.parse(fail_on) if fail_on else None,
                ignore=list(ignore),
                severity={k: Severity.parse(v) for k, v in severity.items()},
                protect=protect,
                deny=deny,
            )
        except ValueError as exc:
            raise ValueError(f"{name}: {exc}") from None

    def _ignored(self, rule_id: str, address: str, stack: str = "") -> bool:
        bare = _bare_address(address, stack)
        for entry in self.ignore:
            rule, _, pattern = entry.partition(":")
            if rule != rule_id:
                continue
            if not pattern or address_matches(pattern, address) or address_matches(pattern, bare):
                return True
        return False

    def policy_findings(self, changes: list[ResourceChange]) -> list[Finding]:
        """BR001 for protected resources, BR002 for denied changes: one finding per change and rule."""
        findings = []
        for rule_id, rules in (("BR001", self.protect), ("BR002", self.deny)):
            for change in changes:
                hits = [r for r in rules if r.matches(change)]
                if not hits:
                    continue
                hit = max(hits, key=lambda r: r.severity)  # first entry wins a tie
                protected = rule_id == "BR001"
                category = "data-loss" if protected and change.action in ("delete", "replace") else (
                    "reliability" if protected else "security")
                verb = {"replace": "replaced", "delete": "deleted", "create": "created", "update": "changed"}[change.action]
                title = (f"Protected resource will be {verb}" if protected
                         else f"Change not allowed by policy: resource will be {verb}")
                detail = f"Matches {'protect' if protected else 'deny'} policy ({_describe(hit)}, action {change.action})."
                if hit.reason:
                    detail += f" Reason: {hit.reason}"
                findings.append(Finding(
                    rule_id=rule_id, severity=hit.severity, category=category, address=change.address,
                    title=title, detail=detail, evidence=list(change.reasons),
                    remediation=("Confirm with the owner before applying; keep the resource or plan a restore path."
                                 if protected else
                                 "Get sign-off from the team named in the policy, or change the policy on the base branch."),
                    stack=change.stack))
        return findings

    def apply(self, report: Report) -> Report:
        report.findings = [*report.findings, *self.policy_findings(report.changes)]
        kept = []
        for f in report.findings:
            if self._ignored(f.rule_id, f.address, f.stack):
                continue
            if f.rule_id in self.severity:
                f.severity = self.severity[f.rule_id]
            kept.append(f)
        report.findings = kept
        return report
