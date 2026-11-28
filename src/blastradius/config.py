"""Optional .blastradius.yml: ignore rules, override severities, set the failure threshold.

    fail_on: high
    ignore:
      - TF010                      # rule everywhere
      - TF001:aws_s3_bucket.logs   # rule on one address; * and ? are wildcards, [ ] are literal
      - TF001:aws_db_instance.a[*] # every instance of a count/for_each resource
    severity:
      K8S020: low
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .model import Report, Severity

DEFAULT_FILE = ".blastradius.yml"


def address_matches(pattern: str, address: str) -> bool:
    """Exact match, or a glob where only * and ? are wildcards.

    Terraform addresses contain [0] and ["key"], so square brackets are literal (unlike fnmatch).
    """
    if pattern == address:
        return True
    regex = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.fullmatch(regex, address, flags=re.DOTALL) is not None


@dataclass
class Config:
    fail_on: Severity | None = None
    ignore: list[str] = field(default_factory=list)
    severity: dict[str, Severity] = field(default_factory=dict)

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
        try:
            return cls(
                fail_on=Severity.parse(fail_on) if fail_on else None,
                ignore=list(ignore),
                severity={k: Severity.parse(v) for k, v in severity.items()},
            )
        except ValueError as exc:
            raise ValueError(f"{name}: {exc}") from None

    def _ignored(self, rule_id: str, address: str, stack: str = "") -> bool:
        # With several stacks the address is "<stack>: <address>"; a pattern may match either form.
        bare = address[len(stack) + 2:] if stack and address.startswith(f"{stack}: ") else address
        for entry in self.ignore:
            rule, _, pattern = entry.partition(":")
            if rule != rule_id:
                continue
            if not pattern or address_matches(pattern, address) or address_matches(pattern, bare):
                return True
        return False

    def apply(self, report: Report) -> Report:
        kept = []
        for f in report.findings:
            if self._ignored(f.rule_id, f.address, f.stack):
                continue
            if f.rule_id in self.severity:
                f.severity = self.severity[f.rule_id]
            kept.append(f)
        report.findings = kept
        return report
