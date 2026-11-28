"""Optional .blastradius.yml: ignore rules, override severities, set the failure threshold.

    fail_on: high
    ignore:
      - TF010                      # rule everywhere
      - TF001:aws_s3_bucket.logs   # rule on one address (fnmatch globs allowed)
    severity:
      K8S020: low
"""

from __future__ import annotations

from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path

import yaml

from .model import Report, Severity

DEFAULT_FILE = ".blastradius.yml"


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
        raw = yaml.safe_load(p.read_text()) or {}
        if not isinstance(raw, dict):
            raise ValueError(f"{p}: expected a mapping at top level")
        fail_on = Severity.parse(raw["fail_on"]) if raw.get("fail_on") else None
        ignore = [str(x) for x in raw.get("ignore") or []]
        severity = {str(k): Severity.parse(str(v)) for k, v in (raw.get("severity") or {}).items()}
        return cls(fail_on=fail_on, ignore=ignore, severity=severity)

    def _ignored(self, rule_id: str, address: str, stack: str = "") -> bool:
        # With several stacks the address is "<stack>: <address>"; a glob may match either form.
        bare = address[len(stack) + 2:] if stack and address.startswith(f"{stack}: ") else address
        for entry in self.ignore:
            rule, _, pattern = entry.partition(":")
            if rule != rule_id:
                continue
            if not pattern or fnmatch(address, pattern) or fnmatch(bare, pattern):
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
