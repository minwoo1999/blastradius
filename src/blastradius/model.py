"""Shared data model. Analyzers produce a Report; renderers and the CLI consume it."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            choices = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity {value!r} (choose from {choices})") from exc


# Categories are fixed so reports stay comparable across sources.
CATEGORIES = (
    "data-loss",      # state or stored data can be destroyed
    "downtime",       # traffic interruption, recreate, endpoint change
    "apply-failure",  # the change will be rejected at apply time
    "security",       # access is widened or a control is removed
    "reliability",    # safety nets removed (probes, limits, PDB, backups)
    "cost",           # notable spend increase
)


@dataclass
class ResourceChange:
    address: str          # terraform address, or "<kind>/<namespace>/<name>" for kubernetes
    type: str             # aws_db_instance, Deployment, ...
    action: str           # create | update | delete | replace | no-op | read
    reasons: list[str] = field(default_factory=list)  # e.g. attribute paths that force replacement


@dataclass
class Finding:
    rule_id: str          # stable id, e.g. TF001, K8S003
    severity: Severity
    category: str         # one of CATEGORIES
    address: str          # resource the finding is about
    title: str            # one line, what will happen
    detail: str = ""      # why, in plain words
    evidence: list[str] = field(default_factory=list)  # exact attribute paths / values that triggered it
    remediation: str = "" # what to do instead

    def __post_init__(self) -> None:
        if self.category not in CATEGORIES:
            raise ValueError(f"unknown category {self.category!r}")


@dataclass
class Report:
    source: str  # "terraform" | "kubernetes"
    changes: list[ResourceChange] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    explanation: str = ""  # optional LLM summary of the findings; never used for gating

    @property
    def max_severity(self) -> Severity | None:
        return max((f.severity for f in self.findings), default=None)

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (-f.severity, f.category, f.address, f.rule_id))

    def action_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for c in self.changes:
            counts[c.action] = counts.get(c.action, 0) + 1
        return counts

    def exceeds(self, threshold: Severity) -> bool:
        return any(f.severity >= threshold for f in self.findings)

    def to_dict(self) -> dict:
        d = asdict(self)
        for f in d["findings"]:
            f["severity"] = Severity(f["severity"]).name.lower()
        d["max_severity"] = self.max_severity.name.lower() if self.max_severity is not None else None
        return d
