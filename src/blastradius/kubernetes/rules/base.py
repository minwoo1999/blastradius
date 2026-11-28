"""Shared pieces for Kubernetes rules: the analysis context and a finding builder."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass

from ...model import Finding, Severity
from ..objects import ObjectKey, ObjectPair

MAX_EVIDENCE = 8


@dataclass
class Context:
    pairs: list[ObjectPair]
    base: dict[ObjectKey, dict]
    head: dict[ObjectKey, dict]

    def updated(self, *kinds: str) -> Iterator[ObjectPair]:
        for p in self.pairs:
            if p.base is not None and p.head is not None and (not kinds or p.kind in kinds):
                yield p

    def deleted(self, *kinds: str) -> Iterator[ObjectPair]:
        for p in self.pairs:
            if p.head is None and (not kinds or p.kind in kinds):
                yield p

    def in_head(self, *kinds: str) -> Iterator[ObjectPair]:
        """Objects present after the change (created, updated or unchanged)."""
        for p in self.pairs:
            if p.head is not None and (not kinds or p.kind in kinds):
                yield p

    def base_in_namespace(self, namespace: str) -> list[ObjectKey]:
        return sorted(k for k in self.base if k.namespace == namespace)


Rule = Callable[[Context], Iterable[Finding]]


def cap(evidence: list[str], limit: int = MAX_EVIDENCE) -> list[str]:
    if len(evidence) <= limit:
        return evidence
    return evidence[: limit - 1] + [f"... and {len(evidence) - limit + 1} more"]


def finding(rule_id: str, severity: Severity, category: str, address: str, title: str, *,
            detail: str, remediation: str, evidence: list[str] | None = None) -> Finding:
    return Finding(rule_id=rule_id, severity=severity, category=category, address=address, title=title,
                   detail=detail, evidence=cap(list(evidence or [])), remediation=remediation)
