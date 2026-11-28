"""Compare two sets of rendered manifests and run every rule."""

from __future__ import annotations

from ..model import Report, ResourceChange
from .objects import index, pair_objects
from .rules import ALL_RULES, Context


def analyze(base_docs: list[dict], head_docs: list[dict]) -> Report:
    base = index(base_docs)
    head = index(head_docs)
    pairs = pair_objects(base, head)
    ctx = Context(pairs=pairs, base=base, head=head)
    changes = [ResourceChange(address=p.address, type=p.kind, action=p.action, reasons=list(p.reasons))
               for p in pairs]
    findings = [f for rule in ALL_RULES for f in rule(ctx)]
    return Report(source="kubernetes", changes=changes, findings=findings)
