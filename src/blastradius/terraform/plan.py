"""Parse ``terraform show -json plan.out`` into a list of :class:`PlannedChange`.

Format reference: https://developer.hashicorp.com/terraform/internals/json-format
Missing keys (older Terraform versions) are tolerated everywhere.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..model import ResourceChange
from .values import (
    MISSING,
    REDACTED,
    UNKNOWN,
    format_value,
    get_path,
    is_safe_to_print,
    is_secret_name,
    marked_at,
    render_path,
)

# action_reason values worth showing next to a change. replace_because_cannot_update is implied by
# replace_paths, so it is only shown when the plan has no replace_paths.
ACTION_REASONS = {
    "replace_because_cannot_update": "cannot be updated in place",
    "replace_because_tainted": "resource is tainted",
    "replace_by_request": "replacement requested with -replace",
    "replace_by_triggers": "replace_triggered_by",
    "delete_because_no_resource_config": "removed from configuration",
    "delete_because_no_module": "module removed from configuration",
    "delete_because_wrong_repetition": "count/for_each removed or added",
    "delete_because_count_index": "count index no longer exists",
    "delete_because_each_key": "for_each key no longer exists",
    "delete_because_no_move_target": "moved target does not exist",
}


@dataclass
class PlannedChange:
    address: str
    type: str
    provider: str
    action: str  # create | update | delete | replace | no-op | read
    actions: tuple[str, ...]
    before: Any = None
    after: Any = None
    after_unknown: Any = field(default_factory=dict)
    before_sensitive: Any = field(default_factory=dict)
    after_sensitive: Any = field(default_factory=dict)
    replace_paths: list[tuple] = field(default_factory=list)
    action_reason: str | None = None
    deposed: str | None = None

    @property
    def create_before_destroy(self) -> bool:
        """Replacement ordered by lifecycle { create_before_destroy = true }."""
        return self.actions == ("create", "delete")

    def value(self, side: str, path: tuple | list) -> Any:
        return get_path(self.before if side == "before" else self.after, path)

    def unknown(self, path: tuple | list) -> bool:
        return marked_at(self.after_unknown, path)

    def sensitive(self, side: str, path: tuple | list) -> bool:
        tree = self.before_sensitive if side == "before" else self.after_sensitive
        return is_secret_name(path) or marked_at(tree, path)

    def describe(self, side: str, path: tuple | list) -> str:
        """Printable rendering of one value. Never returns a sensitive value."""
        if self.sensitive(side, path):
            return REDACTED
        if side == "after" and self.unknown(path):
            return UNKNOWN
        value = self.value(side, path)
        return "null" if value is MISSING else format_value(value)

    def transition(self, path: tuple | list) -> str:
        if self.sensitive("before", path) or self.sensitive("after", path):
            # One side marked sensitive means the value is a secret on both sides.
            return f"{render_path(path)}: {REDACTED} → {REDACTED}"
        return f"{render_path(path)}: {self.describe('before', path)} → {self.describe('after', path)}"

    def replace_line(self, path: tuple | list) -> str:
        """Evidence for an attribute that forces replacement.

        Any attribute can force a replacement, so the values are shown only when both sides pass
        :func:`is_safe_to_print`; otherwise only the path is reported.
        """
        safe = not (self.sensitive("before", path) or self.sensitive("after", path))
        for side in ("before", "after"):
            if side == "after" and self.unknown(path):
                continue
            if safe and not is_safe_to_print(path, self.value(side, path)):
                safe = False
        if not safe:
            return f"{render_path(path)} changed (forces replacement)"
        return f"{self.transition(path)} (forces replacement)"

    def reasons(self) -> list[str]:
        out = [render_path(p) for p in self.replace_paths]
        reason = ACTION_REASONS.get(self.action_reason or "")
        if reason and not (self.action_reason == "replace_because_cannot_update" and out):
            out.append(reason)
        return out

    def to_resource_change(self) -> ResourceChange:
        return ResourceChange(address=self.address, type=self.type, action=self.action, reasons=self.reasons())


def normalize_actions(actions: Any) -> str:
    acts = tuple(a for a in actions if isinstance(a, str)) if isinstance(actions, (list, tuple)) else ()
    if "delete" in acts and "create" in acts:
        return "replace"
    for name in ("delete", "create", "update", "read"):
        if name in acts:
            return name
    return "no-op"  # ["no-op"], ["forget"], [] and anything unknown


def _paths(raw: Any) -> list[tuple]:
    out = []
    for p in raw or ():
        if isinstance(p, list):
            out.append(tuple(p))
        elif isinstance(p, str):
            out.append((p,))
    return out


def _mask(raw: Any) -> Any:
    return {} if raw is None or raw is False else raw


def parse_plan(plan: Any) -> list[PlannedChange]:
    if not isinstance(plan, dict):
        raise ValueError("expected a Terraform plan JSON object (terraform show -json plan.out)")
    if "resource_changes" not in plan:
        if "planned_values" in plan or "configuration" in plan or "prior_state" in plan:
            return []  # a plan with nothing to change
        if "values" in plan:
            raise ValueError("this looks like Terraform state, not a plan. Run: terraform show -json plan.out")
        raise ValueError("not a Terraform plan: missing resource_changes. Run: terraform show -json plan.out")

    resource_changes = plan.get("resource_changes")
    if resource_changes is None:
        resource_changes = []
    if not isinstance(resource_changes, list):
        raise ValueError("not a Terraform plan: resource_changes must be a list")
    changes: list[PlannedChange] = []
    for rc in resource_changes:
        if not isinstance(rc, dict) or rc.get("mode", "managed") != "managed":
            continue
        change = rc.get("change")
        if change is None:
            change = {}
        if not isinstance(change, dict):
            continue  # malformed entry: nothing we can judge
        raw_actions = change.get("actions")
        actions = tuple(a for a in raw_actions if isinstance(a, str)) if isinstance(raw_actions, list) else ()
        address = str(rc.get("address") or f"{rc.get('type', '?')}.{rc.get('name', '?')}")
        deposed = rc.get("deposed")
        if deposed:
            address = f"{address} (deposed {deposed})"
        changes.append(
            PlannedChange(
                address=address,
                type=str(rc.get("type") or ""),
                provider=str(rc.get("provider_name") or ""),
                action=normalize_actions(actions),
                actions=actions,
                before=change.get("before"),
                after=change.get("after"),
                after_unknown=_mask(change.get("after_unknown")),
                before_sensitive=_mask(change.get("before_sensitive")),
                after_sensitive=_mask(change.get("after_sensitive")),
                replace_paths=_paths(change.get("replace_paths")),
                action_reason=rc.get("action_reason"),
                deposed=str(deposed) if deposed else None,
            )
        )
    return changes
