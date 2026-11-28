"""Load ``aws cloudformation describe-change-set`` output into a list of :class:`StackChange`.

Format reference:
https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_DescribeChangeSet.html

Property values (``BeforeContext``/``AfterContext`` and ``Target.BeforeValue``/``AfterValue``) are only
present when the change set was described with ``--include-property-values``. Without them the
replacement and removal rules still work; rules that compare property values stay silent.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..model import ResourceChange
from ..terraform.values import MISSING, REDACTED, UNKNOWN, format_value, get_path, is_secret_name, render_path

# CloudFormation's placeholder for values it can only resolve while executing the change set.
KNOWN_AFTER_APPLY = "{{changeSet:KNOWN_AFTER_APPLY}}"
MASK = "****"  # NoEcho parameters and secret dynamic references are masked like this
DYNAMIC_REFERENCE = "(dynamic reference)"

# CloudFormation property names (PascalCase) that terraform's snake_case pattern does not catch.
_CFN_SECRET_NAME = re.compile(
    r"password|passphrase|secret|token|privatekey|apikey|accesskey|presharedkey|sharedkey|keymaterial"
    r"|userdata|connectionstring|credential|authstring|signingkey|clientkey|certificatebody"
    r"|passwd|userkey|connection|cookie|bearer|session|private",
    re.IGNORECASE,
)

# Action mapping into the shared vocabulary (create | update | delete | replace | no-op | read).
_ACTIONS = {"Add": "create", "Remove": "delete", "Import": "update", "Dynamic": "update", "SyncWithActual": "no-op"}
_RECREATION_ORDER = {"Always": 0, "Conditionally": 1}


def is_secret_property(path: tuple | list) -> bool:
    return is_secret_name(path) or any(isinstance(s, str) and _CFN_SECRET_NAME.search(s) for s in path)


def _looks_masked(value: Any) -> bool:
    if isinstance(value, str):
        return MASK in value or "{{resolve:" in value
    if isinstance(value, list):
        return any(_looks_masked(v) for v in value)
    if isinstance(value, dict):
        return any(_looks_masked(v) for v in value.values())
    return False


def is_unknown(value: Any) -> bool:
    return isinstance(value, str) and KNOWN_AFTER_APPLY in value


def describe_value(path: tuple | list, value: Any) -> str:
    """Printable rendering of one property value. Never returns a secret or masked value."""
    if is_secret_property(path):
        return REDACTED
    if value is MISSING or value is None:
        return "null"
    if is_unknown(value):
        return UNKNOWN
    if _looks_masked(value):
        return REDACTED if MASK in json.dumps(value) else DYNAMIC_REFERENCE
    return format_value(value)


def _parse_scalar(raw: Any) -> Any:
    """Target.BeforeValue/AfterValue are strings; decode JSON-looking ones ("true", "5", "{...}")."""
    if not isinstance(raw, str):
        return raw
    text = raw.strip()
    if text in ("true", "false", "null") or text[:1] in ("{", "[") or re.fullmatch(r"-?\d+(\.\d+)?", text):
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return raw
    return raw


def _parse_context(raw: Any) -> dict | None:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError:
            return None
        return doc if isinstance(doc, dict) else None
    return None


def split_path(path: str | None) -> tuple:
    """"/Properties/SecurityGroupIngress/0/CidrIp" -> ("SecurityGroupIngress", 0, "CidrIp")."""
    if not path:
        return ()
    steps = [s for s in path.split("/") if s]
    if steps and steps[0] == "Properties":
        steps = steps[1:]
    return tuple(int(s) if s.isdigit() else s for s in steps)


@dataclass
class Detail:
    attribute: str            # Properties | Tags | Metadata | DeletionPolicy | UpdateReplacePolicy | ...
    path: tuple               # property path below Properties, e.g. ("Engine",)
    recreation: str           # Never | Conditionally | Always | ""
    change_type: str          # Add | Remove | Modify | SyncWithActual | ""
    evaluation: str           # Static | Dynamic | ""
    source: str               # DirectModification | ParameterReference | ResourceReference | ...
    causing_entity: str
    before: Any = MISSING     # decoded BeforeValue, MISSING when not reported
    after: Any = MISSING

    @property
    def name(self) -> str:
        return render_path(self.path) if self.path else self.attribute


@dataclass
class StackChange:
    address: str
    logical_id: str
    physical_id: str
    type: str
    action: str               # raw CloudFormation action: Add | Modify | Remove | Import | Dynamic | ...
    replacement: str          # True | False | Conditional | ""
    policy_action: str        # Delete | Retain | Snapshot | ReplaceAnd* | ""
    scope: list[str] = field(default_factory=list)
    details: list[Detail] = field(default_factory=list)
    before_context: dict | None = None
    after_context: dict | None = None
    nested_change_set: str = ""

    # ---- classification ----
    @property
    def is_replace(self) -> bool:
        return self.action == "Modify" and self.replacement in ("True", "Conditional")

    @property
    def conditional(self) -> bool:
        return self.replacement == "Conditional"

    @property
    def is_remove(self) -> bool:
        return self.action == "Remove"

    @property
    def is_add(self) -> bool:
        return self.action == "Add"

    @property
    def has_values(self) -> bool:
        return self.before_context is not None or self.after_context is not None or any(
            d.before is not MISSING or d.after is not MISSING for d in self.details)

    def recreating(self) -> list[Detail]:
        """Details that force (or may force) the replacement, most intrusive first."""
        hits = [d for d in self.details if d.recreation in _RECREATION_ORDER]
        return sorted(hits, key=lambda d: (_RECREATION_ORDER[d.recreation], d.name))

    # ---- property values ----
    def _context(self, side: str) -> dict | None:
        return self.before_context if side == "before" else self.after_context

    def _detail_for(self, path: tuple) -> Detail | None:
        for d in self.details:
            if d.attribute in ("Properties", "Tags") and d.path == tuple(path):
                return d
        return None

    def value(self, side: str, path: tuple | list) -> Any:
        """Property value on one side, None when the property is absent, MISSING when not known.

        The full contexts are preferred. Without them, the per-property Before/AfterValue in Details
        is used; a property that is not listed there is unknown, not absent.
        """
        path = tuple(path)
        if side == "before" and self.is_add:
            return None
        if side == "after" and self.is_remove:
            return None
        ctx = self._context(side)
        if ctx is not None:
            props = ctx.get("Properties")
            if not isinstance(props, dict):
                return None
            found = get_path(props, path)
            return None if found is MISSING else found
        d = self._detail_for(path)
        if d is None:
            return MISSING
        if side == "after" and d.change_type == "Remove":
            return None
        if side == "before" and d.change_type == "Add":
            return None
        return d.before if side == "before" else d.after

    def policy(self, side: str) -> Any:
        """Top-level resource attribute such as DeletionPolicy, from the context or a Details target."""
        ctx = self._context(side)
        for d in self.details:
            if d.attribute == "DeletionPolicy":
                value = d.before if side == "before" else d.after
                if value is not MISSING:
                    return value
        if ctx is not None:
            return ctx.get("DeletionPolicy")
        return MISSING

    def describe(self, side: str, path: tuple | list) -> str:
        value = self.value(side, path)
        return "(not in change set)" if value is MISSING else describe_value(path, value)

    def transition(self, path: tuple | list) -> str:
        return f"{render_path(path)}: {self.describe('before', path)} → {self.describe('after', path)}"

    # ---- shared model ----
    @property
    def shared_action(self) -> str:
        if self.action == "Modify":
            return "replace" if self.is_replace else "update"
        return _ACTIONS.get(self.action, "update")

    def to_resource_change(self) -> ResourceChange:
        reasons = [d.name for d in self.recreating()] if self.is_replace else []
        return ResourceChange(address=self.address, type=self.type, action=self.shared_action, reasons=reasons)


# --------------------------------------------------------------------------------------------------
# Loading and merging pages
# --------------------------------------------------------------------------------------------------
_EMPTY_REASONS = ("didn't contain changes", "No updates are to be performed")
_INTERNAL_IDS = "_blastradiusChangeSetIds"
_INTERNAL_STACK = "_blastradiusStack"


def _is_change_set(doc: Any) -> bool:
    return isinstance(doc, dict) and ("Changes" in doc or "ChangeSetId" in doc or "ChangeSetName" in doc)


def _check_status(doc: dict) -> None:
    status = str(doc.get("Status") or "")
    reason = str(doc.get("StatusReason") or "")
    if status in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
        raise ValueError(f"change set is not ready yet (Status {status}); wait for CREATE_COMPLETE")
    if status == "FAILED" and not any(r in reason for r in _EMPTY_REASONS):
        raise ValueError(f"change set failed: {reason or 'no reason given'}")
    if status == "DELETE_COMPLETE":
        raise ValueError("change set was deleted")


def merge_changesets(docs: dict | list) -> dict:
    """Merge several describe-change-set responses into one document.

    Pages of the same change set (same ``ChangeSetId``, followed with ``NextToken``) are concatenated.
    Pages of nested change sets keep their changes, with addresses prefixed by the logical ID of the
    ``AWS::CloudFormation::Stack`` resource that owns them.
    """
    pages = docs if isinstance(docs, list) else [docs]
    if len(pages) == 1 and isinstance(pages[0], dict) and _INTERNAL_IDS in pages[0]:
        return pages[0]  # already merged
    if not pages:
        raise ValueError("no change set in input")
    for page in pages:
        if not _is_change_set(page):
            raise ValueError("input is not a describe-change-set response (no Changes / ChangeSetId)")
        _check_status(page)

    root_id = str(pages[0].get("ChangeSetId") or "")
    # nested change set id -> logical id of the stack resource that owns it, from every page
    owners: dict[str, tuple[str, str]] = {}
    for page in pages:
        for change in page.get("Changes") or []:
            rc = change.get("ResourceChange") if isinstance(change, dict) else None
            if isinstance(rc, dict) and rc.get("ChangeSetId"):
                owners[str(rc["ChangeSetId"])] = (str(page.get("ChangeSetId") or ""), str(rc.get("LogicalResourceId") or ""))

    def prefix(cs_id: str, seen: frozenset = frozenset()) -> str:
        if not cs_id or cs_id == root_id or cs_id in seen:
            return ""
        parent, logical = owners.get(cs_id, ("", ""))
        if not logical:
            return ""
        head = prefix(parent, seen | {cs_id})
        return f"{head}{logical}/"

    merged = {k: v for k, v in pages[0].items() if k not in ("Changes", "NextToken")}
    changes: list = []
    ids: list[str] = []
    for page in pages:
        cs_id = str(page.get("ChangeSetId") or "")
        if cs_id not in ids:
            ids.append(cs_id)
        stack = prefix(cs_id)
        if not stack and cs_id and cs_id != root_id:
            stack = f"{page.get('StackName') or cs_id}/"
        for change in page.get("Changes") or []:
            changes.append({**change, _INTERNAL_STACK: stack} if stack else change)
    merged["Changes"] = changes
    merged[_INTERNAL_IDS] = ids
    return merged


def load_changeset(path: str | Path) -> dict:
    """Read describe-change-set JSON from a file.

    The file may hold one response, a JSON array of responses, or several responses written one after
    another (``for t in ...; do aws cloudformation describe-change-set ...; done > changeset.json``).
    """
    text = Path(path).read_text(encoding="utf-8")
    decoder = json.JSONDecoder()
    docs: list = []
    idx = 0
    while True:
        while idx < len(text) and text[idx].isspace():
            idx += 1
        if idx >= len(text):
            break
        try:
            value, idx = decoder.raw_decode(text, idx)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}: not valid JSON ({exc.msg} at line {exc.lineno})") from exc
        docs.extend(value if isinstance(value, list) else [value])
    if not docs:
        raise ValueError(f"{path}: empty file")
    return merge_changesets(docs)


def _detail(raw: Any) -> Detail | None:
    if not isinstance(raw, dict):
        return None
    target = raw.get("Target") if isinstance(raw.get("Target"), dict) else {}
    attribute = str(target.get("Attribute") or "")
    path = split_path(target.get("Path"))
    if not path and target.get("Name") and attribute == "Properties":
        path = (str(target["Name"]),)
    return Detail(
        attribute=attribute,
        path=path if attribute in ("Properties", "Tags") else (),
        recreation=str(target.get("RequiresRecreation") or ""),
        change_type=str(target.get("AttributeChangeType") or ""),
        evaluation=str(raw.get("Evaluation") or ""),
        source=str(raw.get("ChangeSource") or ""),
        causing_entity=str(raw.get("CausingEntity") or ""),
        before=_parse_scalar(target["BeforeValue"]) if "BeforeValue" in target else MISSING,
        after=_parse_scalar(target["AfterValue"]) if "AfterValue" in target else MISSING,
    )


def parse_changeset(doc: dict | list) -> list[StackChange]:
    merged = merge_changesets(doc)
    out: list[StackChange] = []
    for change in merged.get("Changes") or []:
        if not isinstance(change, dict) or change.get("Type", "Resource") != "Resource":
            continue
        rc = change.get("ResourceChange")
        if not isinstance(rc, dict):
            continue
        logical = str(rc.get("LogicalResourceId") or "?")
        out.append(StackChange(
            address=f"{change.get(_INTERNAL_STACK, '')}{logical}",
            logical_id=logical,
            physical_id=str(rc.get("PhysicalResourceId") or ""),
            type=str(rc.get("ResourceType") or "?"),
            action=str(rc.get("Action") or ""),
            replacement=str(rc.get("Replacement") or ""),
            policy_action=str(rc.get("PolicyAction") or ""),
            scope=[str(s) for s in rc.get("Scope") or []],
            details=[d for d in (_detail(x) for x in rc.get("Details") or []) if d is not None],
            before_context=_parse_context(rc.get("BeforeContext")),
            after_context=_parse_context(rc.get("AfterContext")),
            nested_change_set=str(rc.get("ChangeSetId") or ""),
        ))
    return out


def loaded_change_set_ids(doc: dict | list) -> list[str]:
    return list(merge_changesets(doc).get(_INTERNAL_IDS) or [])
