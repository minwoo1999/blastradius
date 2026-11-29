"""Load ``pulumi preview --json`` output into a list of :class:`PulumiChange`.

Two inputs are accepted:

``pulumi preview --json``
    One JSON document (``display.PreviewDigest`` in the Pulumi source): ``steps`` with ``op``, ``urn``,
    ``oldState``/``newState`` (``apitype.ResourceV3``: ``type``, ``custom``, ``inputs``, ``outputs``,
    ``protect``, ``retainOnDelete``), ``diffReasons``, ``replaceReasons`` and ``detailedDiff``
    (``{"<property path>": {"kind": "update-replace", "inputDiff": true}}``), plus ``diagnostics``.

Engine events
    One JSON object per line, as written by ``PULUMI_ENABLE_STREAMING_JSON_PREVIEW=1 pulumi preview
    --json`` or ``--event-log FILE`` (``apitype.EngineEvent``). Only ``resourcePreEvent``
    entries are read; their ``metadata`` has ``op``, ``urn``, ``type``, ``old``/``new``, ``keys``
    (replace reasons), ``diffs`` and ``detailedDiff`` (``diffKind`` instead of ``kind``).

Secrets arrive as the string ``"[secret]"`` in the digest and as ``{"4dabf18193072939515e22adb298388d":
"1b47061264138c4ac30d75fd1eb44270", "ciphertext": ...}`` (or ``"plaintext"``) in events and state
files. Either way the value is dropped while loading and only a mask remembers where it was, so no
rule can print it. Values that are unknown until the update runs use Pulumi's placeholder UUIDs.

Inputs (not outputs) are compared, because they are what the program sets and they are present on
both sides of every step in a preview.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..model import ResourceChange
from ..terraform.values import MISSING, REDACTED, UNKNOWN, format_value, get_path, is_safe_to_print, is_secret_name
from ..terraform.values import marked_at as _marked_at
from .catalog import INERT_PREFIXES, terraform_type

# github.com/pulumi/pulumi/sdk/go/common/resource/sig
SIG_KEY = "4dabf18193072939515e22adb298388d"
SECRET_SIG = "1b47061264138c4ac30d75fd1eb44270"
SECRET_PLACEHOLDER = "[secret]"  # what `pulumi preview --json` prints instead of a secret value
UNKNOWN_VALUES = frozenset({
    "04da6b54-80e4-46f7-96ec-b56ff0331ba9",  # unknown string (also the generic "computed" placeholder)
    "1c4a061d-8072-4f0a-a4cb-0ff528b18fe7",  # unknown bool
    "3eeb2bf0-c639-47a8-9e75-3b44932eb421",  # unknown number
})

# Step ops (pkg/resource/deploy/step.go) mapped to the shared vocabulary. Ops not listed are ignored.
_ACTIONS = {
    "same": "no-op",
    "create": "create",
    "update": "update",
    "delete": "delete",
    "replace": "replace",
    "create-replacement": "replace",
    "delete-replaced": "replace",
    "import": "update",
    "import-replacement": "replace",
    "remove-pending-replace": "no-op",
    "diff": "no-op",
}
_PRIORITY = {"replace": 4, "delete": 3, "create": 2, "update": 1, "no-op": 0}


# --------------------------------------------------------------------------------------------------
# Values: secrets and unknowns
# --------------------------------------------------------------------------------------------------
def _is_secret(value: Any) -> bool:
    return value == SECRET_PLACEHOLDER or (isinstance(value, dict) and value.get(SIG_KEY) == SECRET_SIG)


def scrub(value: Any) -> tuple[Any, Any, Any]:
    """Split a serialized property value into (clean value, secret mask, unknown mask).

    Secret and unknown values become ``None`` in the clean value; the masks have ``True`` where they
    were, in the shape of Terraform's ``*_sensitive`` / ``after_unknown`` trees.
    """
    if _is_secret(value):
        return None, True, False
    if isinstance(value, str) and value in UNKNOWN_VALUES:
        return None, False, True
    if isinstance(value, dict):
        clean, secret, unknown = {}, {}, {}
        for k, v in value.items():
            clean[k], s, u = scrub(v)
            if s:
                secret[k] = s
            if u:
                unknown[k] = u
        return clean, secret or False, unknown or False
    if isinstance(value, list):
        parts = [scrub(v) for v in value]
        secrets = [s for _, s, _ in parts]
        unknowns = [u for _, _, u in parts]
        return ([c for c, _, _ in parts], secrets if any(secrets) else False,
                unknowns if any(unknowns) else False)
    return value, False, False


def marked_at(tree: Any, path: tuple | list) -> bool:
    return _marked_at(tree or {}, path)


# --------------------------------------------------------------------------------------------------
# Property paths ("settings.ipConfiguration.authorizedNetworks[0].value", '["key.with.dots"]')
# --------------------------------------------------------------------------------------------------
_PATH_TOKEN = re.compile(r'\["((?:[^"\\]|\\.)*)"\]|\[(\d+)\]|\.?([^.\[\]]+)')


def parse_path(text: str) -> tuple:
    out: list = []
    for quoted, index, name in _PATH_TOKEN.findall(text or ""):
        if index:
            out.append(int(index))
        elif name:
            out.append(name)
        else:
            out.append(json.loads(f'"{quoted}"'))
    return tuple(out)


def render_path(path: tuple | list) -> str:
    out = ""
    for step in path:
        if isinstance(step, int):
            out += f"[{step}]"
        elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", str(step)):
            out += f".{step}" if out else str(step)
        else:
            out += f"[{json.dumps(str(step))}]"
    return out or "(root)"


# --------------------------------------------------------------------------------------------------
# Changes
# --------------------------------------------------------------------------------------------------
@dataclass
class Side:
    """One side (old or new state) of a step, with secrets and unknowns already removed."""

    inputs: dict
    secret: Any = False
    unknown: Any = False
    protect: bool = False
    retain_on_delete: bool = False
    custom: bool = True


@dataclass
class PulumiChange:
    address: str              # "<type>::<name>", the tail of the URN
    urn: str
    type: str                 # Pulumi type token, e.g. aws:rds/instance:Instance
    tf_type: str              # Terraform type the catalogs know, "" when unmapped
    bridged: bool             # inputs follow the Terraform schema (pulumi-aws, -gcp, -azure)
    action: str               # create | update | delete | replace | no-op
    ops: tuple[str, ...]
    old: Side | None = None
    new: Side | None = None
    replace_paths: list[tuple] = field(default_factory=list)
    diff_reasons: list[str] = field(default_factory=list)

    # ---- replacement order ----
    @property
    def delete_first(self) -> bool | None:
        """True with deleteBeforeReplace, False when the new resource is created first, None when not shown.

        The digest hides create-replacement/delete-replaced unless --show-replacement-steps is set;
        their order is the only place the preview reveals deleteBeforeReplace.
        """
        if "create-replacement" in self.ops and "delete-replaced" in self.ops:
            return self.ops.index("delete-replaced") < self.ops.index("create-replacement")
        return None

    @property
    def custom(self) -> bool:
        side = self.old or self.new
        return side.custom if side else True

    @property
    def inert(self) -> bool:
        return not self.custom or self.type.startswith(INERT_PREFIXES)

    @property
    def protected(self) -> bool:
        return bool(self.old and self.old.protect)

    @property
    def retained(self) -> bool:
        return bool(self.old and self.old.retain_on_delete)

    # ---- values ----
    def _side(self, side: str) -> Side | None:
        return self.old if side == "before" else self.new

    def value(self, side: str, path: tuple | list) -> Any:
        s = self._side(side)
        return MISSING if s is None else get_path(s.inputs, path)

    def secret(self, side: str, path: tuple | list) -> bool:
        s = self._side(side)
        return is_secret_name(path) or (s is not None and marked_at(s.secret, path))

    def unknown(self, side: str, path: tuple | list) -> bool:
        s = self._side(side)
        return s is not None and marked_at(s.unknown, path)

    def describe(self, side: str, path: tuple | list) -> str:
        if self.secret(side, path):
            return REDACTED
        if self.unknown(side, path):
            return UNKNOWN
        value = self.value(side, path)
        return "null" if value is MISSING else format_value(value)

    def replace_line(self, path: tuple) -> str:
        """Evidence for an input that forces the replacement; values only when both are harmless identifiers."""
        name = render_path(path)
        if self.secret("before", path) or self.secret("after", path):
            return f"{name} changed (forces replacement)"
        snake = tuple(_snake(s) if isinstance(s, str) else s for s in path)
        for side in ("before", "after"):
            if self.unknown(side, path):
                continue
            if not is_safe_to_print(snake, self.value(side, path)):
                return f"{name} changed (forces replacement)"
        return f"{name}: {self.describe('before', path)} → {self.describe('after', path)} (forces replacement)"

    def to_resource_change(self) -> ResourceChange:
        reasons = [render_path(p) for p in self.replace_paths] if self.action == "replace" else []
        return ResourceChange(address=self.address, type=self.type, action=self.action, reasons=reasons)


_SNAKE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def _snake(name: str) -> str:
    return _SNAKE.sub("_", name).lower()


def _address(urn: str, token: str) -> str:
    # urn:pulumi:<stack>::<project>::<parent types $ type>::<name>; the name may itself contain "::".
    parts = urn.split("::")
    name = "::".join(parts[3:]) if len(parts) >= 4 else urn
    return f"{token}::{name}" if token else name


def _side(raw: Any) -> Side | None:
    if not isinstance(raw, dict):
        return None
    inputs, secret, unknown = scrub(raw.get("inputs") if isinstance(raw.get("inputs"), dict) else {})
    return Side(inputs=inputs, secret=secret, unknown=unknown, protect=raw.get("protect") is True,
                retain_on_delete=raw.get("retainOnDelete") is True, custom=raw.get("custom", True) is not False)


@dataclass
class _Step:
    op: str
    urn: str
    type: str
    old: Any
    new: Any
    replace_reasons: list
    diff_reasons: list
    detailed_diff: Any


def _replace_paths(step: _Step) -> list[tuple]:
    """Paths that force the replacement: detailedDiff entries of a *-replace kind, else replaceReasons."""
    paths: list[tuple] = []
    if isinstance(step.detailed_diff, dict):
        for key, diff in step.detailed_diff.items():
            kind = diff.get("kind") or diff.get("diffKind") if isinstance(diff, dict) else None
            if isinstance(kind, str) and kind.endswith("-replace"):
                paths.append(parse_path(str(key)))
    covered = {p[0] for p in paths if p}
    for key in step.replace_reasons:
        if isinstance(key, str) and key not in covered:
            paths.append(parse_path(key))
    return sorted(set(paths), key=render_path)


def _steps_from_digest(doc: dict) -> list[_Step]:
    errors = [d for d in doc.get("diagnostics") or [] if isinstance(d, dict) and d.get("severity") == "error"]
    if errors:
        message = " ".join(str(errors[0].get("message") or "").split())[:200]
        raise ValueError(f"the preview failed, so its steps are incomplete: {message or 'no message'}")
    steps = doc.get("steps") or []
    if not isinstance(steps, list):
        raise ValueError("not a Pulumi preview: steps must be a list")
    out = []
    for s in steps:
        if not isinstance(s, dict):
            continue
        old, new = s.get("oldState"), s.get("newState")
        state = new if isinstance(new, dict) else old if isinstance(old, dict) else {}
        out.append(_Step(op=str(s.get("op") or ""), urn=str(s.get("urn") or ""), type=str(state.get("type") or ""),
                         old=old, new=new, replace_reasons=list(s.get("replaceReasons") or []),
                         diff_reasons=list(s.get("diffReasons") or []), detailed_diff=s.get("detailedDiff")))
    return out


def _steps_from_events(events: list) -> list[_Step]:
    out = []
    for e in events:
        pre = e.get("resourcePreEvent") if isinstance(e, dict) else None
        md = pre.get("metadata") if isinstance(pre, dict) else None
        if not isinstance(md, dict):
            continue
        out.append(_Step(op=str(md.get("op") or ""), urn=str(md.get("urn") or ""), type=str(md.get("type") or ""),
                         old=md.get("old"), new=md.get("new"), replace_reasons=list(md.get("keys") or []),
                         diff_reasons=list(md.get("diffs") or []), detailed_diff=md.get("detailedDiff")))
    return out


def _is_event(doc: Any) -> bool:
    return isinstance(doc, dict) and any(k.endswith("Event") for k in doc) and "steps" not in doc


def parse_preview(doc: Any) -> list[PulumiChange]:
    """Parse a preview digest, a list of engine events, or ``{"events": [...]}``."""
    if isinstance(doc, list):
        steps = _steps_from_events(doc)
    elif isinstance(doc, dict) and isinstance(doc.get("events"), list):
        steps = _steps_from_events(doc["events"])
    elif _is_event(doc):
        steps = _steps_from_events([doc])
    elif isinstance(doc, dict) and ("steps" in doc or "changeSummary" in doc or "diagnostics" in doc
                                    or "config" in doc or not doc):
        steps = _steps_from_digest(doc)
    elif isinstance(doc, dict) and ("resource_changes" in doc or "Changes" in doc):
        raise ValueError("this is a Terraform plan or CloudFormation change set, not a Pulumi preview")
    else:
        raise ValueError("not a Pulumi preview: expected the output of `pulumi preview --json`")

    by_urn: dict[str, list[_Step]] = {}
    for step in steps:
        if step.op in _ACTIONS and step.urn:
            by_urn.setdefault(step.urn, []).append(step)

    changes: list[PulumiChange] = []
    for urn, group in by_urn.items():
        action = max((_ACTIONS[s.op] for s in group), key=_PRIORITY.__getitem__)
        main = next((s for s in group if s.op == "replace"), group[0])
        old = next((s.old for s in group if isinstance(s.old, dict)), None)
        new = next((s.new for s in reversed(group) if isinstance(s.new, dict)), None)
        token = main.type or str((new or old or {}).get("type") or "")
        tf_type, bridged = terraform_type(token)
        changes.append(PulumiChange(
            address=_address(urn, token), urn=urn, type=token, tf_type=tf_type, bridged=bridged, action=action,
            ops=tuple(s.op for s in group),
            old=None if action == "create" else _side(old),
            new=None if action == "delete" else _side(new),
            replace_paths=_replace_paths(main) if action == "replace" else [],
            diff_reasons=[str(k) for k in main.diff_reasons],
        ))
    return changes


def load_preview(path: str | Path) -> Any:
    """Read a preview digest (one JSON document) or engine events (one JSON object per line) from a file or - ."""
    import sys

    text = sys.stdin.read() if str(path) == "-" else Path(path).read_text(encoding="utf-8")
    return parse_preview_text(text, str(path))


def parse_preview_text(text: str, name: str = "input") -> Any:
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
            raise ValueError(f"{name}: not valid JSON ({exc.msg} at line {exc.lineno}). "
                             "Create it with: pulumi preview --json > preview.json") from exc
        docs.append(value)
    if not docs:
        raise ValueError(f"{name}: empty file")
    if len(docs) == 1:
        return docs[0]
    if all(_is_event(d) for d in docs):
        return docs
    raise ValueError(f"{name}: several JSON documents that are not Pulumi engine events")


def looks_like_preview(doc: Any) -> bool:
    if isinstance(doc, list):
        return any(_is_event(d) and "resourcePreEvent" in d for d in doc)
    return isinstance(doc, dict) and (isinstance(doc.get("steps"), list) or "changeSummary" in doc
                                      or (_is_event(doc) and "resourcePreEvent" in doc))
