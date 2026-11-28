"""Helpers to read nested manifest values and describe differences without leaking secrets."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from decimal import Decimal, DecimalException
from typing import Any


class _Absent:
    """Marker for a field that is not set (distinct from an explicit null)."""

    _instance = None

    def __new__(cls) -> _Absent:
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __repr__(self) -> str:
        return "(unset)"


ABSENT: Any = _Absent()

Path = str | Sequence[str]

# A path segment matching this anywhere marks every value under it as secret.
_SECRETISH = re.compile(
    r"passw(or)?d|passwd|secret|token|api.?key|access.?key|user.?key|private.?key|credential|connection|"
    r"bearer|cookie", re.I)
# Short words that are only secret-looking as a whole word (``DB_URL``, ``authToken``), not inside another
# word (``securityContext`` contains "uri").
_SECRETISH_WORDS = re.compile(r"(pass|auth|cert|session|private|cred)\w*|(pwd|urls?|uris?|dsn|keys?)", re.I)
# Container fields whose contents routinely carry credentials (``--password=...``, env values).
_HIDDEN_FIELDS = frozenset({"env", "envFrom", "args", "command"})
_SEGMENTS = re.compile(r"[.\[\]/]+")
_WORDS = re.compile(r"[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])")
_MAX_VALUE = 60
REDACTED = "(redacted)"


def get(obj: Any, path: Path, default: Any = None) -> Any:
    """Read ``a.b.c`` (or a tuple of keys, for keys that contain dots) from nested dicts."""
    parts = path.split(".") if isinstance(path, str) else path
    cur = obj
    for part in parts:
        if not isinstance(cur, dict) or part not in cur:
            return default
        cur = cur[part]
    return cur


def is_secretish(name: str) -> bool:
    """True when a single key or path segment looks like it names a secret."""
    if _SECRETISH.search(name):
        return True
    words = [w for w in re.split(r"[^A-Za-z0-9]+", name) for w in _WORDS.findall(w)]
    return any(_SECRETISH_WORDS.fullmatch(w) for w in words)


def hides_values(path: str) -> bool:
    """True when values at ``path`` must not be printed: any segment is secret-looking or a container
    field (env, envFrom, args, command) whose contents routinely hold credentials."""
    return any(seg in _HIDDEN_FIELDS or is_secretish(seg) for seg in _SEGMENTS.split(path) if seg)


def safe(text: str) -> str:
    """Neutralize characters that let a value break out of Markdown code spans or inject HTML."""
    return text.replace("`", "'").replace("<", "\u2039")


def short(value: Any, path: str = "") -> str:
    """A compact, truncated rendering of a value; values under secret-looking paths are redacted."""
    if value is ABSENT:
        return "(unset)"
    if path and hides_values(path) and not isinstance(value, bool) and value is not None:
        return REDACTED
    if isinstance(value, (dict, list)):
        text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    elif isinstance(value, bool):
        text = "true" if value else "false"
    elif value is None:
        text = "null"
    else:
        text = str(value)
    text = safe(text)
    return text if len(text) <= _MAX_VALUE else text[: _MAX_VALUE - 1] + "…"


def _item_name(item: Any) -> str | None:
    """Name of a list item: ``name`` or ``metadata.name`` (volumeClaimTemplates)."""
    if not isinstance(item, dict):
        return None
    name = item.get("name")
    if name is None and isinstance(item.get("metadata"), dict):
        name = item["metadata"].get("name")
    return name if isinstance(name, str) else None


def _named(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, list) or not value:
        return None
    names = [_item_name(i) for i in value]
    if any(n is None for n in names) or len(set(names)) != len(names):
        return None
    return dict(zip(names, value, strict=True))


def diff(old: Any, new: Any, path: str = "") -> list[tuple[str, Any, Any]]:
    """Leaf-level differences as ``(path, old, new)``; lists of named items are matched by name."""
    if old == new:
        return []
    if isinstance(old, dict) and isinstance(new, dict):
        out: list[tuple[str, Any, Any]] = []
        for key in sorted(set(old) | set(new), key=str):
            child = f"{path}.{key}" if path else str(key)
            out += diff(old.get(key, ABSENT), new.get(key, ABSENT), child)
        return out
    o, n = _named(old), _named(new)
    if o is not None and n is not None:
        out = []
        for name in sorted(set(o) | set(n)):
            out += diff(o.get(name, ABSENT), n.get(name, ABSENT), f"{path}[{name}]")
        return out
    return [(path, old, new)]


def describe(path: str, old: Any, new: Any) -> str:
    return f"{safe(path)}: {short(old, path)} -> {short(new, path)}"


def describe_all(changes: list[tuple[str, Any, Any]]) -> list[str]:
    return [describe(*c) for c in changes]


def describe_paths(changes: list[tuple[str, Any, Any]]) -> list[str]:
    """Changed paths without any values, for large subtrees such as pod templates."""
    return [f"{safe(path)}: {'added' if old is ABSENT else 'removed' if new is ABSENT else 'changed'}"
            for path, old, new in changes]


_BINARY = {"Ki": 2**10, "Mi": 2**20, "Gi": 2**30, "Ti": 2**40, "Pi": 2**50, "Ei": 2**60}
_DECIMAL = {"n": Decimal("1e-9"), "u": Decimal("1e-6"), "m": Decimal("1e-3"), "k": Decimal(10**3),
            "M": Decimal(10**6), "G": Decimal(10**9), "T": Decimal(10**12), "P": Decimal(10**15),
            "E": Decimal(10**18)}


def parse_quantity(value: Any) -> Decimal | None:
    """Parse a Kubernetes resource quantity (``10Gi``, ``500m``, ``1e3``); None if unparseable or not finite."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        text = str(value)
    elif isinstance(value, str) and value.strip():
        text = value.strip()
    else:
        return None
    try:
        number = _parse_quantity(text)
    except DecimalException:  # InvalidOperation, Overflow, ...
        return None
    return number if number.is_finite() else None


def _parse_quantity(text: str) -> Decimal:
    for suffix, factor in _BINARY.items():
        if text.endswith(suffix):
            return Decimal(text[: -len(suffix)]) * factor
    if text[-1] in _DECIMAL and not text[-1].isdigit():
        return Decimal(text[:-1]) * _DECIMAL[text[-1]]
    return Decimal(text)
