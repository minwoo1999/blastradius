"""Server-side apply field ownership: ``metadata.managedFields`` (fieldsType ``FieldsV1``).

FieldsV1 is the JSON form of a structured-merge-diff ``fieldpath.Set``
(sigs.k8s.io/structured-merge-diff, ``fieldpath/serialize.go`` and ``serialize-pe.go``):

* every key is a path element ``<type>:<content>``:
  ``f:<name>`` a field, ``k:<json object>`` an associative-list item by its key fields
  (``k:{"containerPort":8080,"protocol":"TCP"}``), ``v:<json value>`` a set item
  (``v:"finalizer.example.com"``), ``i:<int>`` a list index;
* the value is the subtree below that element; ``{}`` (or ``null``) means the element itself is owned;
* ``".": {}`` inside a subtree means the element is owned as well as some of its children;
* keys with an unknown type letter are ignored, as the API server ignores them.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

# Managers that GitOps tools and kubectl use for server-side apply (operation "Apply").
KNOWN_APPLY_MANAGERS = ("argocd-controller", "kustomize-controller", "helm-controller", "kubectl")

PathElement = tuple[str, object]  # ("f", name) | ("k", canonical json) | ("v", canonical json) | ("i", int)


def canonical(value: object) -> str:
    """JSON text used to compare k:/v: contents with object values (key order does not matter)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


@dataclass
class Owned:
    """Fields one or more managers own below one path."""

    member: bool = False                                          # the path itself is owned
    children: dict[PathElement, Owned] = field(default_factory=dict)

    def child(self, pe: PathElement) -> Owned | None:
        return self.children.get(pe)

    def kinds(self) -> set[str]:
        return {pe[0] for pe in self.children}

    def keys(self) -> list[dict]:
        """Key-field maps of the associative-list items below this path (``k:`` elements)."""
        return [json.loads(pe[1]) for pe in self.children if pe[0] == "k"]  # type: ignore[arg-type]


def child(node: Owned | None, pe: PathElement) -> Owned | None:
    return node.child(pe) if node is not None else None


def parse_element(text: str) -> PathElement | None:
    """One FieldsV1 key; None for an unknown type letter (ignored, like the API server does)."""
    if len(text) < 2 or text[1] != ":":
        raise ValueError(f"invalid FieldsV1 path element {text!r}")
    kind, content = text[0], text[2:]
    if kind == "f":
        return ("f", content)
    if kind == "i":
        try:
            return ("i", int(content))
        except ValueError:
            raise ValueError(f"invalid FieldsV1 index {text!r}") from None
    if kind in ("k", "v"):
        try:
            parsed = json.loads(content)
        except ValueError:
            raise ValueError(f"invalid FieldsV1 path element {text!r}") from None
        if kind == "k" and not isinstance(parsed, dict):
            raise ValueError(f"FieldsV1 key {text!r} is not a JSON object")
        return (kind, canonical(parsed))
    return None


def parse_fields_v1(raw: object) -> Owned:
    """Parse a ``fieldsV1`` value (a mapping, or its JSON text) into an ownership tree."""
    if isinstance(raw, str):
        raw = json.loads(raw)
    node, _ = _parse(raw)
    return node


def _parse(raw: object) -> tuple[Owned, bool]:
    if raw is None:  # same as {}: no children, a member of its parent
        return Owned(), True
    if not isinstance(raw, dict):
        raise ValueError("FieldsV1 subtree must be an object")
    node = Owned()
    member = False
    for key, value in raw.items():
        if key == ".":
            member = True
            continue
        pe = parse_element(str(key))
        if pe is None:
            continue
        sub, sub_member = _parse(value)
        sub.member = sub.member or sub_member
        existing = node.children.get(pe)
        node.children[pe] = union(existing, sub) if existing else sub
    if not node.children:
        member = True
    return node, member


def union(a: Owned | None, b: Owned | None) -> Owned | None:
    if a is None:
        return b
    if b is None:
        return a
    out = Owned(a.member or b.member, dict(a.children))
    for pe, sub in b.children.items():
        out.children[pe] = union(out.children.get(pe), sub)  # type: ignore[assignment]
    return out


@dataclass
class Ownership:
    """Who owns what in one live object: the applying manager and everybody else."""

    manager: str | None            # None: ours could not be determined, do not prune
    ours: Owned | None
    others: Owned | None
    apply_managers: list[str]      # every manager with operation Apply, for notes


def _entries(doc: dict) -> list[dict]:
    managed = (doc.get("metadata") or {}).get("managedFields")
    if not isinstance(managed, list):
        return []
    return [e for e in managed if isinstance(e, dict) and e.get("fieldsType", "FieldsV1") == "FieldsV1"]


def has_managed_fields(doc: dict) -> bool:
    return bool(_entries(doc))


def ownership(doc: dict, field_manager: str | None = None) -> Ownership:
    """Split managedFields into ours (Apply by ``field_manager``, or the one known GitOps manager) and others.

    Without ``field_manager``, ours is the single Apply entry among KNOWN_APPLY_MANAGERS; with none or
    several, ``manager`` is None and nothing should be pruned.
    """
    entries = _entries(doc)
    applies = sorted({str(e.get("manager")) for e in entries if e.get("operation") == "Apply"})
    if field_manager is not None:
        manager: str | None = field_manager if field_manager in applies else None
    else:
        known = [m for m in applies if m in KNOWN_APPLY_MANAGERS]
        manager = known[0] if len(known) == 1 else None
    ours: Owned | None = None
    others: Owned | None = None
    for e in entries:
        tree = parse_fields_v1(e.get("fieldsV1") or {})
        if manager is not None and e.get("manager") == manager and e.get("operation") == "Apply":
            ours = union(ours, tree)
        else:
            others = union(others, tree)
    return Ownership(manager, ours, others, applies)


__all__ = ["KNOWN_APPLY_MANAGERS", "Owned", "Ownership", "canonical", "child", "has_managed_fields",
           "ownership", "parse_element", "parse_fields_v1", "union"]
