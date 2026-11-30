"""Use live cluster objects as the base side (GitOps: Argo CD, Flux).

Rendered manifests and live objects are not comparable as they are: the API server
fills in defaults (``clusterIP``, ``protocol: TCP``, ``revisionHistoryLimit`` ...),
so a plain diff reports every defaulted field as "removed by this change". Instead
the head side is turned into a prediction of the object after ``kubectl apply``:

* fields the rendered manifest sets win;
* fields it does not set keep their live value (defaults, controller-set fields);
* fields recorded in ``kubectl.kubernetes.io/last-applied-configuration`` but no
  longer in the manifest are removed, the way client-side apply removes them;
* list items are matched by ``name`` (containers, env, volumes, ports with names),
  else by position when both lists have the same length, else the manifest's list
  replaces the live one.

Server-side apply (Argo CD ``ServerSideApply=true``, Flux, ``kubectl apply --server-side``) writes no
last-applied annotation; ownership is in ``metadata.managedFields`` instead (see ``managed.py``). When
an object has no annotation, or ``field_manager`` names our manager, the prediction follows
server-side apply:

* fields our manager owned that the manifest no longer sets are removed, unless another manager
  also owns them (they stay, owned by that manager);
* fields another manager owns that the manifest sets take the manifest's value (Argo CD and Flux
  apply with force);
* list items are matched by the keys managedFields records (``k:{"containerPort":8080,"protocol":"TCP"}``),
  set items by value; items only other managers own (an injected sidecar) stay.

When several known GitOps managers applied the same object, ours is unknown: nothing is pruned and
a note lists the managers.

Argo CD masks Secret values (``+++++++``) in ``argocd app manifests --source live``.
Masked values are treated as unknown and copied from head, so they never show up as
a change, and a note says the Secret values were not compared.

Live objects are read from a file exported beforehand; blastradius never talks to
the cluster, so the GitHub Action needs no cluster credentials.
"""

from __future__ import annotations

import copy
import json
import re
from typing import cast

from .managed import Owned, canonical, child, has_managed_fields, ownership
from .objects import ObjectKey, object_key

LAST_APPLIED = "kubectl.kubernetes.io/last-applied-configuration"
_MASKED = re.compile(r"^\+{4,}$")
_MISSING = object()


def _merge(live: object, head: object, applied: object) -> object:
    if isinstance(live, dict) and isinstance(head, dict):
        out = {k: copy.deepcopy(v) for k, v in live.items()}
        prev = applied if isinstance(applied, dict) else {}
        for key in prev:
            if key not in head and key in out:  # applied before, gone from the manifest now
                kept = _prune(out[key], prev[key])
                if kept is _MISSING:
                    del out[key]
                else:
                    out[key] = kept
        for key, value in head.items():
            out[key] = _merge(live.get(key, _MISSING), value, prev.get(key, _MISSING))
        return out
    if isinstance(live, list) and isinstance(head, list):
        return _merge_list(live, head, applied if isinstance(applied, list) else [])
    return copy.deepcopy(head)


def _prune(live: object, applied: object) -> object:
    """What apply leaves of ``live`` when the manifest drops a field it applied before.

    Only what was applied is removed: in a map, keys another writer added (controllers, defaults,
    ``deployment.kubernetes.io/revision``) stay. Anything else goes entirely (_MISSING).
    """
    if not (isinstance(live, dict) and isinstance(applied, dict)):
        return _MISSING
    out = {}
    for key, value in live.items():
        if key not in applied:
            out[key] = value
            continue
        kept = _prune(value, applied[key])
        if kept is not _MISSING:
            out[key] = kept
    return out if out else _MISSING


def _named(items: list) -> bool:
    return bool(items) and all(isinstance(i, dict) and isinstance(i.get("name"), str) for i in items)


def _merge_list(live: list, head: list, applied: list) -> list:
    if _named(live) and _named(head):
        by_name = {i["name"]: i for i in live}
        prev = {i["name"]: i for i in applied if isinstance(i, dict) and "name" in i}
        return [_merge(by_name.get(i["name"], _MISSING), i, prev.get(i["name"], _MISSING)) for i in head]
    if len(live) == len(head):
        prev = applied if len(applied) == len(head) else [_MISSING] * len(head)
        return [_merge(lv, hv, pv) for lv, hv, pv in zip(live, head, prev, strict=True)]
    return copy.deepcopy(head)


# ---------------------------------------------------------------- server-side apply

_KEY_DEFAULTS = {"protocol": "TCP"}  # ports are keyed by containerPort+protocol; protocol defaults to TCP


def _merge_ssa(live: object, head: object, ours: Owned | None, others: Owned | None) -> object:
    if isinstance(live, dict) and isinstance(head, dict):
        out = {k: copy.deepcopy(v) for k, v in live.items()}
        for key in live:
            mine = child(ours, ("f", key))
            if key in head or mine is None:
                continue
            kept = _prune_ssa(out[key], mine, child(others, ("f", key)))
            if kept is _MISSING:
                del out[key]
            else:
                out[key] = kept
        for key, value in head.items():
            pe = ("f", key)
            out[key] = _merge_ssa(live.get(key, _MISSING), value, child(ours, pe), child(others, pe))
        return out
    if isinstance(live, list) and isinstance(head, list):
        return _merge_list_ssa(live, head, ours, others)
    return copy.deepcopy(head)


def _key_sets(*nodes: Owned | None) -> list[tuple[str, ...]]:
    seen: list[tuple[str, ...]] = []
    for node in nodes:
        for key in node.keys() if node else []:
            fields = tuple(sorted(key))
            if fields not in seen:
                seen.append(fields)
    return seen


def _item_key(item: object, key_sets: list[tuple[str, ...]]) -> tuple | None:
    """The ``k:`` element of an associative-list item, filling defaulted key fields (protocol: TCP)."""
    if not isinstance(item, dict):
        return None
    for fields in key_sets:
        values = {f: item.get(f, _KEY_DEFAULTS.get(f, _MISSING)) for f in fields}
        if all(v is not _MISSING for v in values.values()):
            return ("k", canonical(values))
    return None


def _element(item: object, index: int, kinds: set[str], key_sets: list[tuple[str, ...]]) -> tuple | None:
    if "k" in kinds:
        return _item_key(item, key_sets)
    if "v" in kinds:
        return ("v", canonical(item))
    if "i" in kinds:
        return ("i", index)
    return None


def _merge_list_ssa(live: list, head: list, ours: Owned | None, others: Owned | None) -> list:
    if ours is None and others is None:  # nothing recorded for this list: match it like client-side apply
        return _merge_list(live, head, [])
    kinds = (ours.kinds() if ours else set()) | (others.kinds() if others else set())
    if not kinds:  # owned as a whole (atomic list such as args): the manifest replaces it
        return copy.deepcopy(head)
    if "i" in kinds and not kinds & {"k", "v"}:
        if len(live) != len(head):
            return copy.deepcopy(head)
        return [_merge_ssa(lv, hv, child(ours, ("i", n)), child(others, ("i", n)))
                for n, (lv, hv) in enumerate(zip(live, head, strict=True))]
    key_sets = _key_sets(ours, others)
    live_by_pe: dict[tuple, object] = {}
    for n, item in enumerate(live):
        pe = _element(item, n, kinds, key_sets)
        if pe is not None:
            live_by_pe.setdefault(pe, item)
    out: list = []
    used: set[tuple] = set()
    for n, item in enumerate(head):
        pe = _element(item, n, kinds, key_sets)
        if pe is None or pe not in live_by_pe:
            out.append(copy.deepcopy(item))
            continue
        used.add(pe)
        out.append(_merge_ssa(live_by_pe[pe], item, child(ours, pe), child(others, pe)))
    for n, item in enumerate(live):  # live items the manifest no longer lists
        pe = _element(item, n, kinds, key_sets)
        if pe is not None and pe in used:
            continue
        kept = _prune_ssa(copy.deepcopy(item), child(ours, pe) if pe else None, child(others, pe) if pe else None)
        if kept is not _MISSING:
            out.append(kept)
    return out


def _prune_ssa(live: object, mine: Owned | None, others: Owned | None) -> object:
    """What server-side apply leaves of ``live`` when the manifest drops a path our manager owned.

    Paths we owned go unless another manager owns them too; paths we never owned stay (the API server
    adds back "dangling" children of a removed parent).
    """
    if mine is None:
        return live
    if isinstance(live, dict) and mine.children:
        out = {}
        for key, value in live.items():
            pe = ("f", key)
            kept = _prune_ssa(value, child(mine, pe), child(others, pe))
            if kept is not _MISSING:
                out[key] = kept
        return out if out or (others is not None and others.member) else _MISSING
    if isinstance(live, list) and mine.children:
        kinds = mine.kinds() | (others.kinds() if others else set())
        key_sets = _key_sets(mine, others)
        items = []
        for n, item in enumerate(live):
            pe = _element(item, n, kinds, key_sets)
            kept = _prune_ssa(item, child(mine, pe) if pe else None, child(others, pe) if pe else None)
            if kept is not _MISSING:
                items.append(kept)
        return items if items or (others is not None and others.member) else _MISSING
    # a scalar, or a map/list owned as a whole
    if mine.member and others is None:
        return _MISSING
    return live


def _last_applied(doc: dict) -> object:
    raw = ((doc.get("metadata") or {}).get("annotations") or {}).get(LAST_APPLIED)
    if not isinstance(raw, str):
        return _MISSING
    try:
        return json.loads(raw)
    except ValueError:
        return _MISSING


def _unmask_secret(live: dict, head: dict) -> bool:
    """Replace masked live Secret values with head's; True when anything was masked."""
    masked = False
    for field in ("data", "stringData"):
        values = live.get(field)
        if not isinstance(values, dict):
            continue
        new = head.get(field) if isinstance(head.get(field), dict) else {}
        for key, value in list(values.items()):
            if isinstance(value, str) and _MASKED.match(value):
                masked = True
                if key in new:
                    values[key] = new[key]
    return masked


def predict(live_docs: list[dict], head_docs: list[dict],
            field_manager: str | None = None) -> tuple[list[dict], list[dict], list[str]]:
    """Return (base, predicted head, notes) for a live base.

    Objects only in live stay as they are (the change deletes or prunes them); objects only in the
    manifests are creates. Paired objects get the predicted head described in the module docstring:
    client-side apply when the live object has a last-applied annotation and ``field_manager`` is
    not given, server-side apply from managedFields otherwise.
    """
    live_by_key: dict[ObjectKey, dict] = {object_key(d): copy.deepcopy(d) for d in live_docs}
    loose = {k.loose: k for k in live_by_key}
    notes: list[str] = []
    masked: list[str] = []
    ambiguous: dict[tuple[str, ...], list[str]] = {}
    unowned: list[str] = []
    no_managed: list[str] = []
    predicted: list[dict] = []
    for doc in head_docs:
        key = object_key(doc)
        live_key = key if key in live_by_key else loose.get(key.loose)
        live = live_by_key.get(live_key) if live_key else None
        if live is None:
            predicted.append(doc)
            continue
        if key.kind == "Secret" and _unmask_secret(live, doc):
            masked.append(key.address)
        applied = _last_applied(live)
        if field_manager is None and applied is not _MISSING:
            merged = _merge(live, doc, applied)
        elif has_managed_fields(live):
            owners = ownership(live, field_manager)
            if owners.manager is None and field_manager is not None:
                unowned.append(key.address)
            elif owners.manager is None and owners.apply_managers:
                ambiguous.setdefault(tuple(owners.apply_managers), []).append(key.address)
            merged = _merge_ssa(live, doc, owners.ours, owners.others)
        else:
            if field_manager is not None:
                no_managed.append(key.address)
            merged = _merge(live, doc, applied)
        merged = cast(dict, merged)
        merged["apiVersion"], merged["kind"] = doc.get("apiVersion"), doc.get("kind")
        predicted.append(merged)
    if masked:
        notes.append("Secret values are masked in the live export and were not compared: " + ", ".join(masked))
    for managers, addresses in ambiguous.items():
        notes.append(f"Server-side apply manager is ambiguous (Apply by {', '.join(managers)}), so fields "
                     f"dropped from the manifests were not pruned; pass --field-manager to choose: "
                     + ", ".join(addresses))
    if unowned:
        notes.append(f"No server-side apply entry by field manager {field_manager!r}, so fields dropped from "
                     "the manifests were not pruned: " + ", ".join(unowned))
    if no_managed:
        notes.append("--field-manager was given but the live export has no managedFields (kubectl get needs "
                     "--show-managed-fields); these followed last-applied or were not pruned: "
                     + ", ".join(no_managed))
    return list(live_by_key.values()), predicted, notes


__all__ = ["LAST_APPLIED", "predict"]
