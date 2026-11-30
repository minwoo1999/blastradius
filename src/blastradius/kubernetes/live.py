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


def predict(live_docs: list[dict], head_docs: list[dict]) -> tuple[list[dict], list[dict], list[str]]:
    """Return (base, predicted head, notes) for a live base.

    Objects only in live stay as they are (the change deletes or prunes them); objects only in the
    manifests are creates. Paired objects get the predicted head described in the module docstring.
    """
    live_by_key: dict[ObjectKey, dict] = {object_key(d): copy.deepcopy(d) for d in live_docs}
    loose = {k.loose: k for k in live_by_key}
    notes: list[str] = []
    masked: list[str] = []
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
        merged = _merge(live, doc, _last_applied(live))
        merged["apiVersion"], merged["kind"] = doc.get("apiVersion"), doc.get("kind")
        predicted.append(merged)
    if masked:
        notes.append("Secret values are masked in the live export and were not compared: " + ", ".join(masked))
    return list(live_by_key.values()), predicted, notes


__all__ = ["LAST_APPLIED", "predict"]
