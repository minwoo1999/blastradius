"""Load rendered Kubernetes manifests from files, directories or stdin."""

from __future__ import annotations

import json
import sys
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

import yaml

MANIFEST_SUFFIXES = (".yaml", ".yml", ".json")
MAX_NODES = 200_000   # per document, after alias expansion
MAX_DEPTH = 200


def load_manifests(path: str) -> list[dict]:
    """Return every Kubernetes object found at ``path``.

    ``path`` may be a YAML/JSON file, a directory (searched recursively for
    ``*.yaml``, ``*.yml`` and ``*.json`` in sorted order) or ``-`` for stdin.
    Empty documents, non-mapping documents and documents without ``kind`` or
    ``metadata.name`` are skipped; ``kind: List`` documents are expanded.
    """
    if path == "-":
        return list(_objects(_parse(sys.stdin.read(), "<stdin>", json_only=False)))
    root = Path(path)
    if not root.exists():
        raise FileNotFoundError(f"manifest path not found: {path}")
    files = [root] if root.is_file() else _manifest_files(root)
    docs: list[dict] = []
    for file in files:
        try:
            text = file.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"{file}: not UTF-8 text: {exc}") from exc
        docs.extend(_objects(_parse(text, str(file), json_only=file.suffix == ".json")))
    return docs


def parse_manifests(text: str, name: str) -> list[dict]:
    """Return every Kubernetes object in a YAML stream, such as ``kubectl kustomize`` or ``helm template`` output."""
    return list(_objects(_parse(text, name, json_only=False)))


def _manifest_files(root: Path) -> list[Path]:
    found = []
    for p in root.rglob("*"):
        rel = p.relative_to(root)
        if any(part.startswith(".") for part in rel.parts):
            continue
        if p.is_file() and p.suffix.lower() in MANIFEST_SUFFIXES:
            found.append(p)
    return sorted(found, key=lambda p: p.relative_to(root).as_posix())


def _parse(text: str, name: str, json_only: bool) -> list[Any]:
    if json_only:
        try:
            docs = [json.loads(text)] if text.strip() else []
        except json.JSONDecodeError as exc:
            raise ValueError(f"{name}: invalid JSON: {exc}") from exc
        except RecursionError as exc:
            raise ValueError(f"{name}: JSON nested too deeply") from exc
        for doc in docs:
            _check_size(doc, name)
        return docs
    try:
        docs = list(yaml.safe_load_all(text))
    except yaml.YAMLError as exc:
        raise ValueError(f"{name}: invalid YAML: {exc}") from exc
    except RecursionError as exc:
        raise ValueError(f"{name}: YAML nested too deeply") from exc
    for i, doc in enumerate(docs, 1):
        _check_size(doc, f"{name} (document {i})")
    return docs


def _check_size(doc: Any, name: str) -> None:
    """Reject documents that expand to too many nodes (YAML alias bombs, self-referencing aliases) or nest
    deeper than any real manifest. Counting stops at the limit, so the check itself stays cheap."""
    count = 0
    stack: list[tuple[Any, int]] = [(doc, 0)]
    while stack:
        node, depth = stack.pop()
        count += 1
        if count > MAX_NODES:
            raise ValueError(f"{name}: document expands to more than {MAX_NODES} nodes "
                             "(YAML aliases or an oversized manifest); refusing to analyze it")
        if depth > MAX_DEPTH:
            raise ValueError(f"{name}: document is nested deeper than {MAX_DEPTH} levels")
        if isinstance(node, dict):
            stack.extend((v, depth + 1) for v in node.values())
        elif isinstance(node, list):
            stack.extend((v, depth + 1) for v in node)


def _objects(docs: Iterable[Any]) -> Iterator[dict]:
    for doc in docs:
        if isinstance(doc, list):
            yield from _objects(doc)
            continue
        if not isinstance(doc, dict):
            continue
        kind = doc.get("kind")
        if isinstance(kind, str) and kind.endswith("List") and isinstance(doc.get("items"), list):
            yield from _objects(doc["items"])
            continue
        meta = doc.get("metadata")
        name = meta.get("name") if isinstance(meta, dict) else None
        if not (isinstance(kind, str) and kind and isinstance(name, str) and name):
            continue
        yield doc
