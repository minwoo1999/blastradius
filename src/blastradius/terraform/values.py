"""Safe access to plan values.

Findings end up in public pull request comments, so every value that is printed goes through
:func:`describe`. It refuses to print anything Terraform marked sensitive, anything whose attribute
name looks like a secret, and it shortens long strings and collapses nested structures.
"""

from __future__ import annotations

import json
import re
from typing import Any

MISSING: Any = type("Missing", (), {"__repr__": lambda self: "MISSING", "__bool__": lambda self: False})()

MAX_VALUE_LEN = 80
REDACTED = "(sensitive)"
UNKNOWN = "(known after apply)"

# Attribute names whose values are never printed, even when the provider forgot to mark them sensitive.
_SECRET_NAME = re.compile(
    r"password|passwd|passphrase|secret|token|private_key|privatekey|api_key|apikey|access_key"
    r"|credential|connection_string|sas_url|sas_token|key_material|kubeconfig|user_data|custom_data"
    r"|client_key|client_certificate|certificate_pem|signing_key|encryption_key|auth_string",
    re.IGNORECASE,
)
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")


def get_path(obj: Any, path: tuple | list) -> Any:
    """Follow a Terraform attribute path (strings for keys, ints for list indexes)."""
    node = obj
    for step in path:
        if isinstance(node, dict) and isinstance(step, str):
            if step not in node:
                return MISSING
            node = node[step]
        elif isinstance(node, list) and isinstance(step, int):
            if not -len(node) <= step < len(node):
                return MISSING
            node = node[step]
        else:
            return MISSING
    return node


def _any_true(node: Any) -> bool:
    if node is True:
        return True
    if isinstance(node, dict):
        return any(_any_true(v) for v in node.values())
    if isinstance(node, list):
        return any(_any_true(v) for v in node)
    return False


def marked_at(tree: Any, path: tuple | list, *, include_children: bool = True) -> bool:
    """True if a mask tree (``*_sensitive`` / ``after_unknown``) marks ``path``.

    A mask of ``true`` on any ancestor covers the whole subtree. With ``include_children`` a mark
    anywhere below ``path`` also counts, which is what we want before printing a container.
    """
    node = tree
    for step in path:
        if node is True:
            return True
        if isinstance(node, dict) and isinstance(step, str):
            node = node.get(step)
        elif isinstance(node, list) and isinstance(step, int) and -len(node) <= step < len(node):
            node = node[step]
        else:
            return False
    return _any_true(node) if include_children else node is True


def is_secret_name(path: tuple | list) -> bool:
    return any(isinstance(step, str) and _SECRET_NAME.search(step) for step in path)


def render_path(path: tuple | list) -> str:
    """["ingress", 0, "cidr_blocks"] -> ingress[0].cidr_blocks"""
    out = ""
    for step in path:
        if isinstance(step, int):
            out += f"[{step}]"
        elif isinstance(step, str) and _IDENT.match(step):
            out += f".{step}" if out else step
        else:
            out += f"[{json.dumps(str(step))}]"
    return out or "(root)"


def truncate(text: str, limit: int = MAX_VALUE_LEN) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def format_value(value: Any) -> str:
    """Short, single-line rendering of a value that is already known to be safe to print."""
    if value is MISSING or value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        # Backticks would break the code spans the markdown renderer puts around evidence.
        return truncate(json.dumps(value.replace("`", "'"), ensure_ascii=False))
    if isinstance(value, list):
        if all(v is None or isinstance(v, (str, int, float, bool)) for v in value):
            return truncate(json.dumps(value, ensure_ascii=False, separators=(",", ":")))
        return f"[{len(value)} items]"
    if isinstance(value, dict):
        return f"{{{len(value)} keys}}"
    return truncate(str(value))
