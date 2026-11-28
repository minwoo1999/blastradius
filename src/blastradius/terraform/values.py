"""Safe access to plan values.

Findings end up in public pull request comments, so every value that is printed goes through
:func:`describe`. It refuses to print anything Terraform marked sensitive, anything whose attribute
name looks like a secret, and it shortens long strings and collapses nested structures.
Replacement evidence is stricter still (:func:`is_safe_to_print`): a value is shown only for an
allow-list of identifier-like attributes and only when it does not look like a credential.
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
# Substrings that are specific enough to match anywhere in a name.
_SECRET_NAME = re.compile(
    r"password|passwd|passphrase|secret|token|private_?key|privatekey|api_?key|apikey|access_?key|accesskey"
    r"|user_?key|credential|connection|sas_url|sas_token|key_material|kubeconfig|user_data|custom_data"
    r"|client_key|client_certificate|certificate_pem|signing_key|encryption_key|auth_string|cookie|bearer"
    r"|session|private",
    re.IGNORECASE,
)
# Short words that only count as a whole word of the name (url, ConnectionUri, env.X, auth_header).
_SECRET_WORDS = frozenset({
    "url", "urls", "uri", "uris", "dsn", "auth", "authentication", "cert", "certs", "env", "envs",
    "environment", "environments", "environment_variables", "variables", "pwd", "pass", "pin", "otp", "salt",
})
# A name ending in one of these describes a setting rather than holding a value (AuthType, auth_mode).
_DESCRIPTOR_WORDS = frozenset({"type", "mode", "method", "methods", "enabled", "disabled", "required",
                               "protocol", "scheme", "flow", "flows", "version"})
_WORD_SPLIT = re.compile(r"[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])")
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


def _words(name: str) -> list[str]:
    return [w.lower() for w in _WORD_SPLIT.split(name) if w]


def is_secret_name(path: tuple | list) -> bool:
    """True if any step of the path names something that usually holds a secret."""
    for step in path:
        if not isinstance(step, str):
            continue
        if _SECRET_NAME.search(step):
            return True
        words = _words(step)
        if words and words[-1] not in _DESCRIPTOR_WORDS and any(w in _SECRET_WORDS for w in words):
            return True
    return False


# ---- values that may be printed next to a replacement -------------------------------------------
# A replacement can be forced by any attribute, so values are printed only for a short allow-list of
# identifier-like attributes whose values are never secret. Everything else is reported by path only.
_SAFE_LEAF_NAMES = frozenset({
    "engine", "engine_version", "engine_mode", "family", "instance_class", "instance_type", "node_type",
    "machine_type", "vm_size", "sku", "sku_name", "tier", "size", "storage_type", "volume_type",
    "availability_zone", "availability_zones", "zone", "zones", "region", "location", "name", "identifier",
    "bucket", "runtime", "architecture", "architectures", "port", "from_port", "to_port", "protocol",
    "multi_az", "major_version", "version", "image_id", "ami", "subnet_id", "vpc_id", "kms_key_id",
})
_SAFE_LEAF_SUFFIXES = ("_name", "_identifier", "_type", "_class", "_zone", "_zones", "_region", "_version",
                       "_port", "_id", "_ids", "_arn", "_cidr", "_cidrs")
_UNSAFE_LEAF_WORDS = frozenset({"user", "username", "login", "owner", "email", "account", "principal"})
_SAFE_STRING = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._:/,+-]{0,63}$")
_MAX_SAFE_ITEMS = 10


def _leaf_name(path: tuple | list) -> str:
    leaf = next((s for s in reversed(path) if isinstance(s, str)), "")
    return "_".join(_words(leaf))  # EngineVersion -> engine_version, DBInstanceClass -> dbinstance_class


def _safe_leaf(path: tuple | list) -> bool:
    leaf = _leaf_name(path)
    if not leaf or set(leaf.split("_")) & _UNSAFE_LEAF_WORDS:
        return False
    return leaf in _SAFE_LEAF_NAMES or "cidr" in leaf or leaf.endswith(_SAFE_LEAF_SUFFIXES)


_SECRET_VALUE = re.compile(
    r"://[^/\s@]*@"                      # URL with user info: postgres://user:pass@host
    r"|^[a-z][a-z0-9+.-]*://"            # any URL or DSN
    r"|[;\s](password|pwd|accountkey|sharedaccesskey|secret)\s*="  # connection strings
    r"|^(password|pwd|accountkey|server|data source|host)\s*="
    r"|^eyJ[A-Za-z0-9_-]{5,}\."          # JWT
    r"|-----BEGIN"                        # PEM keys and certificates
    r"|^(AKIA|ASIA)[A-Z0-9]{12,}"         # AWS access key ids
    r"|^(gh[pousr]_|github_pat_|xox[abposr]-|sk-|sk_live_|rk_live_|AIza)",  # common API tokens
    re.IGNORECASE,
)
_TOKENISH = re.compile(r"^[A-Za-z0-9+/_=-]{24,}$")  # long unbroken base64/hex-like strings


def looks_secret_value(value: Any) -> bool:
    """True for strings that look like credentials regardless of the attribute name."""
    if isinstance(value, str):
        text = value.strip()
        if _SECRET_VALUE.search(text):
            return True
        return bool(_TOKENISH.match(text)) and any(c.isdigit() for c in text) and any(c.isalpha() for c in text)
    if isinstance(value, list):
        return any(looks_secret_value(v) for v in value)
    if isinstance(value, dict):
        return any(looks_secret_value(v) for v in value.values())
    return False


def _safe_scalar(value: Any) -> bool:
    if value is None or value is MISSING or isinstance(value, (bool, int, float)):
        return True
    return isinstance(value, str) and bool(_SAFE_STRING.match(value)) and not looks_secret_value(value)


def is_safe_to_print(path: tuple | list, value: Any) -> bool:
    """Whether a replacement-forcing value may appear in a report.

    Numbers and booleans are always fine unless the path names a secret. Strings (and short lists of
    them) are printed only for allow-listed identifier-like attributes and when they look harmless.
    """
    if is_secret_name(path):
        return False
    if value is None or value is MISSING or isinstance(value, (bool, int, float)):
        return True
    if not _safe_leaf(path):
        return False
    if isinstance(value, list):
        return len(value) <= _MAX_SAFE_ITEMS and all(
            _safe_scalar(v) and not isinstance(v, (list, dict)) for v in value)
    return _safe_scalar(value)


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


_LABEL_UNSAFE = re.compile(r"[^A-Za-z0-9 _.:/-]+")


def safe_label(text: str, limit: int = 40) -> str:
    """User-chosen labels (policy Sids and the like) reduced to plain characters before printing."""
    return truncate(_LABEL_UNSAFE.sub("", text).strip(), limit)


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
