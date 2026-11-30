"""Model Context Protocol server over stdio: lets coding agents run blastradius before opening a pull request.

    blastradius mcp

JSON-RPC 2.0, one JSON message per line on stdin/stdout, logs on stderr only. Standard library only.
Tools reuse the CLI analyzers through the COMMANDS table, so results match ``blastradius <command>``.

Security: paths are resolved against the server's working directory and refused when they leave it
(symlinks included), unless BLASTRADIUS_MCP_ALLOW_ANY_PATH=1. Reading stdin (``-``) is refused.
"""

# ruff: noqa: E501
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

import yaml

from . import __version__
from .config import Config
from .model import Severity

SUPPORTED_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
ALLOW_ANY_PATH_ENV = "BLASTRADIUS_MCP_ALLOW_ANY_PATH"

PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS = -32700, -32600, -32601, -32602

# ---------------------------------------------------------------- rule index

# (id, category, description). Mirrors the rule tables in README.md; tests/test_mcp.py checks it
# covers every rule id used in the source. Severity depends on the resource, so it is a range label.
RULES: list[tuple[str, str, str]] = [
    ("TF001", "data-loss", "Delete or replace of a stateful resource (database, bucket, disk, queue, KMS key, secret, PVC, ...), with the attribute that forces replacement"),
    ("TF002", "data-loss", "Safety net removed: deletion protection, final snapshot, backups, PITR, versioning, force_destroy"),
    ("TF003", "downtime", "Replace of a traffic-bearing resource (load balancer, instance, cluster, gateway, CDN) or DNS record deleted"),
    ("TF004", "downtime", "Any other replace or delete, with the reason"),
    ("TF010", "security", "Ingress newly opened to 0.0.0.0/0 or ::/0 (security groups, GCP firewalls, Azure NSGs)"),
    ("TF011", "security", "IAM widened: wildcard actions or principals, admin attachments, owner/editor roles"),
    ("TF012", "security", "Public exposure: publicly accessible databases, weakened S3 public access block, public ACLs, open Cloud SQL"),
    ("TF013", "security", "Encryption at rest or in transit disabled or removed"),
    ("TF014", "reliability", "Audit logging stopped or deleted (CloudTrail, flow logs, Config, GuardDuty), Multi-AZ / HA turned off"),
    ("K8S001", "apply-failure", "Immutable field changed (selectors, volumeClaimTemplates, Job templates, Service clusterIP, PVC spec, roleRef, "
                                         "CloudNativePG storage shrink)"),
    ("K8S002", "data-loss", "PVC, PV, Namespace, CRD, StatefulSet or operator data store (CloudNativePG, Strimzi, ECK, "
                                     "RabbitMQ, MongoDB, MySQL, Percona ...) deleted"),
    ("K8S003", "downtime", "Workload or Service deleted, replicas to 0, Service selector matching no pods, Recreate strategy"),
    ("K8S010", "security", "Privileged containers, hostPath, host namespaces, privilege escalation, root, dangerous capabilities"),
    ("K8S011", "security", "RBAC widened: wildcards, escalate/bind/impersonate, pods/exec, secret reads, cluster-admin or anonymous bindings"),
    ("K8S012", "security", "Service newly exposed (NodePort/LoadBalancer), source ranges removed, NetworkPolicy deleted"),
    ("K8S020", "reliability", "Probes, requests/limits or PodDisruptionBudgets removed; :latest images; grace period 0"),
    ("CFN001", "data-loss", "Stateful resource removed or replaced, with the properties that require recreation"),
    ("CFN002", "data-loss", "Deletion protection, backups or versioning off; DeletionPolicy moved from Retain/Snapshot to Delete"),
    ("CFN003", "downtime", "Traffic-bearing resource replaced or DNS record removed"),
    ("CFN004", "downtime", "Any other replacement or removal"),
    ("CFN005", "apply-failure", "Replacement of a resource with a fixed custom name: CloudFormation cannot create the new one and rolls back"),
    ("CFN010", "security", "Ingress newly opened to the whole internet"),
    ("CFN011", "security", "IAM or resource policy widened"),
    ("CFN012", "security", "Public exposure (publicly accessible database, public S3 ACL, unauthenticated Lambda URL)"),
    ("CFN013", "security", "Encryption at rest or in transit turned off or removed"),
    ("CFN014", "reliability", "Audit logging stopped or deleted, Multi-AZ turned off"),
    ("CFN090", "reliability", "A nested stack's change set was not included, so it was not analyzed"),
    ("PUL001", "data-loss", "Delete or replace of a stateful resource, softened when retainOnDelete or protect is set"),
    ("PUL002", "data-loss", "Safety nets removed (as TF002), or protect/retainOnDelete removed from a stateful resource"),
    ("PUL003", "downtime", "Replace of a traffic-bearing resource, DNS record or entry point deleted"),
    ("PUL004", "downtime", "Any other replace or delete, including unmapped resource types"),
    ("PUL010", "security", "Ingress newly opened to the whole internet (TF010 checks on Pulumi inputs)"),
    ("PUL011", "security", "IAM widened (TF011 checks on Pulumi inputs)"),
    ("PUL012", "security", "Public exposure (TF012 checks on Pulumi inputs)"),
    ("PUL013", "security", "Encryption disabled or removed (TF013 checks on Pulumi inputs)"),
    ("PUL014", "reliability", "Audit logging stopped, Multi-AZ / HA off (TF014 checks on Pulumi inputs)"),
    ("BR001", "data-loss", "Protected resource changed: a resource matched by a protect entry in .blastradius.yml is deleted or replaced (other categories for create/update)"),
    ("BR002", "security", "Change not allowed by policy: a change matched by a deny entry in .blastradius.yml"),
]


def rule_index() -> list[dict[str, str]]:
    return [{"id": rid, "severity": "varies (info to critical, see description)", "category": cat, "description": desc}
            for rid, cat, desc in RULES]


# ---------------------------------------------------------------- tools

_SEVERITY = {"type": "string", "enum": [s.name.lower() for s in Severity],
             "description": "Report blocked=true when any finding is at or above this severity. Default: fail_on from .blastradius.yml, else never."}
_IGNORE = {"type": "array", "items": {"type": "string"},
           "description": "Rules to drop, as RULE or RULE:ADDRESS_GLOB (same syntax as --ignore), for example [\"TF010\", \"TF001:aws_s3_bucket.logs\"]."}
_NO_CONFIG = {"type": "boolean", "description": "Do not read .blastradius.yml from the working directory."}
_COMMON = {"fail_on": _SEVERITY, "ignore": _IGNORE, "no_config": _NO_CONFIG}


def _schema(properties: dict, required: list[str]) -> dict:
    return {"type": "object", "properties": {**properties, **_COMMON}, "required": required, "additionalProperties": False}


TOOLS: list[dict] = [
    {"name": "analyze_terraform_plan",
     "description": "Review Terraform or OpenTofu plan JSON (terraform show -json plan.out) for data loss, downtime, "
                    "failed applies and security widening. Call this before opening a pull request that changes Terraform.",
     "inputSchema": _schema({"paths": {"type": "array", "items": {"type": "string"}, "minItems": 1,
                                       "description": "Plan JSON files, or directories searched for plan JSON, relative to the server's working directory."}},
                            ["paths"])},
    {"name": "analyze_kubernetes",
     "description": "Compare Kubernetes manifests before and after a change and report immutable-field failures, deleted data, "
                    "downtime and security widening. Give base and head (helm template / kustomize build output or plain YAML), "
                    "or give kustomize or helm and let blastradius render the working tree and the same path at base_ref.",
     "inputSchema": _schema({"base": {"type": "string", "description": "Manifests before the change: YAML file or directory. Required unless kustomize or helm is given."},
                             "head": {"type": "string", "description": "Manifests after the change: YAML file or directory. Required unless kustomize or helm is given."},
                             "base_live": {"type": "boolean",
                                           "description": "base is a live export (kubectl get -o yaml, argocd app manifests --source live): server defaults are not reported as changes."},
                             "field_manager": {"type": "string",
                                               "description": "With base_live: the server-side apply field manager that applies these manifests "
                                                              "(argocd-controller, kustomize-controller ...). Auto-detected when omitted."},
                             "kustomize": {"type": "string",
                                           "description": "Kustomize directory to render (kubectl kustomize). Head is the working tree, base is the same directory at base_ref. Replaces base/head."},
                             "helm": {"type": "string",
                                      "description": "Helm chart directory to render (helm template). Head is the working tree, base is the same chart at base_ref. Replaces base/head."},
                             "values": {"type": "array", "items": {"type": "string"}, "description": "With helm: values files (helm -f), read from each side separately."},
                             "set": {"type": "array", "items": {"type": "string"}, "description": "With helm: overrides as key=value (helm --set)."},
                             "release": {"type": "string", "description": "With helm: release name (default: chart directory name)."},
                             "namespace": {"type": "string", "description": "With helm: namespace (helm --namespace)."},
                             "base_ref": {"type": "string",
                                          "description": "With kustomize or helm: git ref to render the base from (default: origin/HEAD if it resolves, else main). A path missing there is an empty base."}},
                            [])},
    {"name": "analyze_cloudformation",
     "description": "Review a CloudFormation or CDK change set (aws cloudformation describe-change-set --include-property-values JSON) "
                    "for replacements, data loss, downtime and security widening.",
     "inputSchema": _schema({"path": {"type": "string", "description": "Change set JSON file."}}, ["path"])},
    {"name": "analyze_pulumi",
     "description": "Review Pulumi previews (pulumi preview --json) for data loss, downtime and security widening.",
     "inputSchema": _schema({"paths": {"type": "array", "items": {"type": "string"}, "minItems": 1,
                                       "description": "Preview JSON files (or engine event JSON lines), or directories searched for them."}},
                            ["paths"])},
    {"name": "list_rules",
     "description": "List every rule id blastradius can report with its category and a one-line description.",
     "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
]


class InvalidParams(Exception):
    """Arguments do not match the tool's input schema (reported as JSON-RPC -32602)."""


class ToolError(Exception):
    """Analysis could not run (reported as a tool result with isError)."""


def _allow_any_path() -> bool:
    return os.environ.get(ALLOW_ANY_PATH_ENV) == "1"


def _check_path(value: str) -> str:
    """Return value if it stays inside the working directory (after resolving symlinks and ..)."""
    if value == "-":
        raise ToolError("reading from stdin ('-') is not supported over MCP; pass a file path")
    if "\0" in value:
        raise ToolError("invalid path")
    if _allow_any_path():
        return value
    root = Path.cwd().resolve()
    target = (root / value).resolve()
    if target != root and root not in target.parents:
        raise ToolError(f"path {value!r} is outside the server working directory; "
                        f"start the server in the repository root (or set {ALLOW_ANY_PATH_ENV}=1)")
    return value


def _str(args: dict, key: str, required: bool = True) -> str | None:
    v = args.get(key)
    if v is None:
        if required:
            raise InvalidParams(f"missing required argument {key!r}")
        return None
    if not isinstance(v, str) or not v:
        raise InvalidParams(f"{key!r} must be a non-empty string")
    return v


def _str_list(args: dict, key: str, required: bool = True) -> list[str]:
    v = args.get(key)
    if v is None:
        if required:
            raise InvalidParams(f"missing required argument {key!r}")
        return []
    if not isinstance(v, list) or not all(isinstance(x, str) and x for x in v) or (required and not v):
        raise InvalidParams(f"{key!r} must be a list of non-empty strings")
    return v


def _bool(args: dict, key: str) -> bool:
    v = args.get(key, False)
    if not isinstance(v, bool):
        raise InvalidParams(f"{key!r} must be a boolean")
    return v


def _command_args(tool: str, args: dict) -> tuple[str, argparse.Namespace]:
    if tool == "analyze_terraform_plan":
        return "terraform", argparse.Namespace(plan=[_check_path(p) for p in _str_list(args, "paths")])
    if tool == "analyze_pulumi":
        return "pulumi", argparse.Namespace(preview=[_check_path(p) for p in _str_list(args, "paths")])
    if tool == "analyze_cloudformation":
        return "cloudformation", argparse.Namespace(changeset=_check_path(_str(args, "path") or ""))
    render = {"kustomize": _str(args, "kustomize", required=False), "helm": _str(args, "helm", required=False),
              "values": _str_list(args, "values", required=False), "set_values": _str_list(args, "set", required=False),
              "release": _str(args, "release", required=False), "namespace": _str(args, "namespace", required=False),
              "base_ref": _str(args, "base_ref", required=False)}
    base, head = _str(args, "base", required=False), _str(args, "head", required=False)
    live = _bool(args, "base_live")
    if render["kustomize"] or render["helm"]:
        if base or head or live:
            raise InvalidParams("kustomize/helm render both sides themselves; do not combine them with base, head or base_live")
        for key in ("kustomize", "helm"):
            if render[key]:
                _check_path(render[key])
        for v in render["values"]:
            _check_path(v)
    else:
        if base is None or head is None:
            raise InvalidParams("pass base and head, or kustomize or helm")
        if any(render.values()):
            raise InvalidParams("values, set, release, namespace and base_ref need kustomize or helm")
        _check_path(base)
        _check_path(head)
    return "kubernetes", argparse.Namespace(base=base, head=head, base_live=live,
                                            field_manager=_str(args, "field_manager", required=False), **render)


def _one_line(text: object, limit: int = 300) -> str:
    s = " ".join(str(text).split())
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _run_analysis(tool: str, args: dict) -> dict:
    from .cli import COMMANDS
    from .report import RenderContext, render_markdown

    ignore = _str_list(args, "ignore", required=False)
    fail_on = _str(args, "fail_on", required=False)
    no_config = _bool(args, "no_config")
    # Validate every argument before touching the filesystem.
    name, namespace = _command_args(tool, args)
    command = next(c for c in COMMANDS if c.name == name)
    try:
        config = Config() if no_config else Config.load(None)
        config.ignore.extend(ignore)
        threshold = Severity.parse(fail_on) if fail_on else config.fail_on
        report = config.apply(command.analyze(namespace))
        markdown = render_markdown(report, RenderContext(title=f"blastradius: {name}"))
    except (OSError, ValueError, yaml.YAMLError) as exc:
        raise ToolError(_one_line(exc)) from None
    structured = report.to_dict()
    structured["blocked"] = bool(threshold is not None and report.exceeds(threshold))
    structured["fail_on"] = threshold.name.lower() if threshold is not None else None
    return {"content": [{"type": "text", "text": markdown}], "structuredContent": structured}


def call_tool(name: str, args: object) -> dict:
    """Run one tool. Raises InvalidParams for unknown tools or bad arguments; analysis failures become isError results."""
    if args is None:
        args = {}
    if not isinstance(args, dict):
        raise InvalidParams("arguments must be an object")
    tool = next((t for t in TOOLS if t["name"] == name), None)
    if tool is None:
        raise InvalidParams(f"unknown tool {name!r}")
    unknown = set(args) - set(tool["inputSchema"]["properties"])
    if unknown:
        raise InvalidParams(f"unexpected arguments: {', '.join(sorted(unknown))}")
    if name == "list_rules":
        rules = rule_index()
        text = "\n".join(f"{r['id']}  {r['category']}  {r['description']}" for r in rules)
        return {"content": [{"type": "text", "text": text}], "structuredContent": {"rules": rules}}
    try:
        return _run_analysis(name, args)
    except ToolError as exc:
        return {"content": [{"type": "text", "text": f"blastradius: error: {exc}"}], "isError": True}
    except InvalidParams:
        raise
    except Exception as exc:  # a crash must not take the server down or look like "risk found"
        print(f"blastradius mcp: internal error in {name}: {type(exc).__name__}: {_one_line(exc)}", file=sys.stderr)
        return {"content": [{"type": "text", "text": f"blastradius: internal error: {type(exc).__name__}: {_one_line(exc, 200)}"}],
                "isError": True}


# ---------------------------------------------------------------- JSON-RPC


def _error(req_id: object, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _initialize(params: dict) -> dict:
    asked = params.get("protocolVersion")
    version = asked if asked in SUPPORTED_VERSIONS else SUPPORTED_VERSIONS[0]
    return {"protocolVersion": version, "capabilities": {"tools": {}},
            "serverInfo": {"name": "blastradius", "version": __version__}}


def _dispatch(method: str, params: dict) -> dict:
    if method == "initialize":
        return _initialize(params)
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": TOOLS}
    if method == "tools/call":
        name = params.get("name")
        if not isinstance(name, str):
            raise InvalidParams("tools/call needs a tool name")
        return call_tool(name, params.get("arguments"))
    raise KeyError(method)


def handle_message(message: object) -> dict | None:
    """One decoded JSON-RPC message in, response dict out (None for notifications and client responses)."""
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return _error(None, INVALID_REQUEST, "invalid request")
    if "method" not in message:
        # A response to something we never sent; ignore it.
        return None if ("result" in message or "error" in message) else _error(None, INVALID_REQUEST, "invalid request")
    method, has_id = message["method"], "id" in message
    req_id = message.get("id")
    id_ok = isinstance(req_id, (str, int)) and not isinstance(req_id, bool)
    if not isinstance(method, str) or (has_id and not id_ok):
        return _error(req_id if id_ok else None, INVALID_REQUEST, "invalid request")
    params = message.get("params", {})
    if not isinstance(params, dict):
        return _error(req_id, INVALID_PARAMS, "params must be an object") if has_id else None
    try:
        result = _dispatch(method, params)
    except KeyError:
        return _error(req_id, METHOD_NOT_FOUND, f"method not found: {method}") if has_id else None
    except InvalidParams as exc:
        return _error(req_id, INVALID_PARAMS, str(exc)) if has_id else None
    return {"jsonrpc": "2.0", "id": req_id, "result": result} if has_id else None


def handle_line(line: str) -> str | None:
    """One line of input in, one line of output (without newline) or None. Batches are answered as arrays."""
    if not line.strip():
        return None
    try:
        message = json.loads(line)
    except json.JSONDecodeError:
        return json.dumps(_error(None, PARSE_ERROR, "parse error"))
    if isinstance(message, list):
        if not message:
            return json.dumps(_error(None, INVALID_REQUEST, "invalid request"))
        replies = [r for r in (handle_message(m) for m in message) if r is not None]
        return json.dumps(replies) if replies else None
    reply = handle_message(message)
    return json.dumps(reply) if reply is not None else None


def serve(stdin: Any = None, stdout: Any = None) -> int:
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    print(f"blastradius mcp {__version__}: serving on stdio, working directory {Path.cwd()}", file=sys.stderr)
    for line in stdin:
        out = handle_line(line)
        if out is not None:
            stdout.write(out + "\n")
            stdout.flush()
    return 0

