"""Run the Terraform attribute, network and IAM rules on bridged Pulumi resources.

pulumi-aws, pulumi-gcp and pulumi-azure are generated from the Terraform providers. Their inputs are
the Terraform attributes with two systematic differences, which are undone here:

* names are camelCase (``skipFinalSnapshot``) instead of snake_case (``skip_final_snapshot``), and a
  few list blocks are pluralized (``allows``, ``securityRules``, ``grants``, ``inlinePolicies``);
* blocks limited to one item (``maxItemsOne``) are plain objects, where Terraform JSON has a list
  with one element (``pointInTimeRecovery: {enabled: true}`` vs ``point_in_time_recovery[0].enabled``).

The findings are then put back into Pulumi terms: TF ids become PUL ids, attribute names in titles,
evidence and fixes are written in camelCase, and Terraform-only advice is replaced.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from ..model import Finding
from ..terraform.checks import run_attribute_checks, run_delete_checks
from ..terraform.exposure import public_exposure
from ..terraform.iam import iam_widening
from ..terraform.network import world_ingress
from ..terraform.plan import PlannedChange
from .preview import PulumiChange, _snake

# Pluralized list blocks: Pulumi name -> Terraform name. Verified against the Pulumi registry pages of
# gcp.compute.Firewall, azure.network.NetworkSecurityGroup, aws.s3.Bucket / BucketAcl and aws.iam.Role.
FIELD_RENAMES: dict[str, str] = {
    "allows": "allow",
    "denies": "deny",
    "securityRules": "security_rule",
    "grants": "grant",
    "inlinePolicies": "inline_policy",
}
_TF_NAMES_BACK = {v: k for k, v in FIELD_RENAMES.items()}

TF_RULES: tuple[Callable[[PlannedChange], list[Finding]], ...] = (
    run_attribute_checks,  # PUL002, PUL012, PUL013, PUL014
    run_delete_checks,     # PUL002, PUL012, PUL013, PUL014 (control resources deleted)
    world_ingress,         # PUL010
    iam_widening,          # PUL011
    public_exposure,       # PUL012
)


def _key(name: str) -> str:
    return FIELD_RENAMES.get(name) or _snake(name)


def to_terraform(node: Any, wrapped: set[str]) -> Any:
    """Pulumi inputs (or a mask tree) in Terraform's shape; records which keys were wrapped in a list."""
    if isinstance(node, dict):
        out = {}
        for k, v in node.items():
            name = _key(str(k))
            converted = to_terraform(v, wrapped)
            if isinstance(v, dict):
                # An object under a key is a one-item block in Terraform JSON. Maps such as tags are
                # wrapped too; no rule reads through them.
                converted = [converted]
                wrapped.add(name)
            out[name] = converted
        return out
    if isinstance(node, list):
        return [to_terraform(v, wrapped) for v in node]
    return node


def _union(a: Any, b: Any) -> Any:
    """Merge two mask trees (True wins)."""
    if a is True or b is True:
        return True
    if isinstance(a, dict) and isinstance(b, dict):
        return {k: _union(a.get(k), b.get(k)) for k in a.keys() | b.keys()}
    if isinstance(a, list) and isinstance(b, list):  # both masks come from the same inputs
        return [_union(x, y) for x, y in zip(a, b, strict=True)]
    return a or b


def planned_change(ch: PulumiChange) -> tuple[PlannedChange, set[str]]:
    wrapped: set[str] = set()

    def side(s: Any) -> tuple[Any, Any, Any]:
        if s is None:
            return None, {}, {}
        return (to_terraform(s.inputs, wrapped), to_terraform(s.secret, wrapped) or {},
                to_terraform(s.unknown, wrapped) or {})

    before, before_secret, _ = side(ch.old)
    after, after_secret, after_unknown = side(ch.new)
    # A secret's value is not in the preview, so the rules treat it like a value known only after apply.
    after_unknown = _union(after_unknown, after_secret)
    actions = {"create": ("create",), "delete": ("delete",), "update": ("update",),
               "replace": ("delete", "create") if ch.delete_first else ("create", "delete")}.get(ch.action, ("no-op",))
    return PlannedChange(
        address=ch.address, type=ch.tf_type, provider=ch.type.split(":", 1)[0], action=ch.action, actions=actions,
        before=before, after=after, after_unknown=after_unknown, before_sensitive=before_secret,
        after_sensitive=after_secret,
    ), wrapped


# ---- back to Pulumi terms ------------------------------------------------------------------------
_SNAKE_WORD = re.compile(r"\b[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b")
_ASSIGN = re.compile(r"\b([A-Za-z][A-Za-z0-9.]*) = ")
_INDEX = re.compile(r"\b([a-z][a-z0-9_]*)\[0\]")
_PHRASES = (
    ("Review the rendered policy in the plan output, or build it from values known at plan time (for example "
     "aws_iam_policy_document with static inputs).",
     "Review the policy after the update, or build it from values known at preview time (for example "
     "aws.iam.getPolicyDocument with static inputs)."),
    ("move it with a moved block if you are refactoring", "keep it with an alias if you are refactoring"),
    (" will be destroyed", " will be deleted"),
)


def _camel(name: str) -> str:
    if name in _TF_NAMES_BACK:
        return _TF_NAMES_BACK[name]
    head, *rest = name.split("_")
    return head + "".join(w[:1].upper() + w[1:] for w in rest)


def pulumi_text(text: str, ch: PulumiChange) -> str:
    """Rewrite free text from a Terraform rule: type names, attribute names and HCL assignments."""
    if not text:
        return text
    if ch.tf_type:
        text = re.sub(rf"\b{re.escape(ch.tf_type)}\b", ch.type, text)
    for old, new in _PHRASES:
        text = text.replace(old, new)
    text = text.replace("Terraform", "Pulumi")
    text = _SNAKE_WORD.sub(lambda m: _camel(m.group(0)), text)
    return _ASSIGN.sub(r"\1: ", text)


def pulumi_evidence(line: str, ch: PulumiChange, wrapped: set[str]) -> str:
    """Rewrite the attribute path that starts an evidence line; values and labels after it are left alone."""
    if ch.tf_type:
        line = re.sub(rf"\b{re.escape(ch.tf_type)}\b", ch.type, line)
    for old, new in _PHRASES:
        line = line.replace(old, new)
    path, space, rest = line.partition(" ")
    if path.endswith(":"):
        path, rest = path[:-1], ":" + space + rest
        space = ""
    path = _INDEX.sub(lambda m: m.group(1) if m.group(1) in wrapped else m.group(0), path)
    path = re.sub(r"\b[a-z][a-z0-9_]*\b",
                  lambda m: _camel(m.group(0)) if "_" in m.group(0) or m.group(0) in _TF_NAMES_BACK else m.group(0),
                  path)
    return path + space + rest


def terraform_findings(ch: PulumiChange) -> list[Finding]:
    """Findings from the Terraform rules for a bridged resource, in Pulumi terms."""
    if not ch.bridged or not ch.tf_type or ch.action not in ("create", "update", "replace", "delete"):
        return []
    planned, wrapped = planned_change(ch)
    out: list[Finding] = []
    for rule in TF_RULES:
        for f in rule(planned):
            f.rule_id = "PUL" + f.rule_id[2:]
            f.title = pulumi_text(f.title, ch)
            f.detail = pulumi_text(f.detail, ch)
            f.remediation = pulumi_text(f.remediation, ch)
            f.evidence = [pulumi_evidence(e, ch, wrapped) for e in f.evidence]
            out.append(f)
    return out
