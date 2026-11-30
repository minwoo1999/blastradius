"""protect (BR001) and deny (BR002) policies in .blastradius.yml."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from blastradius.cli import main
from blastradius.config import Config
from blastradius.model import Finding, Report, ResourceChange, Severity

FIX = Path(__file__).parent / "fixtures"
TF = str(FIX / "terraform")
K8S = FIX / "kubernetes"


def _cfg(tmp_path, text: str) -> str:
    path = tmp_path / "cfg.yml"
    path.write_text(text)
    return str(path)


def _run(capsys, args: list[str]) -> tuple[int, list[dict]]:
    code = main([*args, "--format", "json"])
    return code, json.loads(capsys.readouterr().out)["findings"]


def _policy(findings: list[dict]) -> list[dict]:
    return [f for f in findings if f["rule_id"].startswith("BR")]


# ---------------------------------------------------------------- per source

def test_terraform_protect_address_default_actions_and_reason(tmp_path, capsys):
    cfg = _cfg(tmp_path, 'protect:\n  - address: "aws_db_instance.*"\n    reason: "Orders database; restore takes 4h"\n')
    _, findings = _run(capsys, ["terraform", f"{TF}/rds_replace.json", "--config", cfg])
    [f] = _policy(findings)
    assert (f["rule_id"], f["severity"], f["category"]) == ("BR001", "critical", "data-loss")
    assert f["address"] == "aws_db_instance.orders"
    assert "Orders database; restore takes 4h" in f["detail"]
    assert f["evidence"]  # the change's own reasons


def test_terraform_default_actions_skip_update_and_create(tmp_path, capsys):
    cfg = _cfg(tmp_path, 'protect:\n  - type: "aws_iam_*"\n')
    _, findings = _run(capsys, ["terraform", f"{TF}/iam_wildcard.json", "--config", cfg])
    assert _policy(findings) == []  # only creates and updates in this plan


def test_terraform_deny_type_glob_and_severity(tmp_path, capsys):
    cfg = _cfg(tmp_path, 'deny:\n  - type: "aws_iam_*"\n    actions: [create, update]\n    reason: "Platform team"\n')
    _, findings = _run(capsys, ["terraform", f"{TF}/iam_wildcard.json", "--config", cfg])
    hits = _policy(findings)
    assert {f["address"] for f in hits} == {"aws_iam_policy.admin", "aws_iam_role_policy.app", "aws_iam_role.app",
                                            "aws_iam_role_policy_attachment.admin", "aws_iam_policy.generated"}
    assert {(f["rule_id"], f["severity"], f["category"]) for f in hits} == {("BR002", "high", "security")}
    assert all("Platform team" in f["detail"] for f in hits)


def test_cloudformation_type_match(tmp_path, capsys):
    cfg = _cfg(tmp_path, 'protect:\n  - type: "AWS::RDS::*"\n    severity: high\n')
    _, findings = _run(capsys, ["cloudformation", str(FIX / "cloudformation/rds_engine_replace.json"), "--config", cfg])
    [f] = _policy(findings)
    assert (f["address"], f["severity"], f["category"]) == ("OrdersDb1A2B3C4D", "high", "data-loss")
    assert "Engine" in f["evidence"]


def test_pulumi_type_match(tmp_path, capsys):
    cfg = _cfg(tmp_path, 'protect:\n  - type: "aws:rds/*"\n')
    _, findings = _run(capsys, ["pulumi", str(FIX / "pulumi/rds_replace.json"), "--config", cfg])
    [f] = _policy(findings)
    assert f["address"] == "aws:rds/instance:Instance::orders"


def test_kubernetes_kind_and_address(tmp_path, capsys):
    base, head = str(K8S / "pvc_deleted/base"), str(K8S / "pvc_deleted/head")
    by_kind = _cfg(tmp_path, 'protect:\n  - type: PersistentVolumeClaim\n    address: "PersistentVolumeClaim/shop/*"\n')
    _, findings = _run(capsys, ["kubernetes", "--base", base, "--head", head, "--config", by_kind])
    assert [f["address"] for f in _policy(findings)] == ["PersistentVolumeClaim/shop/uploads"]
    other_ns = _cfg(tmp_path, 'protect:\n  - type: PersistentVolumeClaim\n    address: "PersistentVolumeClaim/payments/*"\n')
    _, findings = _run(capsys, ["kubernetes", "--base", base, "--head", head, "--config", other_ns])
    assert _policy(findings) == []  # type matches, address does not: both must match


def test_kubernetes_deny_update(tmp_path, capsys):
    cfg = _cfg(tmp_path, 'deny:\n  - type: DaemonSet\n    actions: [update]\n')
    d = K8S / "privileged_added"
    _, findings = _run(capsys, ["kubernetes", "--base", str(d / "base"), "--head", str(d / "head"), "--config", cfg])
    [f] = _policy(findings)
    assert f["address"] == "DaemonSet/observability/log-agent"


def test_noop_changes_never_match(tmp_path, capsys):
    cfg = _cfg(tmp_path, 'deny:\n  - type: "*"\n')
    base, head = str(K8S / "pvc_deleted/base"), str(K8S / "pvc_deleted/head")
    _, findings = _run(capsys, ["kubernetes", "--base", base, "--head", head, "--config", cfg])
    assert [f["address"] for f in _policy(findings)] == ["PersistentVolumeClaim/shop/uploads"]  # ConfigMap is no-op


# ---------------------------------------------------------------- multi-stack, ignore, severity

def test_multi_stack_pattern_matches_with_and_without_prefix(tmp_path, capsys):
    plans = [f"{TF}/rds_replace.json", f"{TF}/s3_bucket_delete.json"]
    bare = _cfg(tmp_path, 'protect:\n  - address: "aws_db_instance.orders"\n')
    _, findings = _run(capsys, ["terraform", *plans, "--config", bare])
    [f] = _policy(findings)
    assert f["address"].endswith(": aws_db_instance.orders") and f["stack"].endswith("rds_replace")
    prefixed = _cfg(tmp_path, f'protect:\n  - address: "{f["stack"]}: *"\n')
    _, findings = _run(capsys, ["terraform", *plans, "--config", prefixed])
    assert {x["address"] for x in _policy(findings)} == {"tests/fixtures/terraform/rds_replace: aws_db_instance.orders"}


def test_ignore_and_severity_apply_to_policy_findings(tmp_path, capsys):
    base = 'protect:\n  - address: "aws_db_instance.*"\n'
    plan = f"{TF}/rds_replace.json"
    for extra in ("ignore:\n  - BR001:aws_db_instance.orders\n", "ignore: [BR001]\n"):
        _, findings = _run(capsys, ["terraform", plan, "--config", _cfg(tmp_path, base + extra)])
        assert _policy(findings) == []
    _, findings = _run(capsys, ["terraform", plan, "--config", _cfg(tmp_path, base + "severity:\n  BR001: low\n")])
    assert [f["severity"] for f in _policy(findings)] == ["low"]


def test_highest_severity_entry_wins_one_finding_per_change():
    report = Report(source="terraform", changes=[ResourceChange("aws_db_instance.a", "aws_db_instance", "delete")])
    cfg = Config.from_dict({"protect": [{"address": "aws_*", "severity": "medium", "reason": "a"},
                                        {"type": "aws_db_instance", "reason": "b"}]})
    [f] = cfg.apply(report).findings
    assert f.severity is Severity.CRITICAL and "Reason: b" in f.detail


def test_protect_and_deny_both_fire_separately():
    report = Report(source="terraform", changes=[ResourceChange("aws_db_instance.a", "aws_db_instance", "delete")])
    cfg = Config.from_dict({"protect": [{"type": "aws_db_instance"}],
                            "deny": [{"type": "aws_db_instance", "actions": ["delete"]}]})
    assert [f.rule_id for f in cfg.apply(report).findings] == ["BR001", "BR002"]


def test_protect_update_uses_reliability_category():
    report = Report(source="terraform", changes=[ResourceChange("aws_route53_zone.z", "aws_route53_zone", "update")])
    cfg = Config.from_dict({"protect": [{"type": "aws_route53_zone", "actions": ["update"]}]})
    [f] = cfg.apply(report).findings
    assert isinstance(f, Finding) and f.category == "reliability"


def test_defaults():
    cfg = Config.from_dict({"protect": [{"type": "x"}], "deny": [{"type": "y"}]})
    assert cfg.protect[0].actions == ("delete", "replace") and cfg.protect[0].severity is Severity.CRITICAL
    assert cfg.deny[0].actions == ("create", "update", "delete", "replace") and cfg.deny[0].severity is Severity.HIGH
    assert Config.from_dict({}).protect == [] and Config().deny == []


# ---------------------------------------------------------------- CLI gating

def test_fail_on_gates_on_policy_findings(tmp_path, capsys):
    plan = f"{TF}/s3_bucket_delete.json"
    quiet = "ignore: [TF001, TF004, TF012]\n"  # leave only the policy finding
    low = _cfg(tmp_path, quiet + 'deny:\n  - type: "aws_s3_bucket"\n    actions: [delete]\n    severity: low\n')
    assert main(["terraform", plan, "--config", low, "--fail-on", "medium", "--quiet"]) == 0
    assert main(["terraform", plan, "--config", low, "--fail-on", "low", "--quiet"]) == 1
    capsys.readouterr()
    protected = _cfg(tmp_path, quiet + 'fail_on: high\nprotect:\n  - address: "aws_s3_bucket.logs"\n')
    assert main(["terraform", plan, "--config", protected, "--quiet"]) == 1


def test_no_config_skips_policy(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".blastradius.yml").write_text('protect:\n  - type: "aws_*"\n')
    _, findings = _run(capsys, ["terraform", f"{TF}/rds_replace.json", "--no-config"])
    assert _policy(findings) == []
    _, findings = _run(capsys, ["terraform", f"{TF}/rds_replace.json"])
    assert _policy(findings)


# ---------------------------------------------------------------- validation

@pytest.mark.parametrize("text, message", [
    ("protect: nope", "protect must be a list"),
    ("deny: [x]", "deny[0]: expected a mapping"),
    ("protect:\n  - type: a\n  - {address: b, color: red}", "protect[1]: unknown key 'color'"),
    ("protect:\n  - reason: only a reason", "protect[0]: needs address and/or type"),
    ("protect:\n  - address: '  '", "protect[0]: needs address and/or type"),
    ("deny:\n  - type: [a]", "deny[0]: type must be a string"),
    ("protect:\n  - type: a\n    actions: destroy", "protect[0]: actions must be a non-empty list"),
    ("protect:\n  - type: a\n    actions: []", "protect[0]: actions must be a non-empty list"),
    ("protect:\n  - type: a\n    actions: [delete, destroy]", "protect[0]: unknown action 'destroy'"),
    ("protect:\n  - type: a\n    actions: [no-op]", "unknown action 'no-op'"),
    ("deny:\n  - type: a\n  - type: b\n    severity: scary", "deny[1]: unknown severity 'scary'"),
    ("deny:\n  - type: a\n    severity: 3", "deny[0]: severity must be a string"),
    ("protects: []", "unknown key 'protects'"),
])
def test_validation_errors_name_file_and_entry(tmp_path, text, message):
    path = tmp_path / "bad.yml"
    path.write_text(text)
    with pytest.raises(ValueError, match="bad.yml") as exc:
        Config.load(str(path))
    assert message in str(exc.value)


def test_cli_invalid_policy_exits_2(tmp_path, capsys):
    cfg = _cfg(tmp_path, "protect:\n  - reason: x\n")
    assert main(["terraform", f"{TF}/clean.json", "--config", cfg]) == 2
    assert "protect[0]" in capsys.readouterr().err
