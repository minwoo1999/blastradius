"""Tests for the Terraform plan analyzer."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from blastradius.cli import main
from blastradius.model import Severity
from blastradius.report import render_json, render_markdown, render_text
from blastradius.terraform import analyze, parse_plan
from blastradius.terraform.values import format_value, render_path

FIXTURES = Path(__file__).parent / "fixtures" / "terraform"


def load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


def plan(*resource_changes: dict) -> dict:
    return {"format_version": "1.2", "terraform_version": "1.9.5", "resource_changes": list(resource_changes)}


def rc(address: str, rtype: str, actions: list[str], before=None, after=None, **change) -> dict:
    extra = {k: change.pop(k) for k in ("action_reason", "mode", "deposed") if k in change}
    body = {"actions": actions, "before": before, "after": after, **change}
    return {"address": address, "mode": "managed", "type": rtype, "name": address.split(".")[-1],
            "provider_name": "registry.terraform.io/hashicorp/aws", "change": body, **extra}


def findings(report, rule_id: str | None = None):
    return [f for f in report.findings if rule_id is None or f.rule_id == rule_id]


def only(report, rule_id: str):
    matched = findings(report, rule_id)
    assert len(matched) == 1, [(f.rule_id, f.address, f.title) for f in report.findings]
    return matched[0]


# ---------------------------------------------------------------- parsing


def test_actions_are_normalized():
    changes = parse_plan(plan(
        rc("a.create", "x", ["create"]),
        rc("a.update", "x", ["update"]),
        rc("a.delete", "x", ["delete"]),
        rc("a.dbc", "x", ["delete", "create"]),
        rc("a.cbd", "x", ["create", "delete"]),
        rc("a.noop", "x", ["no-op"]),
        rc("a.forget", "x", ["forget"]),
        rc("a.read", "x", ["read"]),
    ))
    assert [c.action for c in changes] == [
        "create", "update", "delete", "replace", "replace", "no-op", "no-op", "read"]
    assert changes[4].create_before_destroy and not changes[3].create_before_destroy


def test_data_sources_are_skipped_and_reasons_rendered():
    report = analyze(plan(
        rc("data.aws_iam_policy_document.x", "aws_iam_policy_document", ["read"], mode="data"),
        rc("aws_security_group.web", "aws_security_group", ["delete", "create"], {}, {},
           replace_paths=[["ingress", 0, "cidr_blocks"], ["name"]], action_reason="replace_because_cannot_update"),
        rc("aws_instance.old", "aws_instance", ["delete"], {}, None,
           action_reason="delete_because_no_resource_config"),
    ))
    assert [c.address for c in report.changes] == ["aws_security_group.web", "aws_instance.old"]
    assert report.changes[0].reasons == ["ingress[0].cidr_blocks", "name"]
    assert report.changes[1].reasons == ["removed from configuration"]


def test_missing_keys_from_old_formats_are_tolerated():
    old = {"format_version": "0.1", "resource_changes": [
        {"address": "aws_db_instance.x", "type": "aws_db_instance", "change": {"actions": ["delete", "create"]}}]}
    report = analyze(old)
    f = only(report, "TF001")
    assert "plan does not say which attribute forces the replacement" in f.evidence


def test_plan_without_changes_and_invalid_inputs():
    assert analyze({"format_version": "1.2", "planned_values": {}}).changes == []
    with pytest.raises(ValueError, match="state"):
        analyze({"format_version": "1.0", "values": {}})
    with pytest.raises(ValueError):
        analyze({})
    with pytest.raises(ValueError):
        analyze([])  # type: ignore[arg-type]


def test_render_path_and_format_value():
    assert render_path(["ingress", 0, "cidr_blocks"]) == "ingress[0].cidr_blocks"
    assert render_path(["tags", "kubernetes.io/role"]) == 'tags["kubernetes.io/role"]'
    assert format_value("x" * 200).endswith("...") and len(format_value("x" * 200)) == 80
    assert format_value([{"a": 1}, {"b": 2}]) == "[2 items]"
    assert format_value({"a": 1}) == "{1 keys}"
    assert "`" not in format_value("a`b")


# ---------------------------------------------------------------- fixtures


def test_clean_plan_has_no_findings():
    report = analyze(load("clean.json"))
    assert report.findings == []
    assert report.action_counts() == {"create": 2, "no-op": 2, "update": 1}


def test_rds_replace_is_critical_data_loss_with_forcing_path():
    f = only(analyze(load("rds_replace.json")), "TF001")
    assert f.severity is Severity.CRITICAL and f.category == "data-loss"
    assert f.title == "Database will be destroyed and recreated (data loss)"
    assert 'engine: "mysql" → "postgres" (forces replacement)' in f.evidence
    assert "order: destroy old, then create new" in f.evidence
    assert f.detail and f.remediation


def test_s3_bucket_delete_and_public_access_block_removal():
    report = analyze(load("s3_bucket_delete.json"))
    bucket = only(report, "TF001")
    assert bucket.address == "aws_s3_bucket.logs" and bucket.severity is Severity.CRITICAL
    assert "force_destroy" in bucket.detail
    assert "reason: removed from configuration" in bucket.evidence
    pab = only(report, "TF012")
    assert pab.severity is Severity.HIGH and pab.address.startswith("aws_s3_bucket_public_access_block")
    assert findings(report, "TF004") == []  # covered by specific rules


def test_security_group_ssh_to_world_is_critical_and_diff_based():
    report = analyze(load("sg_ssh_world.json"))
    sg = [f for f in findings(report, "TF010") if f.address == "aws_security_group.bastion"][0]
    assert sg.severity is Severity.CRITICAL
    assert sg.title == "SSH (22) opened to the internet"
    assert sg.evidence == ["ingress: tcp port 22 from 0.0.0.0/0"]  # 443 was already open: not reported
    metrics = [f for f in findings(report, "TF010") if f.address.endswith("metrics")][0]
    assert metrics.severity is Severity.HIGH and metrics.evidence == ["ingress: tcp port 8080 from ::/0"]


def test_iam_wildcards_public_trust_and_admin_attachment():
    report = analyze(load("iam_wildcard.json"))
    by_addr = {f.address: f for f in findings(report, "TF011")}
    assert by_addr["aws_iam_policy.admin"].severity is Severity.CRITICAL
    assert 'Action "*" on Resource "*"' in by_addr["aws_iam_policy.admin"].evidence[0]
    inline = by_addr["aws_iam_role_policy.app"]
    assert inline.severity is Severity.HIGH and len(inline.evidence) == 1  # unchanged statement ignored
    assert "s3:*" in inline.evidence[0]
    trust = by_addr["aws_iam_role.app"]
    assert trust.severity is Severity.CRITICAL and trust.title == "Role can be assumed by any AWS principal"
    attach = by_addr["aws_iam_role_policy_attachment.admin"]
    assert attach.severity is Severity.HIGH and "AdministratorAccess" in attach.title
    generated = by_addr["aws_iam_policy.generated"]  # policy unknown until apply: say so, do not guess
    assert generated.severity is Severity.INFO and generated.title == "Policy cannot be analyzed until apply"


def test_lb_create_before_destroy_is_medium_and_dns_delete_is_high():
    report = analyze(load("lb_create_before_destroy.json"))
    by_addr = {f.address: f for f in findings(report, "TF003")}
    lb = by_addr["aws_lb.web"]
    assert lb.severity is Severity.MEDIUM
    assert "order: create new, then destroy old (create_before_destroy)" in lb.evidence
    assert "internal: false → true (forces replacement)" in lb.evidence
    dns = by_addr["aws_route53_record.old"]
    assert dns.severity is Severity.HIGH and dns.category == "downtime"


def test_module_nested_addresses():
    report = analyze(load("module_nested.json"))
    cluster = only(report, "TF001")
    assert cluster.address == 'module.db.aws_rds_cluster.this["primary"]'
    assert "reason: for_each key no longer exists" in cluster.evidence
    rule = only(report, "TF010")
    assert rule.address == "module.network.module.sg.aws_security_group_rule.ingress[0]"
    assert rule.severity is Severity.CRITICAL and "Redis (6379)" in rule.title


# ---------------------------------------------------------------- sensitive values


SECRETS = ("SuperSecretPassw0rd-before", "SuperSecretPassw0rd-after",
           "svc-reporting-hidden-name", "svc-analytics-hidden-name")


def test_sensitive_values_never_rendered():
    report = analyze(load("sensitive_db.json"))
    assert {f.rule_id for f in report.findings} == {"TF001", "TF002"}
    replace = only(report, "TF001")
    assert "username changed (forces replacement)" in replace.evidence
    for output in (render_markdown(report), render_json(report), render_text(report)):
        for secret in SECRETS:
            assert secret not in output


def test_secret_like_names_are_redacted_even_when_not_marked():
    report = analyze(plan(rc("aws_db_instance.x", "aws_db_instance", ["delete", "create"],
                             {"master_password": "unmarked-old"}, {"master_password": "unmarked-new"},
                             replace_paths=[["master_password"]])))
    f = only(report, "TF001")
    assert "master_password changed (forces replacement)" in f.evidence
    assert "unmarked" not in render_markdown(report)


def test_whole_object_marked_sensitive_is_redacted():
    report = analyze(plan(rc("aws_db_instance.x", "aws_db_instance", ["delete", "create"],
                             {"engine": "visible-old"}, {"engine": "visible-new"},
                             before_sensitive=True, after_sensitive=True, replace_paths=[["engine"]])))
    assert "visible" not in render_json(report)


def test_unknown_values_print_as_known_after_apply():
    report = analyze(plan(rc("aws_db_instance.x", "aws_db_instance", ["delete", "create"],
                             {"availability_zone": "a"}, {"availability_zone": None},
                             after_unknown={"availability_zone": True}, replace_paths=[["availability_zone"]])))
    assert 'availability_zone: "a" → (known after apply) (forces replacement)' in only(report, "TF001").evidence


# ---------------------------------------------------------------- TF001 / TF003 / TF004


@pytest.mark.parametrize("rtype", [
    "aws_dynamodb_table", "aws_kms_key", "google_sql_database_instance", "google_storage_bucket",
    "azurerm_storage_account", "azurerm_cosmosdb_account", "kubernetes_persistent_volume_claim_v1",
    "kubernetes_namespace",
])
def test_stateful_catalog_across_providers(rtype):
    f = only(analyze(plan(rc(f"{rtype}.x", rtype, ["delete"], {}, None))), "TF001")
    assert f.severity is Severity.CRITICAL and f.title.endswith("will be destroyed (data loss)")


def test_stateful_create_before_destroy_is_still_data_loss():
    f = only(analyze(plan(rc("aws_ebs_volume.x", "aws_ebs_volume", ["create", "delete"], {"size": 10},
                             {"size": 10}, replace_paths=[["availability_zone"]]))), "TF001")
    assert f.severity is Severity.CRITICAL and "create_before_destroy" in f.detail


def test_destroy_before_create_compute_replace_is_high():
    f = only(analyze(plan(rc("aws_instance.app", "aws_instance", ["delete", "create"], {"ami": "ami-1"},
                             {"ami": "ami-2"}, replace_paths=[["ami"]]))), "TF003")
    assert f.severity is Severity.HIGH and 'ami: "ami-1" → "ami-2" (forces replacement)' in f.evidence


@pytest.mark.parametrize("rtype", [
    "oci_database_autonomous_database", "oci_objectstorage_bucket", "oci_core_volume", "oci_kms_key",
])
def test_stateful_catalog_oci(rtype):
    f = only(analyze(plan(rc(f"{rtype}.x", rtype, ["delete"], {}, None))), "TF001")
    assert f.severity is Severity.CRITICAL


@pytest.mark.parametrize("rtype", ["oci_core_instance", "oci_load_balancer_load_balancer", "oci_containerengine_cluster"])
def test_traffic_catalog_oci(rtype):
    f = only(analyze(plan(rc(f"{rtype}.x", rtype, ["delete", "create"], {"shape": "a"}, {"shape": "b"},
                             replace_paths=[["shape"]]))), "TF003")
    assert f.severity is Severity.HIGH


@pytest.mark.parametrize("rtype", [
    "alicloud_db_instance", "alicloud_oss_bucket", "alicloud_disk", "alicloud_polardb_cluster",
])
def test_stateful_catalog_alicloud(rtype):
    f = only(analyze(plan(rc(f"{rtype}.x", rtype, ["delete"], {}, None))), "TF001")
    assert f.severity is Severity.CRITICAL


@pytest.mark.parametrize("rtype", ["alicloud_instance", "alicloud_slb_load_balancer", "alicloud_cs_managed_kubernetes"])
def test_traffic_catalog_alicloud(rtype):
    f = only(analyze(plan(rc(f"{rtype}.x", rtype, ["delete", "create"], {"zone": "a"}, {"zone": "b"},
                             replace_paths=[["zone"]]))), "TF003")
    assert f.severity is Severity.HIGH


@pytest.mark.parametrize("rtype", [
    "cloudflare_r2_bucket", "cloudflare_d1_database", "cloudflare_workers_kv_namespace", "cloudflare_queue",
])
def test_stateful_catalog_cloudflare(rtype):
    f = only(analyze(plan(rc(f"{rtype}.x", rtype, ["delete", "create"], {"name": "a"}, {"name": "b"},
                             replace_paths=[["name"]]))), "TF001")
    assert f.severity is Severity.CRITICAL


@pytest.mark.parametrize("rtype", [
    "cloudflare_zone", "cloudflare_load_balancer", "cloudflare_worker_route", "cloudflare_workers_route",
    "cloudflare_zero_trust_tunnel_cloudflared",
])
def test_traffic_catalog_cloudflare(rtype):
    f = only(analyze(plan(rc(f"{rtype}.x", rtype, ["delete", "create"], {"name": "a"}, {"name": "b"},
                             replace_paths=[["name"]]))), "TF003")
    assert f.severity is Severity.HIGH


@pytest.mark.parametrize("rtype", ["google_dns_record_set", "azurerm_dns_cname_record", "cloudflare_record",
                                   "cloudflare_dns_record", "oci_dns_rrset", "alicloud_alidns_record"])
def test_dns_record_delete_is_high_downtime(rtype):
    f = only(analyze(plan(rc(f"{rtype}.x", rtype, ["delete"], {}, None))), "TF003")
    assert f.severity is Severity.HIGH


def test_generic_replace_medium_delete_low_and_inert_skipped():
    report = analyze(plan(
        rc("aws_iam_role.x", "aws_iam_role", ["delete", "create"], {"name": "a"}, {"name": "b"},
           replace_paths=[["name"]]),
        rc("aws_sns_topic_subscription.y", "aws_sns_topic_subscription", ["delete"], {}, None),
        rc("null_resource.z", "null_resource", ["delete", "create"], {}, {}),
        rc("aws_s3_bucket.w (deposed)", "aws_s3_bucket", ["delete"], {}, None, deposed="abcd1234"),
    ))
    sev = {f.address: f.severity for f in findings(report, "TF004")}
    assert sev == {"aws_iam_role.x": Severity.MEDIUM, "aws_sns_topic_subscription.y": Severity.LOW}
    deposed = only(report, "TF001")  # the old copy of a failed create_before_destroy may still hold data
    assert deposed.severity is Severity.HIGH and "Old copy" in deposed.title


# ---------------------------------------------------------------- TF002 / TF013 / TF014


@pytest.mark.parametrize("rtype,path,before,after", [
    ("aws_db_instance", ["deletion_protection"], True, False),
    ("aws_dynamodb_table", ["deletion_protection_enabled"], True, False),
    ("aws_rds_cluster", ["skip_final_snapshot"], False, True),
    ("aws_s3_bucket", ["force_destroy"], False, True),
    ("aws_db_instance", ["backup_retention_period"], 7, 0),
    ("aws_dynamodb_table", ["point_in_time_recovery", 0, "enabled"], True, False),
    ("aws_s3_bucket_versioning", ["versioning_configuration", 0, "status"], "Enabled", "Suspended"),
])
def test_safeguard_removed(rtype, path, before, after):
    def nest(value):
        out = value
        for step in reversed(path):
            out = [out] if isinstance(step, int) else {step: out}
        return out

    f = only(analyze(plan(rc(f"{rtype}.x", rtype, ["update"], nest(before), nest(after)))), "TF002")
    assert f.severity is Severity.HIGH and f.category == "data-loss"


def test_safeguard_enabled_or_unchanged_is_quiet():
    report = analyze(plan(
        rc("aws_db_instance.a", "aws_db_instance", ["update"], {"deletion_protection": False},
           {"deletion_protection": True}),
        rc("aws_db_instance.b", "aws_db_instance", ["create"], None, {"deletion_protection": False}),
    ))
    assert report.findings == []


def test_versioning_resource_deleted_while_enabled():
    report = analyze(plan(rc("aws_s3_bucket_versioning.x", "aws_s3_bucket_versioning", ["delete"],
                             {"versioning_configuration": [{"status": "Enabled"}]}, None)))
    assert only(report, "TF002").title == "Bucket versioning will be suspended"


def test_encryption_disabled_and_sse_config_deleted():
    report = analyze(plan(
        rc("aws_ebs_volume.x", "aws_ebs_volume", ["delete", "create"], {"encrypted": True}, {"encrypted": False},
           replace_paths=[["encrypted"]]),
        rc("aws_s3_bucket_server_side_encryption_configuration.x",
           "aws_s3_bucket_server_side_encryption_configuration", ["delete"], {}, None),
    ))
    tf013 = findings(report, "TF013")
    assert len(tf013) == 2 and all(f.severity is Severity.MEDIUM for f in tf013)
    assert findings(report, "TF001")  # the volume replacement is also data loss


def test_logging_and_multi_az_reduced():
    report = analyze(plan(
        rc("aws_cloudtrail.main", "aws_cloudtrail", ["update"], {"enable_logging": True}, {"enable_logging": False}),
        rc("aws_flow_log.vpc", "aws_flow_log", ["delete"], {}, None),
        rc("aws_db_instance.x", "aws_db_instance", ["update"], {"multi_az": True}, {"multi_az": False}),
    ))
    sev = {f.address: f.severity for f in findings(report, "TF014")}
    assert sev == {"aws_cloudtrail.main": Severity.HIGH, "aws_flow_log.vpc": Severity.MEDIUM,
                   "aws_db_instance.x": Severity.MEDIUM}
    assert findings(report, "TF004") == []


# ---------------------------------------------------------------- TF010


def test_world_ingress_variants_across_providers():
    report = analyze(plan(
        rc("aws_security_group_rule.all", "aws_security_group_rule", ["create"], None,
           {"type": "ingress", "protocol": "-1", "from_port": 0, "to_port": 0, "cidr_blocks": ["0.0.0.0/0"]}),
        rc("aws_security_group_rule.egress", "aws_security_group_rule", ["create"], None,
           {"type": "egress", "protocol": "-1", "from_port": 0, "to_port": 0, "cidr_blocks": ["0.0.0.0/0"]}),
        rc("aws_vpc_security_group_ingress_rule.https", "aws_vpc_security_group_ingress_rule", ["create"], None,
           {"ip_protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_ipv4": "0.0.0.0/0"}),
        rc("google_compute_firewall.rdp", "google_compute_firewall", ["create"], None,
           {"direction": "INGRESS", "source_ranges": ["0.0.0.0/0"], "allow": [{"protocol": "tcp", "ports": ["3389"]}]}),
        rc("google_compute_firewall.deny", "google_compute_firewall", ["create"], None,
           {"direction": "INGRESS", "source_ranges": ["0.0.0.0/0"], "deny": [{"protocol": "all"}], "allow": []}),
        rc("azurerm_network_security_rule.sql", "azurerm_network_security_rule", ["create"], None,
           {"direction": "Inbound", "access": "Allow", "protocol": "Tcp", "source_address_prefix": "Internet",
            "destination_port_range": "1430-1440"}),
        rc("azurerm_network_security_rule.app", "azurerm_network_security_rule", ["create"], None,
           {"direction": "Inbound", "access": "Allow", "protocol": "Tcp", "source_address_prefix": "*",
            "destination_port_range": "8443"}),
        rc("azurerm_network_security_rule.private", "azurerm_network_security_rule", ["create"], None,
           {"direction": "Inbound", "access": "Allow", "protocol": "Tcp", "source_address_prefix": "10.0.0.0/8",
            "destination_port_range": "22"}),
    ))
    sev = {f.address.split(".", 1)[1]: f.severity for f in findings(report, "TF010")}
    assert sev == {"all": Severity.CRITICAL, "rdp": Severity.CRITICAL, "sql": Severity.CRITICAL,
                   "app": Severity.HIGH}
    titles = {f.address: f.title for f in findings(report, "TF010")}
    assert titles["aws_security_group_rule.all"] == "All ports opened to the internet"
    assert titles["google_compute_firewall.rdp"] == "RDP (3389) opened to the internet"


def test_existing_world_ingress_is_not_reflagged():
    rule = {"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}
    report = analyze(plan(rc("aws_security_group.x", "aws_security_group", ["update"],
                             {"ingress": [rule], "description": "a"}, {"ingress": [rule], "description": "b"})))
    assert findings(report, "TF010") == []


# ---------------------------------------------------------------- TF011


def _doc(*statements):
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


def test_bucket_policy_public_principal_needs_condition():
    public = {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}
    guarded = dict(public, Condition={"StringEquals": {"aws:PrincipalOrgID": "o-example"}})
    report = analyze(plan(
        rc("aws_s3_bucket_policy.open", "aws_s3_bucket_policy", ["create"], None, {"policy": _doc(public)}),
        rc("aws_s3_bucket_policy.org", "aws_s3_bucket_policy", ["create"], None, {"policy": _doc(guarded)}),
    ))
    f = only(report, "TF011")
    assert f.address == "aws_s3_bucket_policy.open" and f.severity is Severity.CRITICAL


def test_iam_escalation_and_deny_statements():
    report = analyze(plan(
        rc("aws_iam_policy.iam", "aws_iam_policy", ["create"], None,
           {"policy": _doc({"Effect": "Allow", "Action": ["iam:*"], "Resource": ["*"]})}),
        rc("aws_iam_policy.deny", "aws_iam_policy", ["create"], None,
           {"policy": _doc({"Effect": "Deny", "Action": "*", "Resource": "*"})}),
        rc("aws_iam_policy.scoped", "aws_iam_policy", ["create"], None,
           {"policy": _doc({"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::b/*"})}),
    ))
    f = only(report, "TF011")
    assert f.address == "aws_iam_policy.iam" and f.severity is Severity.CRITICAL


def test_gcp_primitive_roles_and_public_members():
    report = analyze(plan(
        rc("google_project_iam_member.owner", "google_project_iam_member", ["create"], None,
           {"role": "roles/owner", "member": "user:someone@example.com"}),
        rc("google_storage_bucket_iam_binding.public", "google_storage_bucket_iam_binding", ["update"],
           {"role": "roles/storage.objectViewer", "members": ["group:team@example.com"]},
           {"role": "roles/storage.objectViewer", "members": ["group:team@example.com", "allUsers"]}),
        rc("google_project_iam_member.viewer", "google_project_iam_member", ["create"], None,
           {"role": "roles/viewer", "member": "user:someone@example.com"}),
    ))
    by_addr = {f.address: f for f in findings(report, "TF011")}
    assert set(by_addr) == {"google_project_iam_member.owner", "google_storage_bucket_iam_binding.public"}
    assert all(f.severity is Severity.CRITICAL for f in by_addr.values())
    assert "someone@example.com" not in render_markdown(report)  # identities are not printed
    assert by_addr["google_storage_bucket_iam_binding.public"].evidence == ["roles/storage.objectViewer → allUsers"]


# ---------------------------------------------------------------- TF012


def test_public_exposure_rules():
    report = analyze(plan(
        rc("aws_db_instance.x", "aws_db_instance", ["update"], {"publicly_accessible": False},
           {"publicly_accessible": True}),
        rc("aws_s3_bucket_acl.x", "aws_s3_bucket_acl", ["update"], {"acl": "private"}, {"acl": "public-read-write"}),
        rc("aws_s3_bucket_public_access_block.x", "aws_s3_bucket_public_access_block", ["update"],
           {"block_public_policy": True}, {"block_public_policy": False}),
        rc("google_sql_database_instance.x", "google_sql_database_instance", ["update"],
           {"settings": [{"ip_configuration": [{"authorized_networks": []}]}]},
           {"settings": [{"ip_configuration": [{"authorized_networks": [{"name": "all", "value": "0.0.0.0/0"}]}]}]}),
    ))
    sev = {f.address: f.severity for f in findings(report, "TF012")}
    assert sev == {"aws_db_instance.x": Severity.HIGH, "aws_s3_bucket_acl.x": Severity.CRITICAL,
                   "aws_s3_bucket_public_access_block.x": Severity.HIGH,
                   "google_sql_database_instance.x": Severity.CRITICAL}


# ---------------------------------------------------------------- CLI end to end


def test_cli_json_output(capsys):
    assert main(["terraform", str(FIXTURES / "rds_replace.json"), "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["source"] == "terraform" and data["max_severity"] == "critical"
    assert data["findings"][0]["rule_id"] == "TF001"
    assert data["changes"][0]["reasons"] == ["engine"]


@pytest.mark.parametrize("fixture,expected", [
    ("rds_replace.json", 1),
    ("sg_ssh_world.json", 1),
    ("lb_create_before_destroy.json", 1),  # the DNS record delete is HIGH
    ("clean.json", 0),
])
def test_cli_fail_on_high(fixture, expected, capsys):
    assert main(["terraform", str(FIXTURES / fixture), "--format", "markdown", "--fail-on", "high"]) == expected
    capsys.readouterr()


def test_cli_rejects_non_plan(tmp_path, capsys):
    state = tmp_path / "state.json"
    state.write_text(json.dumps({"format_version": "1.0", "values": {}}))
    assert main(["terraform", str(state)]) == 2
    assert "state" in capsys.readouterr().err


# ---------------------------------------------------------------- review fixes: TF010 coverage, NACLs


def _sg(*ingress):
    return {"ingress": list(ingress), "egress": []}


def _ing(protocol="tcp", low=22, high=22, cidr="0.0.0.0/0"):
    return {"cidr_blocks": [cidr] if ":" not in cidr else [], "ipv6_cidr_blocks": [cidr] if ":" in cidr else [],
            "protocol": protocol, "from_port": low, "to_port": high}


@pytest.mark.parametrize("before,after", [
    ([_ing("-1", 0, 0)], [_ing("tcp", 22, 22)]),                              # all -> ssh only
    ([_ing("tcp", 0, 65535)], [_ing("tcp", 22, 22), _ing("tcp", 8000, 8080)]),  # tcp range covers sub-ranges
    ([_ing("tcp", 20, 30)], [_ing("tcp", 22, 22), _ing("tcp", 20, 21)]),       # split range
    ([_ing("tcp", 20, 21), _ing("tcp", 22, 30)], [_ing("tcp", 20, 30)]),       # merged range
    ([_ing("all", 0, 0)], [_ing("udp", 53, 53)]),
])
def test_world_ingress_already_covered_is_not_reported(before, after):
    report = analyze(plan(rc("aws_security_group.s", "aws_security_group", ["update"], _sg(*before), _sg(*after))))
    assert findings(report, "TF010") == []


@pytest.mark.parametrize("before,after,expected", [
    ([_ing("tcp", 0, 65535)], [_ing("-1", 0, 0)], "ingress: all protocols all ports from 0.0.0.0/0"),
    ([_ing("tcp", 20, 21)], [_ing("tcp", 20, 22)], "ingress: tcp ports 20-22 from 0.0.0.0/0"),
    ([_ing("tcp", 22, 22)], [_ing("udp", 22, 22)], "ingress: udp port 22 from 0.0.0.0/0"),
    ([_ing("tcp", 22, 22)], [_ing("tcp", 22, 22, "::/0")], "ingress: tcp port 22 from ::/0"),
])
def test_world_ingress_not_covered_is_reported(before, after, expected):
    report = analyze(plan(rc("aws_security_group.s", "aws_security_group", ["update"], _sg(*before), _sg(*after))))
    assert only(report, "TF010").evidence == [expected]


def test_nacl_rule_allow_from_world_is_one_level_below_security_group():
    report = analyze(plan(
        rc("aws_network_acl_rule.all", "aws_network_acl_rule", ["create"], None,
           {"egress": False, "rule_action": "allow", "cidr_block": "0.0.0.0/0", "protocol": "-1",
            "from_port": 0, "to_port": 0}),
        rc("aws_network_acl_rule.web", "aws_network_acl_rule", ["create"], None,
           {"egress": False, "rule_action": "allow", "cidr_block": "0.0.0.0/0", "protocol": "6",
            "from_port": 8080, "to_port": 8080}),
        rc("aws_network_acl_rule.out", "aws_network_acl_rule", ["create"], None,
           {"egress": True, "rule_action": "allow", "cidr_block": "0.0.0.0/0", "protocol": "-1"}),
        rc("aws_network_acl_rule.deny", "aws_network_acl_rule", ["create"], None,
           {"egress": False, "rule_action": "deny", "cidr_block": "0.0.0.0/0", "protocol": "-1"}),
        rc("aws_network_acl.main", "aws_network_acl", ["update"],
           {"ingress": [{"action": "allow", "cidr_block": "10.0.0.0/8", "protocol": "tcp", "from_port": 22,
                         "to_port": 22, "rule_no": 100}]},
           {"ingress": [{"action": "allow", "cidr_block": "0.0.0.0/0", "protocol": "tcp", "from_port": 22,
                         "to_port": 22, "rule_no": 100}]}),
    ))
    by_addr = {f.address: f for f in findings(report, "TF010")}
    assert set(by_addr) == {"aws_network_acl_rule.all", "aws_network_acl_rule.web", "aws_network_acl.main"}
    assert by_addr["aws_network_acl_rule.all"].severity is Severity.HIGH
    assert by_addr["aws_network_acl_rule.web"].severity is Severity.MEDIUM
    assert by_addr["aws_network_acl.main"].severity is Severity.HIGH
    assert by_addr["aws_network_acl.main"].title.endswith("(network ACL)")


# ---------------------------------------------------------------- review fixes: IAM


def _pol(*statements):
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


_ADMIN = {"Effect": "Allow", "Action": "*", "Resource": "*"}
_TRUST = {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}


def test_role_inline_policy_is_scanned():
    report = analyze(plan(rc("aws_iam_role.r", "aws_iam_role", ["create"], None,
                             {"assume_role_policy": _pol(_TRUST), "inline_policy": [{"name": "x",
                                                                                     "policy": _pol(_ADMIN)}]})))
    f = only(report, "TF011")
    assert f.severity is Severity.CRITICAL
    assert f.evidence == ['inline_policy[0].policy statement: Action "*" on Resource "*"']


def test_role_inline_policy_unchanged_is_not_reported():
    state = {"assume_role_policy": _pol(_TRUST), "inline_policy": [{"name": "x", "policy": _pol(_ADMIN)}]}
    assert findings(analyze(plan(rc("aws_iam_role.r", "aws_iam_role", ["update"], state, dict(state)))),
                    "TF011") == []


def test_unknown_policy_is_reported_as_info_not_silence():
    report = analyze(plan(rc("aws_iam_policy.p", "aws_iam_policy", ["create"], None, {"policy": None},
                             after_unknown={"policy": True})))
    f = only(report, "TF011")
    assert (f.severity, f.category, f.title) == (Severity.INFO, "security", "Policy cannot be analyzed until apply")


def test_unknown_optional_computed_policy_stays_quiet():
    report = analyze(plan(rc("aws_s3_bucket.b", "aws_s3_bucket", ["create"], None, {"bucket": "b", "policy": None},
                             after_unknown={"policy": True})))
    assert findings(report, "TF011") == []


@pytest.mark.parametrize("arn,flagged", [
    ("arn:aws:iam::aws:policy/PowerUserAccess", True),
    ("arn:aws:iam::aws:policy/AdministratorAccess", True),
    ("arn:aws:iam::aws:policy/ReadOnlyAccess", False),
])
def test_power_user_access_is_flagged_like_admin(arn, flagged):
    report = analyze(plan(rc("aws_iam_role_policy_attachment.a", "aws_iam_role_policy_attachment", ["create"],
                             None, {"policy_arn": arn, "role": "r"})))
    got = findings(report, "TF011")
    assert bool(got) is flagged
    if flagged:
        assert got[0].severity is Severity.HIGH


# ---------------------------------------------------------------- review fixes: catalog and TF002/TF012


@pytest.mark.parametrize("rtype,severity", [
    ("azurerm_resource_group", Severity.CRITICAL),
    ("google_project", Severity.CRITICAL),
    ("aws_lightsail_database", Severity.CRITICAL),
    ("aws_cloudformation_stack", Severity.HIGH),
    ("helm_release", Severity.HIGH),
    ("aws_s3_object", Severity.LOW),
])
def test_container_and_stateful_types_delete_is_tf001(rtype, severity):
    report = analyze(plan(rc(f"{rtype}.x", rtype, ["delete"], {"a": 1}, None)))
    assert only(report, "TF001").severity is severity
    assert findings(report, "TF004") == []


def test_neptune_cluster_instance_is_traffic_not_data_loss():
    report = analyze(plan(rc("aws_neptune_cluster_instance.x", "aws_neptune_cluster_instance", ["delete"], {}, None)))
    assert findings(report, "TF001") == [] and only(report, "TF003")


def test_deposed_stateful_resource_is_high():
    report = analyze(plan(rc("aws_db_instance.a", "aws_db_instance", ["delete"], {"x": 1}, None, deposed="abc123")))
    f = only(report, "TF001")
    assert f.severity is Severity.HIGH and f.evidence == ["deposed object abc123 will be destroyed"]
    assert f.address == "aws_db_instance.a (deposed abc123)"


def test_deposed_stateless_resource_is_quiet():
    report = analyze(plan(rc("aws_iam_role.a", "aws_iam_role", ["delete"], {}, None, deposed="abc123")))
    assert report.findings == []


@pytest.mark.parametrize("before,after,fires", [(True, False, True), (False, False, False), (True, True, False)])
def test_lb_deletion_protection_turned_off(before, after, fires):
    report = analyze(plan(rc("aws_lb.x", "aws_lb", ["update"], {"enable_deletion_protection": before},
                             {"enable_deletion_protection": after})))
    assert bool(findings(report, "TF002")) is fires


_PAB = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")


@pytest.mark.parametrize("values,fires", [
    ((False, False, False, False), True),
    ((True, True, True, True), False),
    ((True, False, False, False), False),
])
def test_public_access_block_created_open(values, fires):
    report = analyze(plan(rc("aws_s3_bucket_public_access_block.x", "aws_s3_bucket_public_access_block", ["create"],
                             None, dict(zip(_PAB, values, strict=True)))))
    got = findings(report, "TF012")
    assert bool(got) is fires
    if fires:
        assert got[0].severity is Severity.HIGH and "block_public_acls: false" in got[0].evidence
