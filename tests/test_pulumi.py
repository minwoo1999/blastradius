"""Tests for the Pulumi preview analyzer."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from blastradius.cli import main
from blastradius.explain import build_input
from blastradius.model import Severity
from blastradius.pulumi import analyze, load_preview, parse_preview, parse_preview_text
from blastradius.pulumi.catalog import BRIDGED, NATIVE
from blastradius.pulumi.preview import parse_path, render_path, scrub
from blastradius.report import RENDERERS
from blastradius.terraform.catalog import STATEFUL, TRAFFIC, is_dns_record

FIXTURES = Path(__file__).parent / "fixtures" / "pulumi"
SIG = {"4dabf18193072939515e22adb298388d": "1b47061264138c4ac30d75fd1eb44270"}
UNKNOWN = "04da6b54-80e4-46f7-96ec-b56ff0331ba9"


def load(name: str):
    return load_preview(FIXTURES / name)


def urn(token: str, name: str) -> str:
    return f"urn:pulumi:dev::app::{token}::{name}"


def state(token: str, name: str, inputs: dict, **extra) -> dict:
    return {"urn": urn(token, name), "custom": True, "type": token, "inputs": inputs, "outputs": {}, **extra}


def step(op: str, token: str, name: str = "r", old: dict | None = None, new: dict | None = None,
         old_extra: dict | None = None, new_extra: dict | None = None, **extra) -> dict:
    s: dict = {"op": op, "urn": urn(token, name), "detailedDiff": None, **extra}
    if old is not None:
        s["oldState"] = state(token, name, old, **(old_extra or {}))
    if new is not None:
        s["newState"] = state(token, name, new, **(new_extra or {}))
    return s


def preview(*steps: dict) -> dict:
    return {"steps": list(steps), "changeSummary": {}}


def only(report, rule_id: str):
    matched = [f for f in report.findings if f.rule_id == rule_id]
    assert len(matched) == 1, [(f.rule_id, f.address, f.title) for f in report.findings]
    return matched[0]


def rules(report) -> set[str]:
    return {f.rule_id for f in report.findings}


# ---- fixtures end to end ----------------------------------------------------------------------------

def test_rds_engine_change_is_critical_data_loss():
    report = analyze(load("rds_replace.json"))
    assert report.source == "pulumi"
    f = only(report, "PUL001")
    assert f.severity is Severity.CRITICAL and f.category == "data-loss"
    assert f.address == "aws:rds/instance:Instance::orders"
    assert f.title == "Database will be replaced (data loss)"
    assert 'engine: "mysql" → "postgres" (forces replacement)' in f.evidence
    assert any(e.startswith("order: not shown") for e in f.evidence)
    assert rules(report) == {"PUL001"}  # provider and stack are unchanged, engineVersion is not a reason
    change = next(c for c in report.changes if c.action == "replace")
    assert change.reasons == ["engine"] and change.type == "aws:rds/instance:Instance"
    assert report.action_counts() == {"no-op": 2, "replace": 1}


def test_clean_preview_has_no_findings():
    report = analyze(load("clean.json"))
    assert report.findings == []
    assert {c.action for c in report.changes} == {"no-op"}


def test_empty_preview_is_not_an_error():
    assert analyze({}).changes == []
    assert analyze({"changeSummary": {"same": 3}}).findings == []


def test_ssh_opened_to_world_is_critical_and_existing_https_ignored():
    f = only(analyze(load("sg_ssh_world.json")), "PUL010")
    assert f.severity is Severity.CRITICAL and f.title == "SSH (22) opened to the internet"
    assert f.evidence == ["ingress: tcp port 22 from 0.0.0.0/0"]


def test_iam_wildcard_and_unknown_trust_policy():
    report = analyze(load("iam_wildcard.json"))
    findings = sorted((f for f in report.findings if f.rule_id == "PUL011"), key=lambda f: -f.severity)
    assert [f.severity for f in findings] == [Severity.CRITICAL, Severity.INFO]
    assert findings[0].evidence == ['policy statement Everything: Action "*" on Resource "*"']
    assert findings[1].evidence == ["assumeRolePolicy: (known after apply)"]
    assert "aws.iam.getPolicyDocument" in findings[1].remediation
    assert "plan output" not in findings[1].remediation


def test_retain_on_delete_softens_bucket_deletion():
    report = analyze(load("delete_retain.json"))
    f = next(f for f in report.findings if f.rule_id == "PUL001")
    assert f.severity is Severity.HIGH  # critical without retainOnDelete
    assert "retained (orphaned)" in f.title and "retainOnDelete: true" in f.evidence


def test_dns_record_and_versioning_resource_deleted():
    report = analyze(load("delete_retain.json"))
    dns = next(f for f in report.findings if f.rule_id == "PUL003")
    assert dns.severity is Severity.HIGH and dns.title == "DNS record will be deleted (name stops resolving)"
    versioning = next(f for f in report.findings if f.address.endswith("BucketVersioning::logs"))
    assert versioning.rule_id == "PUL002" and versioning.title == "Bucket versioning will be suspended"
    assert versioning.evidence == ["aws:s3/bucketVersioning:BucketVersioning will be deleted"]
    assert "alias" in versioning.remediation and "moved block" not in versioning.remediation
    assert not any(f.rule_id == "PUL004" for f in report.findings)  # covered by the specific rules


def test_replacement_order_from_replacement_steps():
    report = analyze(load("replacement_steps.json"))
    lb = next(f for f in report.findings if f.address.endswith("LoadBalancer::public"))
    tg = next(f for f in report.findings if f.address.endswith("TargetGroup::api"))
    assert lb.rule_id == tg.rule_id == "PUL003"
    assert lb.severity is Severity.MEDIUM and "order: create new, then delete old" in lb.evidence
    assert tg.severity is Severity.HIGH and "order: delete old, then create new (deleteBeforeReplace)" in tg.evidence
    assert 'internal: false → true (forces replacement)' in lb.evidence
    assert len(report.changes) == 3  # one per URN: stack, load balancer, target group


def test_unknown_types_fall_back_to_generic_rule():
    report = analyze(load("unknown_types.json"))
    queue = next(f for f in report.findings if f.address == "aws-native:sqs:Queue::jobs")
    assert queue.rule_id == "PUL004" and queue.severity is Severity.MEDIUM
    assert queue.evidence[:2] == ['fifoQueue: false → true (forces replacement)',
                                  'queueName: "jobs" → "jobs.fifo" (forces replacement)']
    pet = next(f for f in report.findings if f.address.startswith("random:"))
    assert pet.rule_id == "PUL004" and pet.severity is Severity.LOW
    assert not any(f.address.startswith("shop:index:Api") for f in report.findings)  # component resource


def test_protected_resource_is_softened_and_says_update_fails():
    f = next(f for f in analyze(load("unknown_types.json")).findings if f.address.endswith("Table::carts"))
    assert f.rule_id == "PUL001" and f.severity is Severity.HIGH
    assert "protected" in f.title and "protect: true" in f.evidence


def test_safeguards_turned_off():
    report = analyze(load("safeguards_off.json"))
    titles = {(f.rule_id, f.title) for f in report.findings}
    assert ("PUL002", "Deletion protection turned off") in titles
    assert ("PUL002", "Final snapshot on delete disabled") in titles
    assert ("PUL002", "Point-in-time recovery disabled") in titles
    assert ("PUL002", "Resource option no longer protects the data") in titles
    assert ("PUL012", "Database becomes reachable from the internet") in titles
    assert ("PUL014", "Multi-AZ disabled") in titles
    pitr = next(f for f in report.findings if f.title == "Point-in-time recovery disabled")
    assert pitr.evidence == ["pointInTimeRecovery.enabled: true → false"]  # no Terraform [0]
    snapshot = next(f for f in report.findings if f.title == "Final snapshot on delete disabled")
    assert snapshot.evidence == ["skipFinalSnapshot: false → true"]
    assert snapshot.remediation == "Keep skipFinalSnapshot: false and set finalSnapshotIdentifier."
    options = next(f for f in report.findings if f.title == "Resource option no longer protects the data")
    assert options.evidence == ["protect: true → false", "retainOnDelete: true → false"]


def test_engine_events_form_matches_digest():
    events = load("events.jsonl")
    assert isinstance(events, list)
    report = analyze(events)
    f = only(report, "PUL001")
    assert f.severity is Severity.CRITICAL and "order: create new, then delete old" in f.evidence
    assert 'engine: "mysql" → "postgres" (forces replacement)' in f.evidence
    assert "connectionNote changed (forces replacement)" in f.evidence  # secret: path only
    assert report.changes[-1].reasons == ["connectionNote", "engine"]


# ---- secrets -------------------------------------------------------------------------------------------

LEAKS = ("hunter2", "hunter2-plain", "AAABAKxyz-ciphertext", "s3cr3t-value", "AKIAABCDEFGHIJKLMNOP")


def _leaky() -> dict:
    rds = "aws:rds/instance:Instance"
    old = {"engine": "mysql", "password": {**SIG, "plaintext": '"hunter2"'}, "identifier": "AKIAABCDEFGHIJKLMNOP",
           "description": "postgres://admin:hunter2@db/x", "tags": {"note": "s3cr3t-value-1"}}
    new = {"engine": "postgres", "password": "[secret]", "identifier": "AKIAABCDEFGHIJKLMNOQ",
           "description": "postgres://admin:hunter2b@db/x", "tags": {"note": "s3cr3t-value-2"}}
    detailed = {k: {"kind": "update-replace", "inputDiff": True}
                for k in ("engine", "password", "identifier", "description", "tags.note")}
    db = step("replace", rds, "leaky", old, new, replaceReasons=list(detailed), detailedDiff=detailed)
    flag = step("update", "aws:rds/instance:Instance", "flag", {"deletionProtection": True},
                {"deletionProtection": {**SIG, "plaintext": "false"}})
    return preview(db, flag)


@pytest.mark.parametrize("doc", [_leaky(), load("events.jsonl"), load("safeguards_off.json")],
                         ids=["inline", "events", "safeguards"])
def test_secrets_never_reach_any_output(doc):
    report = analyze(doc)
    assert report.findings
    outputs = {name: render(report) for name, render in RENDERERS.items()}
    outputs["explain-payload"] = build_input(report)
    for name, text in outputs.items():
        for secret in LEAKS:
            assert secret not in text, f"{secret!r} leaked into {name}"


def test_secret_inputs_are_listed_by_path_only():
    f = only(analyze(_leaky()), "PUL001")
    assert 'engine: "mysql" → "postgres" (forces replacement)' in f.evidence
    for name in ("password", "identifier", "description", "tags.note"):
        assert f"{name} changed (forces replacement)" in f.evidence


def test_secret_value_does_not_trigger_checks():
    # deletionProtection became a secret: its value is unknown to us, so nothing is claimed about it.
    assert not any(f.address.endswith("::flag") for f in analyze(_leaky()).findings)


def test_scrub_masks():
    clean, secret, unknown = scrub({"a": "[secret]", "b": [1, {**SIG, "ciphertext": "x"}], "c": UNKNOWN, "d": 2})
    assert clean == {"a": None, "b": [1, None], "c": None, "d": 2}
    assert secret == {"a": True, "b": [False, True]}
    assert unknown == {"c": True}


# ---- bridged providers: names and shapes ---------------------------------------------------------------

def test_gcp_firewall_plural_blocks_are_translated():
    fw = "gcp:compute/firewall:Firewall"
    old = {"network": "default", "sourceRanges": ["10.0.0.0/8"], "allows": [{"protocol": "tcp", "ports": ["22"]}]}
    new = dict(old, sourceRanges=["0.0.0.0/0"])
    f = only(analyze(preview(step("update", fw, "ssh", old, new))), "PUL010")
    assert f.severity is Severity.CRITICAL and f.evidence == ["ingress: tcp port 22 from 0.0.0.0/0"]


def test_azure_nsg_security_rules_are_translated():
    nsg = "azure:network/networkSecurityGroup:NetworkSecurityGroup"
    rule = {"name": "rdp", "priority": 100, "direction": "Inbound", "access": "Allow", "protocol": "Tcp",
            "sourcePortRange": "*", "destinationPortRange": "3389", "sourceAddressPrefix": "*",
            "destinationAddressPrefix": "*"}
    f = only(analyze(preview(step("create", nsg, "web", new={"securityRules": [rule]}))), "PUL010")
    assert f.title == "RDP (3389) opened to the internet"


def test_gcp_sql_nested_objects_are_one_item_blocks():
    sql = "gcp:sql/databaseInstance:DatabaseInstance"
    old = {"databaseVersion": "POSTGRES_16", "settings": {"tier": "db-custom-2-7680", "availabilityType": "REGIONAL",
                                                         "ipConfiguration": {"authorizedNetworks": []},
                                                         "backupConfiguration": {"enabled": True}}}
    new = {"databaseVersion": "POSTGRES_16", "settings": {
        "tier": "db-custom-2-7680", "availabilityType": "ZONAL",
        "ipConfiguration": {"authorizedNetworks": [{"name": "all", "value": "0.0.0.0/0"}]},
        "backupConfiguration": {"enabled": False}}}
    report = analyze(preview(step("update", sql, "main", old, new)))
    by_title = {f.title: f for f in report.findings}
    world = by_title["Cloud SQL instance accepts connections from the whole internet"]
    assert world.rule_id == "PUL012" and world.evidence == ["settings.ipConfiguration.authorizedNetworks: + 0.0.0.0/0"]
    assert by_title["High availability disabled"].evidence == ['settings.availabilityType: "REGIONAL" → "ZONAL"']
    assert by_title["Automated backups disabled"].rule_id == "PUL002"


def test_encryption_and_logging_rules():
    report = analyze(preview(
        step("update", "aws:rds/cluster:Cluster", "db", {"storageEncrypted": True}, {"storageEncrypted": False}),
        step("update", "aws:cloudtrail/trail:Trail", "audit", {"enableLogging": True}, {"enableLogging": False}),
        step("delete", "aws:ec2/flowLog:FlowLog", "vpc", {"trafficType": "ALL"}),
    ))
    assert only(report, "PUL013").title == "Storage encryption disabled"
    logging = sorted(f.title for f in report.findings if f.rule_id == "PUL014")
    assert logging == ["CloudTrail logging stopped", "VPC flow log deleted"]
    assert not any(f.rule_id == "PUL004" for f in report.findings)


def test_iam_role_inline_policies_and_admin_attachment():
    role = "aws:iam/role:Role"
    trust = json.dumps({"Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                                       "Action": "sts:AssumeRole"}]})
    wide = json.dumps({"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]})
    report = analyze(preview(
        step("update", role, "app", {"assumeRolePolicy": trust, "inlinePolicies": []},
             {"assumeRolePolicy": trust, "inlinePolicies": [{"name": "s3", "policy": wide}]}),
        step("create", "aws:iam/rolePolicyAttachment:RolePolicyAttachment", "admin",
             new={"role": "app", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
    ))
    inline = next(f for f in report.findings if f.address.endswith("Role::app"))
    assert inline.rule_id == "PUL011" and inline.evidence[0].startswith("inlinePolicies[0].policy statement")
    attach = next(f for f in report.findings if f.address.endswith("::admin"))
    assert attach.title == "AdministratorAccess policy attached" and attach.evidence == ["policyArn: policy/AdministratorAccess"]


def test_unchanged_risk_is_not_reported_again():
    sg = "aws:ec2/securityGroup:SecurityGroup"
    ssh = {"protocol": "tcp", "fromPort": 22, "toPort": 22, "cidrBlocks": ["0.0.0.0/0"]}
    old = {"ingress": [ssh], "description": "a"}
    assert analyze(preview(step("update", sg, "web", old, dict(old, description="b")))).findings == []


def test_unknown_values_are_not_judged():
    sg = "aws:ec2/securityGroup:SecurityGroup"
    new = {"ingress": [{"protocol": "tcp", "fromPort": 22, "toPort": 22, "cidrBlocks": [UNKNOWN]}]}
    assert analyze(preview(step("create", sg, "web", new=new))).findings == []
    rds = "aws:rds/instance:Instance"
    report = analyze(preview(step("update", rds, "db", {"deletionProtection": True}, {"deletionProtection": UNKNOWN})))
    assert report.findings == []


def test_native_and_kubernetes_types_use_catalogs_only():
    report = analyze(preview(
        step("delete", "kubernetes:core/v1:PersistentVolumeClaim", "data", {"spec": {"storageClassName": "gp3"}}),
        step("replace", "azure-native:network:LoadBalancer", "edge", {"sku": {"name": "Basic"}},
             {"sku": {"name": "Standard"}}, replaceReasons=["sku"]),
    ))
    pvc = next(f for f in report.findings if f.address.endswith("PersistentVolumeClaim::data"))
    assert pvc.rule_id == "PUL001" and pvc.severity is Severity.CRITICAL
    lb = next(f for f in report.findings if f.address.endswith("LoadBalancer::edge"))
    assert lb.rule_id == "PUL003" and lb.evidence[0] == "sku changed (forces replacement)"


@pytest.mark.parametrize("token,rule,severity", [
    ("cloudflare:index/r2Bucket:R2Bucket", "PUL001", Severity.CRITICAL),
    ("oci:Database/autonomousDatabase:AutonomousDatabase", "PUL001", Severity.CRITICAL),
    ("alicloud:oss/bucket:Bucket", "PUL001", Severity.CRITICAL),
    ("cloudflare:index/dnsRecord:DnsRecord", "PUL003", Severity.HIGH),
    ("oci:Dns/rrset:Rrset", "PUL003", Severity.HIGH),
    ("alicloud:dns/alidnsRecord:AlidnsRecord", "PUL003", Severity.HIGH),
])
def test_cloudflare_oci_alicloud_deletes(token, rule, severity):
    f = only(analyze(preview(step("delete", token, "r", {"name": "x"}))), rule)
    assert f.severity is severity


@pytest.mark.parametrize("token", [
    "cloudflare:index/zone:Zone", "oci:Core/instance:Instance", "alicloud:cs/managedKubernetes:ManagedKubernetes",
])
def test_cloudflare_oci_alicloud_replacements_are_downtime(token):
    f = only(analyze(preview(step("replace", token, "r", {"name": "a"}, {"name": "b"}, replaceReasons=["name"]))),
             "PUL003")
    assert f.severity >= Severity.MEDIUM


def test_catalog_tables_point_at_known_terraform_types():
    for token, tf_type in BRIDGED.items():
        if token.split(":", 1)[0] in ("cloudflare", "oci", "alicloud"):
            assert tf_type in STATEFUL or tf_type in TRAFFIC or is_dns_record(tf_type), token
    for token, tf_type in NATIVE.items():
        assert tf_type in STATEFUL or tf_type in TRAFFIC or is_dns_record(tf_type), token
    assert BRIDGED["aws:rds/instance:Instance"] == "aws_db_instance"
    assert BRIDGED["gcp:sql/databaseInstance:DatabaseInstance"] == "google_sql_database_instance"
    assert BRIDGED["azure:storage/account:Account"] == "azurerm_storage_account"
    assert len(set(BRIDGED.values())) == len(BRIDGED)


# ---- input handling ------------------------------------------------------------------------------------

def test_failed_preview_is_an_error():
    doc = {"steps": [], "diagnostics": [{"severity": "error", "message": "unable to replace protected resource"}]}
    with pytest.raises(ValueError, match="preview failed"):
        parse_preview(doc)


@pytest.mark.parametrize("doc, message", [
    ({"resource_changes": []}, "Terraform plan or CloudFormation"),
    ({"foo": 1}, "not a Pulumi preview"),
    ({"steps": {"a": 1}}, "steps must be a list"),
    ("text", "not a Pulumi preview"),
])
def test_bad_input_raises_value_error(doc, message):
    with pytest.raises(ValueError, match=message):
        analyze(doc)


def test_invalid_json_text():
    with pytest.raises(ValueError, match="not valid JSON"):
        parse_preview_text("{not json", "preview.json")
    with pytest.raises(ValueError, match="empty"):
        parse_preview_text("  ", "preview.json")


def test_path_parsing_round_trip():
    assert parse_path('settings.ipConfiguration.authorizedNetworks[0].value') == (
        "settings", "ipConfiguration", "authorizedNetworks", 0, "value")
    assert parse_path('tags["kubernetes.io/role"]') == ("tags", "kubernetes.io/role")
    assert render_path(("tags", "kubernetes.io/role")) == 'tags["kubernetes.io/role"]'


def test_address_keeps_name_with_separator():
    report = analyze(preview(step("delete", "aws:sqs/queue:Queue", "jobs::dlq", {"name": "dlq"})))
    assert report.findings[0].address == "aws:sqs/queue:Queue::jobs::dlq"


# ---- CLI -----------------------------------------------------------------------------------------------

def test_cli_text_and_fail_on(capsys, monkeypatch):
    monkeypatch.chdir(FIXTURES)
    assert main(["pulumi", "rds_replace.json", "--fail-on", "high", "--no-config"]) == 1
    out = capsys.readouterr().out
    assert out.startswith("blastradius · pulumi · 1 replace") and "PUL001" in out
    assert main(["pulumi", "clean.json", "--quiet", "--fail-on", "high", "--no-config"]) == 0
    assert capsys.readouterr().out == ""


def test_cli_ignore_by_rule_and_address(capsys, monkeypatch):
    monkeypatch.chdir(FIXTURES)
    assert main(["pulumi", "rds_replace.json", "--fail-on", "high", "--no-config",
                 "--ignore", "PUL001:aws:rds/instance:Instance::ord*"]) == 0


def test_cli_sarif(capsys, monkeypatch):
    monkeypatch.chdir(FIXTURES)
    assert main(["pulumi", "sg_ssh_world.json", "--format", "sarif", "--no-config"]) == 0
    sarif = json.loads(capsys.readouterr().out)
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0" and run["properties"]["source"] == "pulumi"
    result = run["results"][0]
    assert result["ruleId"] == "PUL010" and result["level"] == "error"
    location = result["locations"][0]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "sg_ssh_world.json"
    assert location["logicalLocations"][0]["fullyQualifiedName"] == "aws:ec2/securityGroup:SecurityGroup::web"


def test_cli_events_and_stdin(capsys, monkeypatch):
    import io

    monkeypatch.setattr("sys.stdin", io.StringIO((FIXTURES / "events.jsonl").read_text()))
    assert main(["pulumi", "-", "--format", "json", "--no-config"]) == 0
    d = json.loads(capsys.readouterr().out)
    assert d["source"] == "pulumi" and d["max_severity"] == "critical"


def test_cli_directory_merges_stacks(tmp_path, capsys, monkeypatch):
    for stack, fixture in (("prod", "rds_replace.json"), ("dev", "sg_ssh_world.json"), ("ci", "events.jsonl")):
        d = tmp_path / "previews" / stack
        d.mkdir(parents=True)
        shutil.copy(FIXTURES / fixture, d / fixture)
    (tmp_path / "previews" / "dev" / "Pulumi.dev.json").write_text('{"config": 1, "foo": [1]}')
    (tmp_path / "previews" / "dev" / "package.json").write_text('{"name": "x"}')
    monkeypatch.chdir(tmp_path)
    assert main(["pulumi", "previews", "--format", "json", "--no-config"]) == 0
    d = json.loads(capsys.readouterr().out)
    assert [s["name"] for s in d["stacks"]] == ["previews/ci", "previews/dev", "previews/prod"]
    assert "previews/prod: aws:rds/instance:Instance::orders" in {f["address"] for f in d["findings"]}


def test_cli_errors_exit_2(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "bad.json").write_text("{nope")
    (tmp_path / "empty").mkdir()
    assert main(["pulumi", "bad.json", "--no-config"]) == 2
    assert main(["pulumi", "empty", "--no-config"]) == 2
    err = capsys.readouterr().err
    assert "pulumi preview --json" in err
