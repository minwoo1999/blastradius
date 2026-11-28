"""Tests for the CloudFormation / CDK change set analyzer."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from blastradius.cloudformation import analyze, load_changeset, merge_changesets, parse_changeset
from blastradius.cloudformation.changeset import describe_value, split_path
from blastradius.model import Severity
from blastradius.report import render_json, render_markdown, render_text

FIXTURES = Path(__file__).parent / "fixtures" / "cloudformation"


def load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


def changeset(*resource_changes: dict, **extra) -> dict:
    return {"ChangeSetId": "arn:aws:cloudformation:us-east-1:123456789012:changeSet/cs/1", "StackName": "S",
            "Status": "CREATE_COMPLETE", "ExecutionStatus": "AVAILABLE",
            "Changes": [{"Type": "Resource", "ResourceChange": rc} for rc in resource_changes], **extra}


def ctx(props: dict) -> str:
    return json.dumps({"Properties": props})


def rc(logical: str, rtype: str, action: str = "Modify", before: dict | None = None, after: dict | None = None,
       **extra) -> dict:
    body = {"Action": action, "LogicalResourceId": logical, "ResourceType": rtype, "Scope": [], "Details": [], **extra}
    if before is not None:
        body["BeforeContext"] = ctx(before)
    if after is not None:
        body["AfterContext"] = ctx(after)
    return body


def target(name: str, recreation: str = "Never", before=None, after=None, change: str = "Modify") -> dict:
    t = {"Attribute": "Properties", "Name": name, "RequiresRecreation": recreation, "Path": f"/Properties/{name}",
         "AttributeChangeType": change}
    if before is not None:
        t["BeforeValue"] = before
    if after is not None:
        t["AfterValue"] = after
    return {"Target": t, "Evaluation": "Static", "ChangeSource": "DirectModification"}


def only(report, rule_id: str):
    matched = [f for f in report.findings if f.rule_id == rule_id]
    assert len(matched) == 1, [(f.rule_id, f.address, f.title) for f in report.findings]
    return matched[0]


def rules(report) -> set[str]:
    return {f.rule_id for f in report.findings}


# ---- fixtures end to end ----------------------------------------------------------------------------

def test_rds_engine_change_is_critical_data_loss():
    report = analyze(load("rds_engine_replace.json"))
    assert report.source == "cloudformation"
    f = only(report, "CFN001")
    assert f.severity is Severity.CRITICAL and f.category == "data-loss"
    assert f.address == "OrdersDb1A2B3C4D"
    assert f.title == "Database will be replaced (data loss)"
    assert 'Engine: "mysql" → "postgres" (requires recreation: Always)' in f.evidence
    assert any(e.startswith("EngineVersion") and "Conditionally" in e for e in f.evidence)
    assert "policy action: ReplaceAndDelete" in f.evidence
    assert report.changes[0].action == "replace"
    assert report.changes[0].reasons == ["Engine", "EngineVersion"]


def test_password_property_never_listed_as_reason_or_evidence():
    report = analyze(load("rds_engine_replace.json"))
    assert not any("MasterUserPassword" in e for f in report.findings for e in f.evidence)


def test_s3_removal_with_retain_is_high_and_orphaned():
    report = analyze(load("s3_remove_retain.json"))
    by_addr = {f.address: f for f in report.findings if f.rule_id == "CFN001"}
    retained = by_addr["AssetsBucket"]
    assert retained.severity is Severity.HIGH
    assert "orphaned" in retained.title
    assert "policy action: Retain" in retained.evidence
    deleted = by_addr["LogsBucket"]
    assert deleted.severity is Severity.CRITICAL
    assert "cannot delete a bucket that still holds objects" in deleted.detail


def test_dns_record_removal_is_high_downtime():
    report = analyze(load("s3_remove_retain.json"))
    f = only(report, "CFN003")
    assert f.address == "AssetsAlias" and f.severity is Severity.HIGH
    assert "name stops resolving" in f.title


def test_sg_ssh_opened_to_world_uses_contexts():
    report = analyze(load("sg_ssh_world.json"))
    by_addr = {f.address: f for f in report.findings if f.rule_id == "CFN010"}
    sg = by_addr["WebSg"]
    assert sg.severity is Severity.CRITICAL
    assert sg.title == "SSH (22) opened to the internet"
    assert sg.evidence == ["SecurityGroupIngress: tcp port 22 from 0.0.0.0/0"]  # 443 was already open


def test_standalone_ingress_resource_with_string_ports():
    report = analyze(load("sg_ssh_world.json"))
    f = next(f for f in report.findings if f.address == "DbIngressFromWorld")
    assert f.severity is Severity.CRITICAL and "PostgreSQL (5432)" in f.title
    assert f.evidence == ["SecurityGroupIngress: tcp port 5432 from ::/0"]


def test_iam_wildcard_policy_and_public_trust_and_admin_arn():
    report = analyze(load("iam_wildcard.json"))
    titles = {(f.address, f.title, f.severity) for f in report.findings}
    assert ("OpsPolicyB0C1D2E3", "IAM policy grants administrator-level access", Severity.CRITICAL) in titles
    assert ("WorkerRole9F8E7D6C", "Role can be assumed by any AWS principal", Severity.CRITICAL) in titles
    assert ("WorkerRole9F8E7D6C", "AdministratorAccess policy attached", Severity.HIGH) in titles
    policy = next(f for f in report.findings if f.address == "OpsPolicyB0C1D2E3")
    assert policy.evidence == ['PolicyDocument statement Everything: Action "*" on Resource "*"']


def test_password_change_does_not_leak():
    data = load("password_change.json")
    report = analyze(data)
    outputs = [render_markdown(report), render_json(report), render_text(report)]
    for secret in ("hunter2", "S3cr3t", "tok_live_", "OLDSECRETVALUE", "NEWSECRETVALUE"):
        for out in outputs:
            assert secret not in out
    assert only(report, "CFN002").evidence == ['DeletionProtection: "true" → "false"']


def test_rds_fixture_passwords_never_rendered():
    report = analyze(load("rds_engine_replace.json"))
    for out in (render_markdown(report), render_json(report), render_text(report)):
        assert "hunter2-old-pass" not in out and "S3cr3t-Pa55w0rd!" not in out


def test_alb_replacement_is_downtime_and_fixed_name_fails():
    report = analyze(load("alb_replace.json"))
    down = only(report, "CFN003")
    assert down.severity is Severity.HIGH and down.title == "Load balancer will be replaced (traffic interruption)"
    fail = only(report, "CFN005")
    assert fail.category == "apply-failure" and fail.severity is Severity.HIGH
    assert fail.evidence[0] == 'Name: "shop-prd-alb" (unchanged)'


def test_clean_change_set_has_no_findings():
    report = analyze(load("clean.json"))
    assert report.findings == []
    assert report.action_counts() == {"create": 4}
    assert "No risky changes found" in render_markdown(report)


def test_conditional_replacement_says_may():
    report = analyze(load("conditional_replace.json"))
    table = only(report, "CFN001")
    assert table.title == "DynamoDB table may be replaced (data loss)"
    assert "Conditional" in table.detail
    assert any("only known at execution" in e and "via NamePrefix" in e for e in table.evidence)
    instance = only(report, "CFN003")
    assert instance.title == "EC2 instance may be replaced (traffic interruption)"


def test_cdk_change_set_without_property_values():
    report = analyze(load("cdk_no_values.json"))
    table = next(f for f in report.findings if f.address == "OrdersTable5A1B2C3D")
    assert table.rule_id == "CFN001" and table.severity is Severity.CRITICAL
    assert "overrideLogicalId" in table.remediation
    key = next(f for f in report.findings if f.address == "DataKeyC1D2E3F4")
    assert key.severity is Severity.HIGH and "retained" in key.title
    # CDK metadata and Lambda versions churn by design
    assert not any(f.address in ("CDKMetadata", "HandlerCurrentVersionA1B2C3D4e5f6") for f in report.findings)


def test_nested_change_set_not_loaded_is_reported_as_info():
    report = analyze(load("cdk_no_values.json"))
    f = only(report, "CFN090")
    assert f.severity is Severity.INFO
    assert f.address == "ApiNestedStackApiNestedStackResource9C1B2A3D"
    assert "CFN090" in render_markdown(report)


# ---- loading ----------------------------------------------------------------------------------------

def test_paginated_pages_are_merged(tmp_path):
    data = load("s3_remove_retain.json")
    page1 = {**data, "Changes": data["Changes"][:2], "NextToken": "abc"}
    page2 = {**data, "Changes": data["Changes"][2:]}
    path = tmp_path / "pages.json"
    path.write_text(json.dumps([page1, page2]))
    merged = load_changeset(path)
    assert len(merged["Changes"]) == 3 and "NextToken" not in merged
    assert {c.address for c in parse_changeset(merged)} == {"AssetsBucket", "LogsBucket", "AssetsAlias"}


def test_concatenated_json_documents(tmp_path):
    data = load("s3_remove_retain.json")
    page1 = {**data, "Changes": data["Changes"][:1]}
    page2 = {**data, "Changes": data["Changes"][1:]}
    path = tmp_path / "stream.json"
    path.write_text(json.dumps(page1, indent=2) + "\n" + json.dumps(page2, indent=2) + "\n")
    assert len(analyze(load_changeset(path)).changes) == 3


def test_nested_change_set_pages_are_prefixed_and_not_flagged():
    root = load("cdk_no_values.json")
    nested_id = next(c["ResourceChange"]["ChangeSetId"] for c in root["Changes"] if c["ResourceChange"].get("ChangeSetId"))
    nested = changeset(rc("ApiGatewayAlb", "AWS::ElasticLoadBalancingV2::LoadBalancer", Replacement="True",
                          Details=[target("Scheme", "Always")]),
                       ChangeSetId=nested_id, StackName="ShopPrd-ApiNestedStack-XYZ")
    report = analyze([root, nested])
    assert "CFN090" not in rules(report)
    f = next(f for f in report.findings if f.rule_id == "CFN003")
    assert f.address == "ApiNestedStackApiNestedStackResource9C1B2A3D/ApiGatewayAlb"


def test_empty_change_set_is_not_an_error():
    report = analyze({"ChangeSetId": "x", "Status": "FAILED",
                      "StatusReason": "The submitted information didn't contain changes. Submit different information "
                                      "to create a change set.", "Changes": []})
    assert report.findings == [] and report.changes == []


@pytest.mark.parametrize("doc, message", [
    ({"ChangeSetId": "x", "Status": "CREATE_IN_PROGRESS", "Changes": []}, "not ready"),
    ({"ChangeSetId": "x", "Status": "FAILED", "StatusReason": "Template error: boom", "Changes": []}, "boom"),
    ({"format_version": "1.2", "resource_changes": []}, "not a describe-change-set"),
])
def test_bad_input_raises_value_error(doc, message):
    with pytest.raises(ValueError, match=message):
        analyze(doc)


def test_invalid_json_file(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{not json")
    with pytest.raises(ValueError, match="not valid JSON"):
        load_changeset(path)


def test_merge_is_idempotent():
    merged = merge_changesets(load("alb_replace.json"))
    assert merge_changesets(merged) is merged


# ---- rules on inline change sets --------------------------------------------------------------------

def test_sqs_queue_removal_is_medium():
    report = analyze(changeset(rc("JobsQueue", "AWS::SQS::Queue", "Remove", PolicyAction="Delete")))
    assert only(report, "CFN001").severity is Severity.MEDIUM


def test_snapshot_policy_lowers_severity():
    report = analyze(changeset(rc("Db", "AWS::RDS::DBCluster", "Remove", PolicyAction="Snapshot")))
    f = only(report, "CFN001")
    assert f.severity is Severity.HIGH and "final snapshot" in f.title


def test_generic_replacement_and_removal():
    report = analyze(changeset(
        rc("Topic", "AWS::SNS::Topic", Replacement="True", Details=[target("TopicName", "Always")]),
        rc("Alarm", "AWS::CloudWatch::Alarm", "Remove"),
    ))
    by_addr = {f.address: f for f in report.findings}
    assert by_addr["Topic"].rule_id == "CFN004" and by_addr["Topic"].severity is Severity.MEDIUM
    assert by_addr["Alarm"].rule_id == "CFN004" and by_addr["Alarm"].severity is Severity.LOW


def test_details_values_used_without_contexts():
    report = analyze(changeset(rc("Bucket", "AWS::S3::Bucket", Replacement="False",
                                  Details=[{"Target": {"Attribute": "Properties", "RequiresRecreation": "Never",
                                                       "Path": "/Properties/VersioningConfiguration/Status",
                                                       "BeforeValue": "Enabled", "AfterValue": "Suspended",
                                                       "AttributeChangeType": "Modify"}}])))
    f = only(report, "CFN002")
    assert f.title == "Bucket versioning suspended"
    assert f.evidence == ['VersioningConfiguration.Status: "Enabled" → "Suspended"']


def test_property_rules_silent_without_values():
    report = analyze(changeset(rc("Db", "AWS::RDS::DBInstance", Replacement="False", Scope=["Properties"],
                                  Details=[target("DeletionProtection")])))
    assert report.findings == []


def test_backup_retention_and_pitr_and_public_access():
    report = analyze(changeset(
        rc("Db", "AWS::RDS::DBInstance", before={"BackupRetentionPeriod": "7", "PubliclyAccessible": False},
           after={"BackupRetentionPeriod": "0", "PubliclyAccessible": "true"}),
        rc("Table", "AWS::DynamoDB::Table", before={"PointInTimeRecoverySpecification": {"PointInTimeRecoveryEnabled": True}},
           after={}),
    ))
    titles = {(f.rule_id, f.address, f.title) for f in report.findings}
    assert ("CFN002", "Db", "Automated backups disabled") in titles
    assert ("CFN012", "Db", "Database becomes reachable from the internet") in titles
    assert ("CFN002", "Table", "Point-in-time recovery disabled") in titles


def test_public_access_block_weakened_is_one_finding():
    pab = {"BlockPublicAcls": True, "BlockPublicPolicy": True, "IgnorePublicAcls": True, "RestrictPublicBuckets": True}
    report = analyze(changeset(rc("Site", "AWS::S3::Bucket", before={"PublicAccessBlockConfiguration": pab}, after={})))
    f = only(report, "CFN012")
    assert f.title == "S3 public access block weakened" and len(f.evidence) == 4


def test_lambda_url_without_auth_on_create():
    report = analyze(changeset(rc("FnUrl", "AWS::Lambda::Url", "Add", after={"AuthType": "NONE", "TargetFunctionArn": "x"})))
    f = only(report, "CFN012")
    assert f.severity is Severity.MEDIUM and f.evidence == ['AuthType: "NONE"']


def test_encryption_and_logging_turned_off():
    report = analyze(changeset(
        rc("Vol", "AWS::EC2::Volume", before={"Encrypted": True}, after={"Encrypted": False}),
        rc("Bucket", "AWS::S3::Bucket", before={"BucketEncryption": {"ServerSideEncryptionConfiguration": []}}, after={}),
        rc("Trail", "AWS::CloudTrail::Trail", before={"IsLogging": True}, after={"IsLogging": False}),
        rc("Db", "AWS::RDS::DBInstance", before={"MultiAZ": True}, after={"MultiAZ": False}),
        rc("OldTrail", "AWS::CloudTrail::Trail", "Remove"),
    ))
    found = {(f.rule_id, f.address) for f in report.findings}
    assert {("CFN013", "Vol"), ("CFN013", "Bucket"), ("CFN014", "Trail"), ("CFN014", "Db"),
            ("CFN014", "OldTrail")} <= found
    assert ("CFN004", "OldTrail") not in found


def test_deletion_policy_weakened():
    report = analyze(changeset(rc("Bucket", "AWS::S3::Bucket", Replacement="False", Scope=["DeletionPolicy"],
                                  Details=[{"Target": {"Attribute": "DeletionPolicy", "BeforeValue": "Retain",
                                                       "AfterValue": "Delete", "AttributeChangeType": "Modify"}}])))
    f = only(report, "CFN002")
    assert f.severity is Severity.HIGH and f.evidence == ["DeletionPolicy: Retain → Delete"]


def test_deletion_policy_scope_without_values_is_medium():
    report = analyze(changeset(rc("Bucket", "AWS::S3::Bucket", Replacement="False", Scope=["DeletionPolicy"],
                                  Details=[{"Target": {"Attribute": "DeletionPolicy", "AttributeChangeType": "Modify"}}])))
    assert only(report, "CFN002").severity is Severity.MEDIUM


def test_existing_world_ingress_is_not_reflagged():
    rule = {"IpProtocol": "-1", "CidrIp": "0.0.0.0/0"}
    report = analyze(changeset(rc("Sg", "AWS::EC2::SecurityGroup", before={"SecurityGroupIngress": [rule]},
                                  after={"SecurityGroupIngress": [rule], "GroupDescription": "x"})))
    assert report.findings == []


def test_masked_and_unknown_values_are_not_printed():
    assert describe_value(("Engine",), "****") == "(sensitive)"
    assert describe_value(("Engine",), "{{resolve:secretsmanager:prod/db:SecretString:password}}") == "(dynamic reference)"
    assert describe_value(("Role",), "{{changeSet:KNOWN_AFTER_APPLY}}") == "(known after apply)"
    assert describe_value(("UserData",), "IyEvYmluL2Jhc2g=") == "(sensitive)"
    assert describe_value(("Tags",), ["a", "b"]) == '["a","b"]'


def test_long_values_are_truncated():
    out = describe_value(("Description",), "x" * 500)
    assert len(out) <= 80 and out.endswith("...")


def test_split_path():
    assert split_path("/Properties/SecurityGroupIngress/0/CidrIp") == ("SecurityGroupIngress", 0, "CidrIp")
    assert split_path(None) == ()


def test_json_report_shape():
    out = json.loads(render_json(analyze(load("alb_replace.json"))))
    assert out["source"] == "cloudformation"
    assert out["max_severity"] == "high"
    assert {f["rule_id"] for f in out["findings"]} == {"CFN003", "CFN005"}
