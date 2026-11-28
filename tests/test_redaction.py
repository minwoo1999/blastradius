"""Secrets planted in attributes whose names do not look secret must never reach any output.

Replacement evidence used to print before/after values of whatever attribute forced the
replacement. These tests plant credentials in such attributes across Terraform and CloudFormation
and check every renderer plus the payload sent to the LLM summary.
"""

from __future__ import annotations

import json

import pytest

from blastradius import cloudformation, terraform
from blastradius.explain import build_input
from blastradius.report import RENDERERS
from blastradius.terraform.values import is_safe_to_print, is_secret_name, looks_secret_value

SECRETS = (
    "hunter2",
    "s3cr3t-value",
    "eyJhbGciOiJIUzI1NiJ9",
    "AKIAABCDEFGHIJKLMNOP",
    "ghp_abcdefghijklmnop1234567890",
    "oldsecret",
    "Sup3rS3cretTok3nValue0123456789",
    "-----BEGIN",
    "AccountKey=abc",
)


def tf_plan(*rcs: dict) -> dict:
    return {"format_version": "1.2", "resource_changes": list(rcs)}


def tf_rc(address: str, rtype: str, actions: list[str], before=None, after=None, **change) -> dict:
    return {"address": address, "mode": "managed", "type": rtype, "name": address.split(".")[-1],
            "change": {"actions": actions, "before": before, "after": after, **change}}


def cfn_target(name: str, before, after, recreation: str = "Always") -> dict:
    return {"Target": {"Attribute": "Properties", "Name": name, "RequiresRecreation": recreation,
                       "Path": f"/Properties/{name}", "AttributeChangeType": "Modify",
                       "BeforeValue": before, "AfterValue": after},
            "Evaluation": "Static", "ChangeSource": "DirectModification"}


def cfn_changeset(*rcs: dict) -> dict:
    return {"ChangeSetId": "arn:aws:cloudformation:us-east-1:123456789012:changeSet/cs/1", "StackName": "S",
            "Changes": [{"Type": "Resource", "ResourceChange": rc} for rc in rcs]}


def cfn_replace(logical: str, rtype: str, props_before: dict, props_after: dict) -> dict:
    return {"Action": "Modify", "LogicalResourceId": logical, "ResourceType": rtype, "Replacement": "True",
            "Scope": ["Properties"], "PolicyAction": "ReplaceAndDelete",
            "Details": [cfn_target(k, json.dumps(props_before[k]) if not isinstance(props_before[k], str)
                                   else props_before[k],
                                   json.dumps(props_after[k]) if not isinstance(props_after[k], str)
                                   else props_after[k]) for k in props_after],
            "BeforeContext": json.dumps({"Properties": props_before}),
            "AfterContext": json.dumps({"Properties": props_after})}


def leaky_terraform_plan() -> dict:
    before = {
        "connection_url": "postgres://admin:hunter2@db.internal/app",
        "description": "postgres://admin:hunter2@db.internal/app",
        "settings": [{"env": {"X": "s3cr3t-value-1"}, "labels": {"note": "Sup3rS3cretTok3nValue0123456789"}}],
        "comment": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl",
        "name": "AKIAABCDEFGHIJKLMNOP",          # allow-listed name, but the value is a key
        "identifier": "ghp_abcdefghijklmnop1234567890",
        "tls": "-----BEGIN PRIVATE KEY-----",
        "storage_conn": "DefaultEndpointsProtocol=https;AccountKey=abc;",
        "username": "admin", "engine": "postgres",
    }
    after = {
        "connection_url": "postgres://admin:hunter2b@db2.internal/app",
        "description": "postgres://admin:hunter2b@db2.internal/app",
        "settings": [{"env": {"X": "s3cr3t-value-2"}, "labels": {"note": "Sup3rS3cretTok3nValue0123456789x"}}],
        "comment": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIyIn0.c2lnbmF0dXJl",
        "name": "AKIAABCDEFGHIJKLMNOQ",
        "identifier": "ghp_abcdefghijklmnop1234567891",
        "tls": "-----BEGIN PRIVATE KEY-----x",
        "storage_conn": "DefaultEndpointsProtocol=https;AccountKey=abd;",
        "username": "root", "engine": "postgres",
    }
    paths = [["connection_url"], ["description"], ["settings", 0, "env", "X"], ["settings", 0, "labels", "note"],
             ["comment"], ["name"], ["identifier"], ["tls"], ["storage_conn"], ["username"]]
    db = tf_rc("aws_db_instance.leaky", "aws_db_instance", ["delete", "create"], before, after, replace_paths=paths)
    # One side marked sensitive: the other side must not be printed either.
    half = tf_rc("aws_db_instance.half", "aws_db_instance", ["delete", "create"], {"name": "oldsecret"},
                 {"name": "newsecret"}, replace_paths=[["name"]], after_sensitive={"name": True})
    lb = tf_rc("aws_lb.leaky", "aws_lb", ["delete", "create"], {"subnet_mapping_note": "hunter2"},
               {"subnet_mapping_note": "hunter2x"}, replace_paths=[["subnet_mapping_note"]])
    other = tf_rc("aws_instance.leaky", "aws_instance", ["create", "delete"],
                  {"metadata_options": [{"http_endpoint": "postgres://u:hunter2@h"}]},
                  {"metadata_options": [{"http_endpoint": "postgres://u:hunter2@i"}]},
                  replace_paths=[["metadata_options", 0, "http_endpoint"]])
    return tf_plan(db, half, lb, other)


def leaky_changeset() -> dict:
    before = {"Engine": "mysql", "Description": "mysql://root:hunter2@db/x",
              "DBInstanceClass": "AKIAABCDEFGHIJKLMNOP", "Comment": "Sup3rS3cretTok3nValue0123456789",
              "DBName": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"}
    after = {"Engine": "postgres", "Description": "mysql://root:hunter2b@db/x",
             "DBInstanceClass": "AKIAABCDEFGHIJKLMNOQ", "Comment": "Sup3rS3cretTok3nValue0123456789y",
             "DBName": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIyIn0.c2ln"}
    db = cfn_replace("Db", "AWS::RDS::DBInstance", before, after)
    fn = cfn_replace("Fn", "AWS::Lambda::Function", {"Environment": {"Variables": {"DB": "s3cr3t-value-1"}}},
                     {"Environment": {"Variables": {"DB": "s3cr3t-value-2"}}})
    return cfn_changeset(db, fn)


def _reports():
    return [terraform.analyze(leaky_terraform_plan()), cloudformation.analyze(leaky_changeset())]


@pytest.mark.parametrize("report", _reports(), ids=["terraform", "cloudformation"])
def test_planted_secrets_never_reach_any_output(report):
    assert report.findings, "fixture should produce replacement findings"
    outputs = {name: render(report) for name, render in RENDERERS.items()}
    outputs["explain-payload"] = build_input(report)
    for name, text in outputs.items():
        for secret in SECRETS:
            assert secret not in text, f"{secret!r} leaked into {name}"


def test_terraform_replace_lists_path_without_values():
    report = terraform.analyze(leaky_terraform_plan())
    evidence = [e for f in report.findings if f.address == "aws_db_instance.leaky" for e in f.evidence]
    assert "connection_url changed (forces replacement)" in evidence
    assert "settings[0].env.X changed (forces replacement)" in evidence
    assert "name changed (forces replacement)" in evidence
    half = [e for f in report.findings if f.address == "aws_db_instance.half" for e in f.evidence]
    assert "name changed (forces replacement)" in half


def test_terraform_replace_still_shows_safe_identifiers():
    before = {"engine": "mysql", "engine_version": "8.0.35", "instance_class": "db.t3.micro",
              "availability_zone": "us-east-1a", "port": 3306, "multi_az": False, "allocated_storage": 20,
              "vpc_security_group_ids": ["sg-0123"], "cidr_block": "10.0.0.0/16"}
    after = {"engine": "postgres", "engine_version": "16.4", "instance_class": "db.r6g.large",
             "availability_zone": "us-east-1b", "port": 5432, "multi_az": True, "allocated_storage": 50,
             "vpc_security_group_ids": ["sg-0456"], "cidr_block": "10.1.0.0/16"}
    report = terraform.analyze(tf_plan(tf_rc("aws_db_instance.ok", "aws_db_instance", ["delete", "create"],
                                             before, after, replace_paths=[[k] for k in after])))
    evidence = report.findings[0].evidence
    for line in ('engine: "mysql" → "postgres" (forces replacement)',
                 'engine_version: "8.0.35" → "16.4" (forces replacement)',
                 'instance_class: "db.t3.micro" → "db.r6g.large" (forces replacement)',
                 'availability_zone: "us-east-1a" → "us-east-1b" (forces replacement)',
                 "port: 3306 → 5432 (forces replacement)",
                 "multi_az: false → true (forces replacement)",
                 "allocated_storage: 20 → 50 (forces replacement)",
                 'vpc_security_group_ids: ["sg-0123"] → ["sg-0456"] (forces replacement)',
                 'cidr_block: "10.0.0.0/16" → "10.1.0.0/16" (forces replacement)'):
        assert line in evidence


def test_cloudformation_replace_keeps_safe_and_hides_unsafe_values():
    report = cloudformation.analyze(leaky_changeset())
    evidence = [e for f in report.findings if f.address == "Db" for e in f.evidence]
    assert 'Engine: "mysql" → "postgres" (requires recreation: Always)' in evidence
    assert "Description changed (requires recreation: Always)" in evidence
    assert "DBInstanceClass changed (requires recreation: Always)" in evidence


@pytest.mark.parametrize("path", [
    ["connection_url"], ["database_uri"], ["settings", 0, "env", "X"], ["environment", "variables", "A"],
    ["access_key_id"], ["userkey"], ["dsn"], ["auth"], ["auth_header"], ["session_cookie"], ["bearer"],
    ["tls_cert"], ["private_ip_hint"], ["apikey"], ["passwd"], ["DatabaseUrl"], ["ConnectionUri"],
    ["Environment", "Variables", "X"], ["ClientCredential"],
])
def test_secret_names(path):
    assert is_secret_name(path)


@pytest.mark.parametrize("path", [
    ["engine"], ["instance_class"], ["authorization_type"], ["AuthType"], ["availability_zone"],
    ["cidr_blocks"], ["name"], ["EngineVersion"], ["auth_mode"],
])
def test_not_secret_names(path):
    assert not is_secret_name(path)


@pytest.mark.parametrize("value", [
    "postgres://admin:hunter2@h/db", "https://example.com/x", "Server=tcp:h;Database=d;Password=p;",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig", "AKIAABCDEFGHIJKLMNOP", "ghp_abcdefghijklmnop12345",
    "-----BEGIN RSA PRIVATE KEY-----", "Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA==", ["ok", "sk-abcdef123456"],
])
def test_secret_looking_values(value):
    assert looks_secret_value(value)


@pytest.mark.parametrize("value", ["postgres", "db.t3.micro", "10.0.0.0/16", "us-east-1a", "16.4", 5432, True])
def test_harmless_values(value):
    assert not looks_secret_value(value)


def test_safe_to_print_requires_allow_listed_name():
    assert is_safe_to_print(["engine"], "postgres")
    assert not is_safe_to_print(["description"], "postgres")
    assert not is_safe_to_print(["username"], "admin")
    assert not is_safe_to_print(["name"], "AKIAABCDEFGHIJKLMNOP")
    assert is_safe_to_print(["allocated_storage"], 20)
    assert not is_safe_to_print(["password_length"], 20)
