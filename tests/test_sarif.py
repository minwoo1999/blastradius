"""SARIF 2.1.0 output for GitHub code scanning."""

import json
from pathlib import Path

import pytest

from blastradius.cli import main
from blastradius.model import Finding, Report, ResourceChange, Severity
from blastradius.report import FINGERPRINT_KEY, fingerprint, render_sarif

FIXTURES = Path(__file__).parent / "fixtures" / "terraform"


def _report(**inputs: str) -> Report:
    return Report(
        source="terraform",
        changes=[ResourceChange("aws_db_instance.main", "aws_db_instance", "replace", ["engine"])],
        findings=[
            Finding("TF001", Severity.CRITICAL, "data-loss", "aws_db_instance.main", "Database replaced",
                    "engine forces replacement", ["engine: a → b"], "Snapshot first"),
            Finding("TF010", Severity.HIGH, "security", "aws_security_group.a", "SSH open", remediation="Narrow it"),
            Finding("TF010", Severity.CRITICAL, "security", "aws_security_group.b", "RDP open"),
            Finding("TF004", Severity.MEDIUM, "downtime", "aws_instance.web", "Instance replaced"),
            Finding("TF014", Severity.LOW, "reliability", "aws_cloudtrail.main", "Trail stopped"),
            Finding("TF002", Severity.INFO, "data-loss", "aws_s3_bucket.x", "Versioning suspended"),
        ],
        inputs=inputs or {"": "infra/plan.json"},
    )


def _sarif(report: Report) -> dict:
    return json.loads(render_sarif(report))


def test_top_level_structure():
    doc = _sarif(_report())
    assert doc["version"] == "2.1.0"
    assert doc["$schema"].endswith("sarif-2.1.0.json")
    assert len(doc["runs"]) == 1
    driver = doc["runs"][0]["tool"]["driver"]
    assert driver["name"] == "blastradius"
    assert driver["version"] and driver["informationUri"].startswith("https://github.com/")


def test_rules_built_from_present_ids():
    run = _sarif(_report())["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == ["TF001", "TF002", "TF004", "TF010", "TF014"]
    for r in rules:
        assert r["shortDescription"]["text"]
        assert r["defaultConfiguration"]["level"] in {"error", "warning", "note"}
        assert len(r["properties"]["tags"]) == 1
    tf010 = next(r for r in rules if r["id"] == "TF010")
    assert tf010["shortDescription"]["text"] == "RDP open"  # highest-severity finding names the rule
    assert tf010["help"]["text"] == "Narrow it"
    assert tf010["properties"]["security-severity"] == "9.5"
    assert tf010["properties"]["tags"] == ["security"]
    assert "security-severity" not in next(r for r in rules if r["id"] == "TF001")["properties"]
    # ruleIndex points at the right rule
    for res in run["results"]:
        assert rules[res["ruleIndex"]]["id"] == res["ruleId"]


@pytest.mark.parametrize("severity,level,score", [
    (Severity.CRITICAL, "error", "9.5"),
    (Severity.HIGH, "error", "7.5"),
    (Severity.MEDIUM, "warning", "5.0"),
    (Severity.LOW, "note", "3.0"),
    (Severity.INFO, "note", "1.0"),
])
def test_levels_and_security_severity(severity, level, score):
    r = Report(source="terraform", findings=[Finding("TF011", severity, "security", "aws_iam_policy.p", "IAM widened")])
    run = _sarif(r)["runs"][0]
    res = run["results"][0]
    assert res["level"] == level
    assert res["properties"]["security-severity"] == score
    assert run["tool"]["driver"]["rules"][0]["defaultConfiguration"]["level"] == level


def test_non_security_findings_have_no_security_severity():
    for res in _sarif(_report())["runs"][0]["results"]:
        assert ("security-severity" in res["properties"]) == (res["properties"]["category"] == "security")


def test_locations_point_at_input_with_logical_address():
    res = _sarif(_report())["runs"][0]["results"][0]
    (loc,) = res["locations"]
    phys = loc["physicalLocation"]
    assert phys["artifactLocation"] == {"uri": "infra/plan.json", "uriBaseId": "%SRCROOT%"}
    assert phys["region"] == {"startLine": 1}
    assert loc["logicalLocations"] == [{"fullyQualifiedName": "aws_db_instance.main", "kind": "resource"}]
    assert "engine forces replacement" in res["message"]["text"]
    assert "Snapshot first" in res["message"]["text"]


def test_absolute_input_becomes_file_uri(tmp_path):
    res = _sarif(_report(**{"": str(tmp_path / "plan.json")}))["runs"][0]["results"][0]
    assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith("file://")


def test_stdin_input_has_only_logical_location():
    res = _sarif(_report(**{"": "-"}))["runs"][0]["results"][0]
    assert "physicalLocation" not in res["locations"][0]
    assert res["locations"][0]["logicalLocations"]


def test_fingerprints_are_stable_and_distinct():
    a = _sarif(_report())["runs"][0]["results"]
    b = _sarif(_report())["runs"][0]["results"]
    fa = [r["partialFingerprints"][FINGERPRINT_KEY] for r in a]
    assert fa == [r["partialFingerprints"][FINGERPRINT_KEY] for r in b]
    assert len(set(fa)) == len(fa)
    # depends on rule, address and title only (not severity, evidence or wording of the fix)
    f1 = Finding("TF001", Severity.HIGH, "data-loss", "x", "t", evidence=["a"])
    f2 = Finding("TF001", Severity.LOW, "data-loss", "x", "t", evidence=["b"], remediation="r")
    assert fingerprint(f1) == fingerprint(f2)
    assert fingerprint(f1) != fingerprint(Finding("TF001", Severity.HIGH, "data-loss", "y", "t"))


def test_clean_report_is_valid_and_empty():
    run = _sarif(Report(source="kubernetes"))["runs"][0]
    assert run["results"] == [] and run["tool"]["driver"]["rules"] == []


def test_multi_stack_results_point_at_their_own_plan():
    r = Report(source="terraform", inputs={"stacks/prod": "stacks/prod/plan.json", "stacks/dev": "stacks/dev/plan.json"})
    r.findings = [
        Finding("TF001", Severity.CRITICAL, "data-loss", "stacks/prod: aws_db_instance.a", "t", stack="stacks/prod"),
        Finding("TF001", Severity.CRITICAL, "data-loss", "stacks/dev: aws_db_instance.a", "t", stack="stacks/dev"),
    ]
    results = _sarif(r)["runs"][0]["results"]
    uris = {res["properties"]["stack"]: res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for res in results}
    assert uris == {"stacks/prod": "stacks/prod/plan.json", "stacks/dev": "stacks/dev/plan.json"}


def test_cli_sarif_end_to_end(capsys, monkeypatch):
    monkeypatch.chdir(FIXTURES.parent.parent.parent)
    assert main(["terraform", "tests/fixtures/terraform/sg_ssh_world.json", "--format", "sarif"]) == 0
    doc = json.loads(capsys.readouterr().out)
    res = doc["runs"][0]["results"]
    assert res and all(r["ruleId"].startswith("TF") for r in res)
    uri = res[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "tests/fixtures/terraform/sg_ssh_world.json"


def test_cli_sarif_kubernetes_points_at_head(capsys, monkeypatch):
    root = Path(__file__).parent.parent
    monkeypatch.chdir(root)
    head = "tests/fixtures/kubernetes/selector_change/head"
    main(["k8s", "--base", "tests/fixtures/kubernetes/selector_change/base", "--head", head, "--format", "sarif"])
    res = json.loads(capsys.readouterr().out)["runs"][0]["results"]
    assert res and res[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == head
