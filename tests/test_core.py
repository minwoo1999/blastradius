"""Tests for the shared pieces: model, config, renderers. Analyzer-specific tests live in their own files."""

import json

import pytest

from blastradius.config import Config
from blastradius.model import Finding, Report, ResourceChange, Severity
from blastradius.report import RenderContext, comment_marker, render_json, render_markdown, render_text


def _report() -> Report:
    return Report(
        source="terraform",
        changes=[
            ResourceChange("aws_db_instance.main", "aws_db_instance", "replace", ["engine"]),
            ResourceChange("aws_s3_bucket.logs", "aws_s3_bucket", "delete"),
            ResourceChange("aws_iam_role.app", "aws_iam_role", "create"),
            ResourceChange("aws_vpc.main", "aws_vpc", "no-op"),
        ],
        findings=[
            Finding("TF004", Severity.MEDIUM, "downtime", "aws_s3_bucket.logs", "Bucket deleted"),
            Finding("TF001", Severity.CRITICAL, "data-loss", "aws_db_instance.main",
                    "Database will be replaced | pipe", "engine forces replacement", ["engine"], "Snapshot first"),
        ],
    )


def test_severity_parse():
    assert Severity.parse(" High ") is Severity.HIGH
    with pytest.raises(ValueError):
        Severity.parse("urgent")


def test_unknown_category_rejected():
    with pytest.raises(ValueError):
        Finding("X", Severity.LOW, "vibes", "a", "t")


def test_report_helpers():
    r = _report()
    assert r.max_severity is Severity.CRITICAL
    assert [f.rule_id for f in r.sorted_findings()] == ["TF001", "TF004"]
    assert r.action_counts() == {"replace": 1, "delete": 1, "create": 1, "no-op": 1}
    assert r.exceeds(Severity.HIGH)
    assert not Report(source="terraform").exceeds(Severity.INFO)


def test_markdown_has_marker_table_and_escapes_pipes():
    md = render_markdown(_report())
    assert md.startswith(comment_marker("terraform"))
    assert "Highest risk: **CRITICAL**" in md
    assert "1 replace, 1 delete, 1 create" in md
    assert "Database will be replaced \\| pipe" in md
    assert "forced by `engine`" in md
    assert "no-op" not in md.split("All changes")[1]


def test_markdown_clean_report():
    md = render_markdown(Report(source="kubernetes"))
    assert "No risky changes found" in md


def test_markdown_includes_explanation_as_quote():
    r = _report()
    r.explanation = "- first\n\n- second"
    md = render_markdown(r)
    assert "> - first\n>\n> - second" in md


def test_json_and_text():
    d = json.loads(render_json(_report()))
    assert d["max_severity"] == "critical"
    assert d["findings"][0]["severity"] in {"critical", "medium"}
    assert "TF001" in render_text(_report())


def test_config_ignore_and_override(tmp_path):
    cfg = tmp_path / "c.yml"
    cfg.write_text("fail_on: medium\nignore:\n  - TF004\n  - TF001:aws_db_*\nseverity:\n  TF009: low\n")
    c = Config.load(str(cfg))
    assert c.fail_on is Severity.MEDIUM
    r = c.apply(_report())
    assert r.findings == []


def test_config_glob_only_matches_address(tmp_path):
    c = Config(ignore=["TF001:aws_rds_*"], severity={"TF004": Severity.INFO})
    r = c.apply(_report())
    assert {f.rule_id: f.severity for f in r.findings} == {"TF001": Severity.CRITICAL, "TF004": Severity.INFO}


def test_config_missing_explicit_file_errors(tmp_path):
    with pytest.raises(FileNotFoundError):
        Config.load(str(tmp_path / "nope.yml"))


def test_config_default_absent_is_empty(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert Config.load(None) == Config()


def test_markdown_title_from_context():
    md = render_markdown(_report(), RenderContext(title="prod plan"))
    assert "### prod plan" in md
    assert "### blastradius" not in md


def test_single_input_json_has_no_stack_fields():
    r = _report()
    r.inputs = {"": "plan.json"}
    d = json.loads(render_json(r))
    assert "inputs" not in d and "stacks" not in d
    assert all("stack" not in c for c in d["changes"] + d["findings"])
    assert r.stacks == []
