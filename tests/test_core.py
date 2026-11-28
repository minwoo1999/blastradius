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


# ---------------------------------------------------------------- review fixes: config


@pytest.mark.parametrize("pattern,address,ignored", [
    ("aws_db_instance.a[0]", "aws_db_instance.a[0]", True),
    ("aws_db_instance.a[0]", "aws_db_instance.a0", False),        # [0] is literal, not a character class
    ("aws_db_instance.a[*]", "aws_db_instance.a[0]", True),
    ("aws_db_instance.a[*]", "aws_db_instance.a", False),
    ('module.m["a"].aws_db_instance.a', 'module.m["a"].aws_db_instance.a', True),
    ('module.m["*"].*', 'module.m["b"].aws_db_instance.a', True),
    ("aws_db_instance.?", "aws_db_instance.a", True),
    ("aws_db_instance.?", "aws_db_instance.ab", False),
])
def test_config_ignore_brackets_are_literal(pattern, address, ignored):
    report = Report(source="terraform", findings=[Finding("TF001", Severity.HIGH, "data-loss", address, "t")])
    assert (not Config(ignore=[f"TF001:{pattern}"]).apply(report).findings) is ignored


@pytest.mark.parametrize("text,message", [
    ("ignore: TF001\n", "ignore must be a list of strings"),
    ("ignore: [TF001, 3]\n", "ignore must be a list of strings"),
    ("fail_on: 3\n", "fail_on must be a severity name"),
    ("fail_on: urgent\n", "unknown severity"),
    ("severity: [a]\n", "severity must map rule ids"),
    ("severity: {TF001: 2}\n", "severity must map rule ids"),
    ("ignore: [TF001\n", "invalid YAML"),
    ("- a\n", "expected a mapping"),
])
def test_config_rejects_bad_types_with_file_name(tmp_path, text, message):
    path = tmp_path / "br.yml"
    path.write_text(text)
    with pytest.raises(ValueError) as exc:
        Config.load(str(path))
    assert message in str(exc.value) and "br.yml" in str(exc.value)


def test_config_valid_file(tmp_path):
    path = tmp_path / "br.yml"
    path.write_text("fail_on: medium\nignore: [TF010]\nseverity: {TF001: low}\n")
    c = Config.load(str(path))
    assert (c.fail_on, c.ignore, c.severity) == (Severity.MEDIUM, ["TF010"], {"TF001": Severity.LOW})


# ---------------------------------------------------------------- review fixes: markdown injection


def _hostile_report() -> Report:
    sid = "x`[click](https://evil.example)`"
    return Report(
        source="terraform",
        changes=[ResourceChange('aws_iam_policy.p["a`b"]', "aws_iam_policy", "create", ['policy["a`b"]'])],
        findings=[Finding("TF011", Severity.CRITICAL, "security", 'aws_iam_policy.p["a`b"]',
                          "Title with [link](https://evil.example) and <img src=x>",
                          'Detail for aws_iam_policy.p["a`b"] <details> ![i](https://evil.example/i.png)',
                          [f"policy statement {sid}: Action \"*\""], "Fix <b>it</b> `now`")],
        explanation="- see [here](https://evil.example) </details><script>x</script>",
    )


def _unbalanced_code_span(line: str) -> bool:
    return line.count("`") % 2 == 1


def _live_links(md: str) -> list[str]:
    """Markdown links that would render: outside code spans and not backslash-escaped."""
    import re

    outside = re.sub(r"`[^`]*`", "", md)
    return re.findall(r"(?<!\\)\[[^\]]*(?<!\\)\]\(https?://evil[^)]*\)", outside)


def test_markdown_neutralizes_backticks_links_and_html():
    md = render_markdown(_hostile_report())
    assert _live_links(md) == []
    assert _live_links("see [x](https://evil.example)")  # the check itself works
    assert "<img" not in md and "<script" not in md and "<b>" not in md
    assert md.count("<details>") == md.count("</details>")
    assert not [line for line in md.splitlines() if _unbalanced_code_span(line)]
    assert "`aws_iam_policy.p[\"a'b\"]`" in md


def test_markdown_plain_report_unchanged():
    md = render_markdown(_report())
    assert "`aws_db_instance.main`" in md and "- `engine`" in md


def test_iam_sid_label_is_reduced_to_plain_characters():
    from blastradius.terraform import analyze

    policy = json.dumps({"Statement": [{"Sid": "x`[click](https://evil.example)`", "Effect": "Allow",
                                        "Action": "*", "Resource": "*"}]})
    report = analyze({"resource_changes": [{"address": "aws_iam_policy.p", "type": "aws_iam_policy",
                                            "change": {"actions": ["create"], "before": None,
                                                       "after": {"policy": policy}}}]})
    evidence = report.findings[0].evidence[0]
    assert "`" not in evidence and "[" not in evidence and "(" not in evidence
    assert _live_links(render_markdown(report)) == []


# ---------------------------------------------------------------- review fixes: CLI exit codes and --no-config

_DELETE_DB = {"resource_changes": [{"address": "aws_db_instance.a", "type": "aws_db_instance",
                                    "change": {"actions": ["delete"], "before": {}, "after": None}}]}


def _write_plan(tmp_path, data) -> str:
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(data))
    return str(path)


def test_cli_unexpected_exception_exits_2_with_one_line(tmp_path, monkeypatch, capsys):
    import blastradius.terraform
    from blastradius.cli import main

    def boom(plan):
        raise RuntimeError("kaput\nsecond line")

    monkeypatch.setattr(blastradius.terraform, "analyze", boom)
    assert main(["terraform", _write_plan(tmp_path, _DELETE_DB), "--fail-on", "low"]) == 2
    err = capsys.readouterr().err.strip()
    assert "\n" not in err and "internal error: RuntimeError" in err and "issues" in err


def test_cli_invalid_yaml_input_exits_2(tmp_path, capsys):
    from blastradius.cli import main

    base = tmp_path / "base.yaml"
    base.write_text("a: [1\n")
    assert main(["kubernetes", "--base", str(base), "--head", str(base)]) == 2
    assert "error" in capsys.readouterr().err


@pytest.mark.parametrize("data", [{"resource_changes": {"a": 1}}, ["not", "a", "plan"]])
def test_cli_malformed_plan_exits_2(tmp_path, data):
    from blastradius.cli import main

    assert main(["terraform", _write_plan(tmp_path, data)]) == 2


def test_malformed_plan_entries_are_skipped():
    from blastradius.terraform import analyze

    report = analyze({"resource_changes": [
        {"address": "a", "type": "aws_db_instance", "change": [1]},
        {"address": "b", "type": "aws_db_instance", "change": {"actions": "delete"}},
        {"address": "c", "type": "aws_security_group", "change": {"actions": ["create"], "before": None, "after": {
            "ingress": [{"cidr_blocks": [["0.0.0.0/0"], {"a": 1}, 5], "protocol": "tcp"}]}}},
        {"address": "d", "type": "google_sql_database_instance", "change": {"actions": ["create"], "before": None,
         "after": {"settings": [{"ip_configuration": [{"authorized_networks": [{"value": ["0.0.0.0/0"]}]}]}]}}},
    ]})
    assert report.findings == []


def test_cli_no_config_skips_local_file(tmp_path, monkeypatch, capsys):
    from blastradius.cli import main

    monkeypatch.chdir(tmp_path)
    (tmp_path / ".blastradius.yml").write_text("ignore: [TF001]\n")
    plan = _write_plan(tmp_path, _DELETE_DB)
    assert main(["terraform", plan, "--fail-on", "high"]) == 0          # local runs still read the file
    assert main(["terraform", plan, "--fail-on", "high", "--no-config"]) == 1
    with pytest.raises(SystemExit):
        main(["terraform", plan, "--no-config", "--config", "x.yml"])  # mutually exclusive
    capsys.readouterr()
