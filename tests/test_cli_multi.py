"""Several Terraform/OpenTofu plans in one run, and --quiet."""

import json
import shutil
from pathlib import Path

import pytest

from blastradius.cli import main, stack_labels

FIXTURES = Path(__file__).parent / "fixtures" / "terraform"


@pytest.fixture
def stacks(tmp_path, monkeypatch):
    """stacks/prod (critical data loss), stacks/dev (SSH open), stacks/clean, plus JSON that is not a plan."""
    for name, fixture in (("prod", "rds_replace.json"), ("dev", "sg_ssh_world.json"), ("clean", "clean.json")):
        d = tmp_path / "stacks" / name
        d.mkdir(parents=True)
        shutil.copy(FIXTURES / fixture, d / "plan.json")
    (tmp_path / "stacks" / "dev" / "package.json").write_text('{"name": "x"}')
    (tmp_path / "stacks" / "dev" / "broken.json").write_text("{not json")
    hidden = tmp_path / "stacks" / "prod" / ".terraform"
    hidden.mkdir()
    shutil.copy(FIXTURES / "sg_ssh_world.json", hidden / "cached.json")  # caches are never scanned
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _json(capsys) -> dict:
    return json.loads(capsys.readouterr().out)


def test_directory_merges_plans_with_prefixed_addresses(stacks, capsys):
    assert main(["terraform", "stacks", "--format", "json", "--fail-on", "high"]) == 1
    d = _json(capsys)
    addresses = {f["address"] for f in d["findings"]}
    assert "stacks/prod: aws_db_instance.orders" in addresses
    assert any(a.startswith("stacks/dev: aws_security_group.") for a in addresses)
    assert not any(".terraform" in a for a in addresses)
    assert {f["stack"] for f in d["findings"]} == {"stacks/prod", "stacks/dev"}
    names = [s["name"] for s in d["stacks"]]
    assert names == ["stacks/clean", "stacks/dev", "stacks/prod"]
    prod = next(s for s in d["stacks"] if s["name"] == "stacks/prod")
    assert prod["path"] == "stacks/prod/plan.json" and prod["actions"] == {"replace": 1}
    assert prod["max_severity"] == "critical"


def test_explicit_files_and_duplicates(stacks, capsys):
    args = ["terraform", "stacks/prod/plan.json", "stacks/dev/plan.json", "stacks/prod/plan.json", "--format", "json"]
    main(args)
    d = _json(capsys)
    assert [s["name"] for s in d["stacks"]] == ["stacks/prod", "stacks/dev"]


def test_markdown_has_per_stack_table(stacks, capsys):
    main(["terraform", "stacks", "--format", "markdown"])
    md = capsys.readouterr().out
    assert "| Stack | Changes | Findings | Highest |" in md
    assert "| `stacks/prod` | 1 replace | 1 | 🟥 critical |" in md
    clean_row = next(line for line in md.splitlines() if line.startswith("| `stacks/clean` |"))
    assert clean_row.endswith("| 0 | — |")
    assert "`stacks/prod: aws_db_instance.orders`" in md


def test_single_plan_has_no_stack_prefix_or_table(stacks, capsys):
    main(["terraform", "stacks/prod", "--format", "json"])
    d = _json(capsys)
    assert "stacks" not in d
    assert d["findings"][0]["address"] == "aws_db_instance.orders"
    assert "stack" not in d["findings"][0] and "stack" not in d["changes"][0]
    main(["terraform", "stacks/prod/plan.json", "--format", "markdown"])
    assert "| Stack |" not in capsys.readouterr().out


def test_ignore_glob_matches_with_or_without_stack(stacks, capsys):
    main(["terraform", "stacks", "--format", "json", "--ignore", "TF001:aws_db_instance.*"])
    assert not any(f["rule_id"] == "TF001" for f in _json(capsys)["findings"])
    main(["terraform", "stacks", "--format", "json", "--ignore", "TF010:stacks/dev: *"])
    assert not any(f["rule_id"] == "TF010" for f in _json(capsys)["findings"])


def test_directory_without_plans_is_an_error(tmp_path, capsys):
    (tmp_path / "x.json").write_text('{"a": 1}')
    assert main(["terraform", str(tmp_path)]) == 2
    assert "no Terraform plan JSON found" in capsys.readouterr().err


def test_explicit_non_plan_file_still_errors(stacks, capsys):
    assert main(["terraform", "stacks/prod/plan.json", "stacks/dev/broken.json"]) == 2
    assert "is not JSON" in capsys.readouterr().err


def test_opentofu_plan_without_changes_is_detected(tmp_path, monkeypatch, capsys):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "tofu.json").write_text(json.dumps({"format_version": "1.2", "terraform_version": "1.8.0",
                                                          "planned_values": {"root_module": {}}}))
    shutil.copy(FIXTURES / "rds_replace.json", tmp_path / "b.json")
    monkeypatch.chdir(tmp_path)
    assert main(["terraform", ".", "--format", "json"]) == 0
    assert [s["name"] for s in _json(capsys)["stacks"]] == ["a", "b"]


@pytest.mark.parametrize("paths,labels", [
    (["stacks/prod/plan.json", "stacks/dev/plan.json"], ["stacks/prod", "stacks/dev"]),
    (["a.json", "b.json"], ["a", "b"]),
    (["env/a.json", "env/b.json"], ["env/a", "env/b"]),
    (["foo/plan.json", "foo.json"], ["foo/plan.json", "foo.json"]),
    (["-", "x/plan.json"], ["stdin", "x"]),
])
def test_stack_labels(paths, labels):
    assert stack_labels(paths) == labels


def test_quiet_suppresses_clean_output(capsys):
    assert main(["terraform", str(FIXTURES / "clean.json"), "--quiet"]) == 0
    assert capsys.readouterr().out == ""


def test_quiet_still_prints_findings_and_keeps_exit_code(capsys):
    assert main(["terraform", str(FIXTURES / "rds_replace.json"), "-q", "--fail-on", "high"]) == 1
    assert "TF001" in capsys.readouterr().out


def test_quiet_still_writes_output_file(tmp_path, capsys):
    out = tmp_path / "r.md"
    assert main(["terraform", str(FIXTURES / "clean.json"), "--quiet", "--format", "markdown", "-o", str(out)]) == 0
    assert "No risky changes found" in out.read_text()
    assert capsys.readouterr().out == ""
