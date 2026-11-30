"""pre-commit entry point: staged manifests against HEAD, exit codes."""

import shutil
import subprocess
from pathlib import Path

import pytest

from blastradius.precommit import _split, main

K8S = Path(__file__).parent / "fixtures" / "kubernetes"
TF = Path(__file__).parent / "fixtures" / "terraform"


def git(*args: str) -> None:
    subprocess.run(["git", *args], check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    git("init", "-q")
    git("config", "user.email", "t@example.com")
    git("config", "user.name", "t")
    git("config", "commit.gpgsign", "false")
    return tmp_path


def commit_base(repo: Path, scenario: str) -> None:
    shutil.copytree(K8S / scenario / "base", repo / "k8s")
    git("add", ".")
    git("commit", "-qm", "base")


def stage_head(repo: Path, scenario: str) -> list[str]:
    shutil.rmtree(repo / "k8s")
    shutil.copytree(K8S / scenario / "head", repo / "k8s")
    git("add", "-A", ".")
    return sorted(str(p.relative_to(repo)) for p in (repo / "k8s").rglob("*.yaml"))


def test_selector_change_blocks_commit(repo, capsys):
    commit_base(repo, "selector_change")
    files = stage_head(repo, "selector_change")
    assert main(["k8s", *files]) == 1
    assert "K8S001" in capsys.readouterr().out


def test_unstaged_edit_is_not_what_is_checked(repo, capsys):
    commit_base(repo, "selector_change")
    files = stage_head(repo, "selector_change")
    git("reset", "-q")                       # nothing staged: the index equals HEAD
    assert main(["k8s", *files]) == 0
    assert capsys.readouterr().out == ""


def test_deleted_manifest_is_picked_up_even_though_not_passed(repo, capsys):
    commit_base(repo, "pvc_deleted")
    git("rm", "-q", "k8s/pvc.yaml")
    assert main(["k8s"]) == 1                # pre-commit passes no names for deleted files
    assert "K8S002" in capsys.readouterr().out


def test_fail_on_threshold_and_ignore_pass_through(repo):
    commit_base(repo, "selector_change")
    files = stage_head(repo, "selector_change")
    assert main(["k8s", "--fail-on", "critical", *files]) == 0
    assert main(["k8s", "--ignore", "K8S001", *files]) == 0


def test_new_file_and_non_manifests(repo):
    (repo / "README.md").write_text("x")
    git("add", ".")
    assert main(["k8s", "README.md"]) == 0
    assert main(["k8s"]) == 0


def test_terraform_mode(repo, capsys):
    shutil.copy(TF / "rds_replace.json", repo / "plan.json")
    shutil.copy(TF / "clean.json", repo / "clean-plan.json")
    assert main(["terraform", "plan.json"]) == 1
    assert "TF001" in capsys.readouterr().out
    assert main(["terraform", "clean-plan.json"]) == 0
    assert main(["terraform", "notes.txt"]) == 0


def test_invalid_input_exits_2(repo):
    (repo / "plan.json").write_text("{not json")
    assert main(["terraform", "plan.json"]) == 2


def test_split_keeps_option_values_out_of_files():
    assert _split(["--ignore", "K8S001", "--format", "markdown", "--no-config", "a.yaml"]) == (
        ["a.yaml"], ["--ignore", "K8S001", "--format", "markdown", "--no-config"])
