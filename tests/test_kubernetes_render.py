"""--kustomize / --helm: argument construction, error paths and cleanup (kubectl/helm mocked, real git),
plus end-to-end renders in a temporary git repository when kubectl (or kustomize) and helm are installed."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from blastradius.cli import main
from blastradius.kubernetes import render
from blastradius.kubernetes.render import RenderError, RenderOptions, render_pair

FIXTURES = Path(__file__).parent / "fixtures" / "render"
REAL_RUN = subprocess.run
DEPLOY = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {name}\n"


# ---------------------------------------------------------------- a throwaway git repository


def git(repo: Path, *args: str) -> str:
    return REAL_RUN(["git", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *args], cwd=repo,
                    check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_AUTHOR_NAME", "t")
    monkeypatch.setenv("GIT_AUTHOR_EMAIL", "t@example.com")
    monkeypatch.setenv("GIT_COMMITTER_NAME", "t")
    monkeypatch.setenv("GIT_COMMITTER_EMAIL", "t@example.com")
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    monkeypatch.chdir(root)
    return root.resolve()


def put(repo: Path, rel: str, text: str = "x\n") -> Path:
    p = repo / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def commit(repo: Path, message: str = "c") -> None:
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", message)


def copy_tree(src: Path, dst: Path) -> None:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)


# ---------------------------------------------------------------- mocked kubectl / helm


class Fake:
    """Replaces subprocess.run for everything except git. Records commands; ``reply(cmd)`` gives stdout."""

    def __init__(self, monkeypatch, tools=("kubectl", "helm"), reply=None, fail=None):
        self.calls: list[list[str]] = []
        self.reply = reply or (lambda cmd: DEPLOY.format(name="web"))
        self.fail = fail
        monkeypatch.setattr(render.shutil, "which", lambda t: f"/usr/bin/{t}" if t in tools else None)
        monkeypatch.setattr(render.subprocess, "run", self)

    def __call__(self, cmd, **kwargs):
        if cmd[0] == "git":
            return REAL_RUN(cmd, **kwargs)
        self.calls.append(cmd)
        if self.fail and self.fail(cmd):
            return subprocess.CompletedProcess(cmd, 1, "", "Error: boom\n  second   line\n")
        return subprocess.CompletedProcess(cmd, 0, self.reply(cmd), "")


def base_dirs() -> list[Path]:
    return sorted(Path(render.tempfile.gettempdir()).glob("blastradius-base-*"))


def test_kustomize_commands_and_base_from_ref(repo, monkeypatch):
    put(repo, "k8s/app/kustomization.yaml", "old\n")
    commit(repo)
    put(repo, "k8s/app/kustomization.yaml", "new\n")
    seen: dict[str, str] = {}

    def reply(cmd):
        seen[cmd[2]] = Path(cmd[2], "kustomization.yaml").read_text()   # content of the tree being rendered
        return DEPLOY.format(name="web")

    fake = Fake(monkeypatch, reply=reply)
    base, head, notes = render_pair(RenderOptions(kustomize="k8s/app"))
    assert len(base) == len(head) == 1
    head_cmd, base_cmd = fake.calls
    assert head_cmd == ["kubectl", "kustomize", str(repo / "k8s/app")]
    assert base_cmd[:2] == ["kubectl", "kustomize"] and base_cmd[2] != head_cmd[2]
    assert seen[head_cmd[2]] == "new\n" and seen[base_cmd[2]] == "old\n"
    assert "main" in notes[0]
    assert not Path(base_cmd[2]).exists()


def test_falls_back_to_kustomize_binary(repo, monkeypatch):
    put(repo, "app/kustomization.yaml")
    commit(repo)
    fake = Fake(monkeypatch, tools=("kustomize",))
    render_pair(RenderOptions(kustomize="app"))
    assert [c[:2] for c in fake.calls] == [["kustomize", "build"]] * 2


def test_no_kustomize_tool_is_one_line_error(repo, monkeypatch):
    Fake(monkeypatch, tools=())
    with pytest.raises(RenderError, match="neither kubectl nor kustomize"):
        render_pair(RenderOptions(kustomize="app"))


def test_missing_at_base_is_empty_base(repo, monkeypatch):
    put(repo, "README.md")
    commit(repo)
    put(repo, "k8s/new/kustomization.yaml")
    fake = Fake(monkeypatch)
    base, head, notes = render_pair(RenderOptions(kustomize="k8s/new"))
    assert base == [] and len(head) == 1
    assert len(fake.calls) == 1                       # only the head was rendered
    assert any("does not exist at main" in n for n in notes)


def test_directory_without_kustomization_at_base_is_empty_base(repo, monkeypatch):
    put(repo, "k8s/app/deployment.yaml")
    commit(repo)
    put(repo, "k8s/app/kustomization.yaml")
    Fake(monkeypatch)
    base, head, _ = render_pair(RenderOptions(kustomize="k8s/app"))
    assert base == [] and len(head) == 1


def test_helm_commands(repo, monkeypatch):
    put(repo, "charts/web/Chart.yaml")
    put(repo, "charts/web/values.yaml", "a: 1\n")
    put(repo, "charts/web/prod.yaml", "a: 2\n")
    commit(repo)
    put(repo, "charts/web/extra.yaml", "a: 3\n")      # new in the working tree only
    fake = Fake(monkeypatch)
    opts = RenderOptions(helm="charts/web", values=["charts/web/values.yaml", "charts/web/extra.yaml"],
                         sets=["image.tag=v2", "x=y"], namespace="prod")
    _, _, notes = render_pair(opts)
    head_cmd, base_cmd = fake.calls
    chart = str(repo / "charts/web")
    assert head_cmd == ["helm", "template", "web", chart, "-f", str(repo / "charts/web/values.yaml"),
                        "-f", str(repo / "charts/web/extra.yaml"), "--set", "image.tag=v2", "--set", "x=y",
                        "--namespace", "prod"]
    assert base_cmd[:3] == ["helm", "template", "web"] and base_cmd[3] != chart
    # extra.yaml does not exist at the base ref: skipped there, values.yaml comes from the base tree
    assert base_cmd.count("-f") == 1 and base_cmd[base_cmd.index("-f") + 1].endswith("charts/web/values.yaml")
    assert base_cmd[base_cmd.index("-f") + 1] != head_cmd[head_cmd.index("-f") + 1]
    assert base_cmd[-2:] == ["--namespace", "prod"]
    assert any("extra.yaml" in n and "skipped" in n for n in notes)


def test_helm_objects_without_namespace_land_in_the_release_namespace(repo, monkeypatch, capsys):
    """prometheus 22.7.0 -> 23.0.0: a subchart starts writing metadata.namespace. Helm updates the objects in
    place, so this must not look like a StatefulSet and Service deleted from "default" (K8S002, K8S003)."""
    put(repo, "charts/prometheus/Chart.yaml")
    commit(repo)
    chart = str(repo / "charts/prometheus")
    side = {True: (FIXTURES / "helm_namespace/head.yaml").read_text(),
            False: (FIXTURES / "helm_namespace/base.yaml").read_text()}
    Fake(monkeypatch, reply=lambda cmd: side[cmd[3] == chart])
    base, head, _ = render_pair(RenderOptions(helm="charts/prometheus", namespace="eval", release="rel"))
    assert {d["metadata"]["namespace"] for d in base + head} == {"eval"}
    assert main(["kubernetes", "--helm", "charts/prometheus", "--namespace", "eval", "--release", "rel",
                 "--format", "json"]) == 0
    assert '"findings": []' in capsys.readouterr().out


def test_helm_namespace_fill_skips_cluster_scoped_and_defaults_to_default():
    docs = [{"kind": "ClusterRole", "metadata": {"name": "r"}},
            {"kind": "ConfigMap", "metadata": {"name": "c"}},
            {"kind": "ConfigMap", "metadata": {"name": "d", "namespace": "other"}}]
    out = render.in_release_namespace(docs, "default")
    assert [d["metadata"].get("namespace") for d in out] == [None, "default", "other"]


def test_helm_release_override_and_outside_values(repo, monkeypatch, tmp_path):
    put(repo, "c/Chart.yaml")
    commit(repo)
    outside = tmp_path / "shared.yaml"
    outside.write_text("a: 1\n")
    fake = Fake(monkeypatch)
    render_pair(RenderOptions(helm="c", values=[str(outside)], release="prod-web"))
    for cmd in fake.calls:
        assert cmd[2] == "prod-web" and cmd[cmd.index("-f") + 1] == str(outside.resolve())


def test_helm_dependency_build_only_when_lock_without_charts(repo, monkeypatch):
    put(repo, "c/Chart.yaml")
    put(repo, "c/Chart.lock")
    commit(repo)
    fake = Fake(monkeypatch)
    render_pair(RenderOptions(helm="c"))
    deps = [c for c in fake.calls if c[:3] == ["helm", "dependency", "build"]]
    assert len(deps) == 2                            # head (no charts/) and the base checkout

    put(repo, "c/charts/dep.tgz")
    fake = Fake(monkeypatch)
    render_pair(RenderOptions(helm="c"))
    assert len([c for c in fake.calls if c[:3] == ["helm", "dependency", "build"]]) == 1   # base still lacks charts/


def test_helm_not_installed(repo, monkeypatch):
    put(repo, "c/Chart.yaml")
    commit(repo)
    Fake(monkeypatch, tools=("kubectl",))
    with pytest.raises(RenderError, match="^helm not found on PATH$"):
        render_pair(RenderOptions(helm="c"))


def test_render_failure_is_one_trimmed_line_and_cleans_up(repo, monkeypatch):
    put(repo, "app/kustomization.yaml")
    commit(repo)
    before = set(base_dirs())
    # the head renders fine, the base render fails
    Fake(monkeypatch, fail=lambda cmd: "blastradius-base-" in cmd[2])
    with pytest.raises(RenderError) as err:
        render_pair(RenderOptions(kustomize="app"))
    msg = str(err.value)
    assert msg == "kubectl kustomize failed: Error: boom second line" and "\n" not in msg
    assert set(base_dirs()) == before


def test_head_failure_before_base_is_materialized(repo, monkeypatch):
    put(repo, "app/kustomization.yaml")
    commit(repo)
    fake = Fake(monkeypatch, fail=lambda cmd: True)
    with pytest.raises(RenderError, match="failed: Error: boom"):
        render_pair(RenderOptions(kustomize="app"))
    assert len(fake.calls) == 1


def test_long_stderr_is_trimmed(repo, monkeypatch):
    put(repo, "app/kustomization.yaml")
    commit(repo)

    class Loud(Fake):
        def __call__(self, cmd, **kwargs):
            if cmd[0] == "git":
                return REAL_RUN(cmd, **kwargs)
            return subprocess.CompletedProcess(cmd, 1, "", "e" * 1000)

    Loud(monkeypatch)
    with pytest.raises(RenderError) as err:
        render_pair(RenderOptions(kustomize="app"))
    assert len(str(err.value)) < 300 and str(err.value).endswith("…")


def test_unknown_ref(repo, monkeypatch):
    put(repo, "app/kustomization.yaml")
    commit(repo)
    Fake(monkeypatch)
    with pytest.raises(RenderError, match="base ref 'nope' not found.*fetch-depth: 0"):
        render_pair(RenderOptions(kustomize="app", base_ref="nope"))


def test_default_ref_prefers_origin_head_then_main(repo, monkeypatch):
    put(repo, "app/kustomization.yaml", "one\n")
    commit(repo)
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    git(repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
    Fake(monkeypatch)
    assert render.DEFAULT_BASE_REFS == ("origin/HEAD", "main")
    assert render._resolve_ref(repo, None)[0] == "origin/HEAD"
    git(repo, "symbolic-ref", "--delete", "refs/remotes/origin/HEAD")
    assert render._resolve_ref(repo, None)[0] == "main"
    git(repo, "branch", "-m", "main", "trunk")
    with pytest.raises(RenderError, match="neither origin/HEAD nor main"):
        render._resolve_ref(repo, None)


def test_not_a_git_repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    Fake(monkeypatch)
    (tmp_path / "app").mkdir()
    with pytest.raises(RenderError, match="needs a git repository"):
        render_pair(RenderOptions(kustomize="app"))


def test_path_outside_repository_and_missing_directory(repo, monkeypatch, tmp_path):
    put(repo, "app/kustomization.yaml")
    commit(repo)
    Fake(monkeypatch)
    with pytest.raises(RenderError, match="not a directory"):
        render_pair(RenderOptions(kustomize="missing"))
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    with pytest.raises(RenderError, match="outside the git repository"):
        render_pair(RenderOptions(kustomize=str(outside)))


def test_base_checkout_does_not_touch_repo_index_or_worktrees(repo, monkeypatch):
    put(repo, "app/kustomization.yaml")
    commit(repo)
    put(repo, "staged.txt")
    git(repo, "add", "staged.txt")
    Fake(monkeypatch)
    render_pair(RenderOptions(kustomize="app"))
    assert git(repo, "diff", "--cached", "--name-only") == "staged.txt"
    assert not (repo / ".git" / "worktrees").exists()


# ---------------------------------------------------------------- option validation (CLI)


@pytest.mark.parametrize("argv, message", [
    (["--kustomize", "a", "--base", "b"], "do not combine"),
    (["--helm", "a", "--head", "h"], "do not combine"),
    (["--kustomize", "a", "--base-live"], "do not combine"),
    (["--kustomize", "a", "--values", "v.yaml"], "only apply with --helm"),
    (["--kustomize", "a", "--namespace", "n"], "only apply with --helm"),
    (["--base", "a", "--head", "b", "--set", "k=v"], "need --kustomize or --helm"),
    (["--base", "a", "--head", "b", "--base-ref", "main"], "need --kustomize or --helm"),
    (["--base", "a"], "pass --base and --head"),
    ([], "pass --base and --head"),
])
def test_cli_option_errors(argv, message, capsys):
    assert main(["kubernetes", *argv]) == 2
    err = capsys.readouterr().err
    assert message in err and err.startswith("blastradius: error:")


def test_cli_kustomize_and_helm_are_mutually_exclusive(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["kubernetes", "--kustomize", "a", "--helm", "b"])
    assert exc.value.code == 2
    assert "not allowed with" in capsys.readouterr().err


def test_cli_render_error_exits_2_with_one_line(repo, monkeypatch, capsys):
    put(repo, "app/kustomization.yaml")
    commit(repo)
    Fake(monkeypatch, tools=())
    assert main(["kubernetes", "--kustomize", "app"]) == 2
    err = capsys.readouterr().err
    assert err == "blastradius: error: neither kubectl nor kustomize found on PATH\n"


def test_cli_mocked_end_to_end(repo, monkeypatch, capsys):
    put(repo, "app/kustomization.yaml")
    commit(repo)

    def reply(cmd):
        priv = cmd[2] == str(repo / "app")
        sc = "      containers: [{name: c, image: x, securityContext: {privileged: true}}]\n" if priv else ""
        return (DEPLOY.format(name="web") + "spec:\n  selector: {matchLabels: {a: b}}\n  template:\n"
                "    metadata: {labels: {a: b}}\n    spec:\n" + (sc or "      containers: [{name: c, image: x}]\n"))

    Fake(monkeypatch, reply=reply)
    assert main(["kubernetes", "--kustomize", "app", "--format", "json", "--fail-on", "high"]) == 1
    out = capsys.readouterr().out
    assert "K8S010" in out and "rendered from main" in out


# ---------------------------------------------------------------- real kubectl / helm


needs_kustomize = pytest.mark.skipif(not (shutil.which("kubectl") or shutil.which("kustomize")),
                                     reason="kubectl or kustomize not installed")
needs_helm = pytest.mark.skipif(not shutil.which("helm"), reason="helm not installed")


@needs_kustomize
def test_real_kustomize_render(repo, capsys):
    copy_tree(FIXTURES / "kustomize" / "v1", repo / "k8s" / "app")
    commit(repo)
    copy_tree(FIXTURES / "kustomize" / "v2", repo / "k8s" / "app")
    assert main(["kubernetes", "--kustomize", "k8s/app", "--base-ref", "HEAD", "--format", "json",
                 "--fail-on", "high"]) == 1
    out = capsys.readouterr().out
    assert "K8S010" in out and "Base rendered from HEAD" in out


@needs_kustomize
def test_real_kustomize_new_app_is_all_creates(repo, capsys):
    put(repo, "README.md")
    commit(repo)
    copy_tree(FIXTURES / "kustomize" / "v2", repo / "k8s" / "app")
    assert main(["kubernetes", "--kustomize", "k8s/app", "--format", "json", "--fail-on", "high"]) == 1
    out = capsys.readouterr().out
    assert "does not exist at main" in out and '"create"' in out


@needs_kustomize
def test_real_kustomize_no_change_is_clean(repo, capsys):
    copy_tree(FIXTURES / "kustomize" / "v1", repo / "k8s" / "app")
    commit(repo)
    assert main(["kubernetes", "--kustomize", "k8s/app", "--base-ref", "HEAD", "--fail-on", "low"]) == 0
    assert git(repo, "status", "--porcelain") == ""


@needs_helm
def test_real_helm_render_with_values_new_at_head(repo, capsys):
    copy_tree(FIXTURES / "helm" / "v1", repo / "charts" / "web")
    commit(repo)
    copy_tree(FIXTURES / "helm" / "v2", repo / "charts" / "web")
    argv = ["kubernetes", "--helm", "charts/web", "--values", "charts/web/values.yaml",
            "--values", "charts/web/prod.yaml", "--set", "replicas=3", "--namespace", "prod",
            "--base-ref", "HEAD", "--format", "json", "--fail-on", "high"]
    assert main(argv) == 1
    out = capsys.readouterr().out
    assert "K8S010" in out and "prod.yaml" in out and "skipped" in out
