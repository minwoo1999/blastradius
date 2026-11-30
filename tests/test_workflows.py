"""Static checks on the GitHub Actions workflows: pinned actions, no pull_request_target,
explicit job permissions, and a secret guard on every job that runs Codex."""

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).parent.parent
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
CODEX_FILES = [*WORKFLOWS, ROOT / "examples" / "codex-fix-infra-pr.yml"]
CODEX_ACTION = "openai/codex-action@"
SHA = re.compile(r"^[0-9a-f]{40}$")


def load(path):
    return yaml.safe_load(path.read_text())


def triggers(doc):
    # PyYAML reads the bare key `on` as the boolean True.
    on = doc.get("on", doc.get(True))
    return set(on) if isinstance(on, (dict, list)) else {on}


def steps_of(job):
    return job.get("steps", [])


def codex_steps(job):
    return [s for s in steps_of(job) if str(s.get("uses", "")).startswith(CODEX_ACTION)]


def test_workflows_exist():
    names = {p.name for p in WORKFLOWS}
    assert {"codex-review.yml", "codex-release-notes.yml", "codex-triage.yml"} <= names


@pytest.mark.parametrize("path", CODEX_FILES, ids=lambda p: p.name)
def test_every_remote_action_is_pinned_to_a_full_sha(path):
    for name, job in load(path)["jobs"].items():
        for step in steps_of(job):
            uses = step.get("uses")
            if not uses or uses.startswith("./"):
                continue
            ref = uses.split("@", 1)[1] if "@" in uses else ""
            assert SHA.match(ref), f"{path.name} job {name}: {uses} is not pinned to a 40-hex commit sha"


@pytest.mark.parametrize("path", CODEX_FILES, ids=lambda p: p.name)
def test_no_pull_request_target(path):
    assert "pull_request_target" not in triggers(load(path))


@pytest.mark.parametrize("path", CODEX_FILES, ids=lambda p: p.name)
def test_every_job_has_explicit_permissions(path):
    for name, job in load(path)["jobs"].items():
        assert "permissions" in job, f"{path.name}: job {name} has no explicit permissions"


@pytest.mark.parametrize("path", CODEX_FILES, ids=lambda p: p.name)
def test_codex_jobs_guard_on_the_secret(path):
    doc = load(path)
    found = 0
    for name, job in doc["jobs"].items():
        for step in codex_steps(job):
            found += 1
            gate = [s for s in steps_of(job) if s.get("id") == "gate"]
            assert gate, f"{path.name} job {name}: no step with id 'gate'"
            assert "OPENAI_API_KEY" in str(gate[0].get("env", {})), f"{path.name} job {name}: gate does not read the secret"
            assert "steps.gate.outputs.enabled" in str(step.get("if", "")), f"{path.name} job {name}: Codex step is not guarded"
            # Codex must be the last step of its job and run with a restricted profile.
            assert steps_of(job)[-1] is step, f"{path.name} job {name}: Codex is not the last step"
            with_ = step.get("with", {})
            assert with_.get("permission-profile") in (":read-only", ":workspace")
            assert with_.get("safety-strategy", "drop-sudo") in ("drop-sudo", "unprivileged-user")
    if path.name.startswith("codex-") or path.name == "codex-fix-infra-pr.yml":
        assert found, f"{path.name} runs no Codex step"


def test_only_comment_jobs_get_write_permissions():
    for path in CODEX_FILES:
        for name, job in load(path)["jobs"].items():
            if codex_steps(job):
                assert job["permissions"] == {"contents": "read"}, f"{path.name}: Codex job {name} must be contents: read only"


def test_untrusted_text_is_not_interpolated_into_scripts():
    expr = re.compile(r"\$\{\{[^}]*(title|body|head_ref|label\.name|final-message|outputs\.)[^}]*\}\}")
    for path in CODEX_FILES:
        for name, job in load(path)["jobs"].items():
            for step in steps_of(job):
                assert not expr.search(step.get("run", "")), f"{path.name} job {name}: expression inside run:"
                if "github-script" in str(step.get("uses", "")):
                    script = step.get("with", {}).get("script", "")
                    assert not expr.search(script), f"{path.name} job {name}: expression inside script"


def test_prompts_and_schema_exist():
    for name in ("review.md", "release-notes.md", "triage.md"):
        assert (ROOT / ".github" / "codex" / "prompts" / name).read_text().strip()
    assert (ROOT / ".github" / "codex" / "schemas" / "triage.json").exists()
