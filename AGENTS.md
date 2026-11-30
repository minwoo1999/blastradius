# AGENTS.md

Instructions for coding agents (Codex, Claude Code, Cursor, ...) working on this repository.
blastradius is a Python CLI and GitHub Action that reviews infrastructure changes (Terraform plan JSON,
Kubernetes manifest diffs, CloudFormation change sets, Pulumi previews) for data loss, downtime, failed
applies and security widening.

## Layout

| Path | What lives there |
|---|---|
| `src/blastradius/cli.py` | Entry point. `COMMANDS` table: one `Command` per source with `add_arguments` and `analyze(args) -> Report`. Exit codes: 0 ok, 1 risk at or above `--fail-on`, 2 error. |
| `src/blastradius/model.py` | `Severity`, `Finding`, `Report`, the fixed `CATEGORIES`. |
| `src/blastradius/report.py` | Renderers (markdown, text, json, sarif). |
| `src/blastradius/config.py` | `.blastradius.yml` (ignore, severity, fail_on). |
| `src/blastradius/mcp.py` | MCP server (`blastradius mcp`), standard library only. |
| `src/blastradius/terraform/`, `cloudformation/`, `pulumi/` | Analyzers. `catalog.py` holds the resource-type tables (stateful types, traffic-bearing types, safety-net attributes). |
| `src/blastradius/kubernetes/rules/` | One module per rule family; `rules/__init__.py` lists `ALL_RULES`. |
| `tests/` | One `test_<source>.py` per analyzer, plus cross-cutting files. Fixtures in `tests/fixtures/<source>/`. |
| `docs/`, `README.md`, `CONTRIBUTING.md`, `CHANGELOG.md` | Documentation. The rule tables in `README.md` are the user-facing rule list. |

## Run tests and lint

```bash
python -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/python -m pytest -q
.venv/bin/ruff check .
```

Both must pass before you commit. Line length is 130, Python >= 3.10.

## Conventions

- Rule ids are `TF0xx`, `K8S0xx`, `CFN0xx`, `PUL0xx`. They are stable once released: never reuse or renumber one. Pick the next free id in the family.
- Severities and when to use them are in `CONTRIBUTING.md`. A finding needs a one-line `title`, a `detail`, a `remediation` and a `category` from `model.CATEGORIES`.
- Never put secret values into a finding. Evidence holds attribute paths and short non-sensitive values.
- Extending a catalog (new resource type, new safety-net attribute) is the usual way to add coverage; add a rule only for a new kind of risk.
- **Add a test per rule and per catalog entry**: a fixture that reproduces the risky change, an assertion on rule id, severity and evidence, and a negative case that must not trigger. False positives are bugs.
- If you add a rule id, add it to `RULES` in `src/blastradius/mcp.py` (`tests/test_mcp.py` fails when a rule id in the source is missing there) and to the rule table in `README.md`.
- No new runtime dependencies. The only one is PyYAML; keep it that way. Use the standard library.
- No backwards-compatibility shims: delete code that is no longer used.
- Commit messages are in Korean (see `git log`): a title of about 50 characters without a trailing period, and a body that says what changed and why. Keep identifiers, file names and commands as they are.
- Do not bump the version or edit `CHANGELOG.md` unless the task says so.

## Using blastradius from your agent

If you change Terraform, Kubernetes, CloudFormation or Pulumi files in any repository, run blastradius
before you open the pull request. Register the MCP server (`blastradius mcp`) and call the matching
tool with `fail_on: "high"`; if `blocked` is true, fix the change or explain each finding in the pull
request. Setup for Codex CLI, Claude Code and Cursor, the tool list and the path restriction are in
[docs/mcp.md](docs/mcp.md).

## Codex automation in this repository

Codex (via `openai/codex-action`) reviews pull requests against this file, drafts the Highlights
section of releases and triages false-positive issues. Details, the secret and fork safety are in
[docs/codex.md](docs/codex.md); the prompts are in `.github/codex/prompts/`.

- The review reads the **base branch** copy of this file. Changes to `AGENTS.md` or the prompts take
  effect after they merge.
- Treat review comments as a second opinion: fix real findings, answer wrong ones in the pull request.
- Workflow changes keep every `uses:` pinned to a full commit sha with a `# vX.Y.Z` comment, never
  use `pull_request_target`, and set `permissions` on every job. `tests/test_workflows.py` checks this.
