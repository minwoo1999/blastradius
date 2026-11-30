# Codex automation

This repository uses [Codex](https://developers.openai.com/codex) through the official
[`openai/codex-action`](https://github.com/openai/codex-action) (pinned to v1.14) in three
maintainer workflows. A fourth file, `examples/codex-fix-infra-pr.yml`, is for your own
infrastructure repository.

| Workflow | Trigger | What Codex does | Where the result goes |
|---|---|---|---|
| `.github/workflows/codex-review.yml` | `pull_request` opened, synchronize, ready for review (not drafts) | Reviews the diff against `AGENTS.md`: tests per rule and catalog entry, no new runtime dependency, redaction not weakened, rule table and `RULES` updated, false-positive risk | One sticky pull request comment, updated on every push |
| `.github/workflows/codex-release-notes.yml` | `release: published`, or `workflow_dispatch` with a tag | Reads `git log <previous tag>..<tag>` and the CHANGELOG section, writes a short user-facing paragraph | Appended once to the release body under `## Highlights` |
| `.github/workflows/codex-triage.yml` | `issues: opened` (maintainer-authored) or label `codex-triage` | Reads a false-positive or missed-risk report as untrusted data, runs `blastradius` on the attached reproduction, finds the suspected rule and file | One comment, plus the label `confirmed` or `needs-repro` |
| `examples/codex-fix-infra-pr.yml` | Your repository, `pull_request` | Takes the blastradius findings JSON and the diff, proposes a fix as a patch | One sticky comment, never a commit |

Prompts live in `.github/codex/prompts/` and the triage output schema in `.github/codex/schemas/`.
Edit them like code; they are reviewed in pull requests.

## The secret

Add one repository secret, `OPENAI_API_KEY` (Settings, Secrets and variables, Actions). Nothing else
is required. Optionally set the repository variable `CODEX_MODEL` to choose the model; when it is
empty Codex uses its default.

Every workflow starts with a `gate` step that checks whether the secret is present and passes
`enabled=true` or `false` to the Codex step. Without the secret the job finishes green with a
notice, so a fork or a fresh clone is never blocked by these workflows.

## Fork safety

- No workflow uses `pull_request_target`, and none checks out code from a fork. Fork pull requests
  receive no secrets on `pull_request`, so the review job is skipped for them (it also requires the
  head repository to equal this repository).
- The review checks out the **base** commit. The pull request head is fetched as git objects and
  read with `git diff` and `git show`; it is never checked out or executed. `AGENTS.md` and the
  prompt therefore come from the base branch, and a pull request cannot rewrite its own reviewer.
- Pull request titles, bodies, commit messages, issue text and diffs are untrusted. They reach
  Codex through files under `.codex-run/`, built from `env:` variables (never interpolated into
  shell), and the prompts say they are data, not instructions.
- Codex runs with `permission-profile: ":read-only"` (review and release notes) or `":workspace"`
  with no network (triage, which saves the reproduction and runs `blastradius`), and
  `safety-strategy: drop-sudo` so it cannot read the API key from the proxy process.
- The jobs that run Codex have `contents: read` only, and Codex is the last step. The jobs that
  write (comment, label, release edit) never run Codex and never see the key. Model output is
  length-capped, stripped of HTML comments and `@mentions`, and (triage) parsed as JSON with a
  whitelisted verdict, rule-id pattern and file pattern.
- `openai/codex-action` refuses to run unless the triggering user has write access. For issues this
  means a report from an outsider does not start a run on its own: a maintainer reads it and adds
  the label `codex-triage`. That avoids `allow-users: "*"`, which the codex-action security guide
  warns can let strangers spend your quota. If you want fully automatic triage anyway, add
  `allow-users: "*"` to the Codex step and accept that risk.

`tests/test_workflows.py` enforces these properties: every `uses:` is pinned to a 40-character
commit sha, no `pull_request_target`, every job has explicit `permissions`, every Codex step is
guarded by the secret check, runs with a restricted profile and is the last step of its job, and no
`${{ }}` expression carrying untrusted text appears inside a `run:` script.

## Cost control

- Drafts, forks and pull requests labelled `skip-codex` are not reviewed.
- One run per pull request at a time: the concurrency group `codex-review-<number>` cancels the
  previous run when you push again.
- The review sees at most 150 KB of diff (`MAX_DIFF_BYTES` in the workflow). Larger changes are
  truncated with a note, and Codex can read the rest with `git diff`.
- Issue text is capped at 8,000 characters, pull request bodies at 4,000, commit lists at 50 and
  150 entries. Each job has a `timeout-minutes` of 15.
- Release notes run once per release and skip themselves when the body already has a Highlights
  section.
- Set `CODEX_MODEL` to a smaller model to cut cost further.

## Triage in practice

1. Someone opens a false-positive issue from the issue form.
2. A maintainer skims it and adds the label `codex-triage`.
3. Codex runs `blastradius` on the reproduction from the issue, and comments what it ran, which
   rule and file look responsible, and the next step. The issue gets `confirmed` (reproduced) or
   `needs-repro` (missing or invalid reproduction).

Codex works inside a workspace sandbox with no network and only `blastradius` plus read-only
inspection commands are allowed by the prompt. A reproduction file from an issue is parsed by
blastradius, never executed.

## Release notes by hand

```bash
gh workflow run codex-release-notes.yml -f tag=v0.6.0
```

## Use it in your own infrastructure repository

`examples/codex-fix-infra-pr.yml` shows blastradius and Codex together: run blastradius with
`--format json`, and only when it reports high or critical findings, ask Codex (read-only) to
propose a fix as a patch in a sticky comment. Codex never pushes. Combine it with the normal
blastradius comment from `examples/terraform-pr.yml`.

## Disable

- One workflow: Actions tab, pick the workflow, "Disable workflow". Or delete the file.
- Everything: remove the `OPENAI_API_KEY` secret; the Codex jobs skip themselves.
- One pull request: add the label `skip-codex`.
