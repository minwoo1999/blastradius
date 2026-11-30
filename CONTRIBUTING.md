# Contributing

Thanks for helping make infrastructure changes safer to merge.

## Development setup

```bash
python -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/python -m pytest -q
.venv/bin/ruff check .
```

## Adding a rule

Rules live in `src/blastradius/terraform/` and `src/blastradius/kubernetes/`.

1. Pick the next free id in the right family (`TF0xx`, `K8S0xx`). Ids are stable once released; never reuse a retired id.
2. Add a fixture that reproduces the risky change. For Terraform, use real `terraform show -json` output with secrets removed. For Kubernetes, add `base/` and `head/` folders under `tests/fixtures/kubernetes/<scenario>/`.
3. Add a test that asserts the rule id, the severity and the evidence. Also add a negative test: a similar change that must **not** trigger the rule.
4. Every finding needs a one-line `title` (what will happen), a `detail` (why), and a `remediation` (what to do instead).
5. Never put secret values into a finding. Evidence holds attribute paths and short, non-sensitive values only.

## Severity guide

| Severity | Use when |
|---|---|
| critical | Data is destroyed, or access is opened to the whole internet or to every principal |
| high | Outage or failed apply is likely, or a significant permission is widened |
| medium | Possible interruption, or a safety net is removed |
| low | Hygiene issue worth a look |
| info | Context only |

## Pull requests

Keep PRs focused, include tests, and describe a real-world case the change catches. False positives are bugs too: please report them with a minimal fixture.

## Codex automation

Pull requests from this repository get an automated Codex review (one sticky comment, updated on each
push) that checks the conventions in `AGENTS.md`: a test and a negative case per rule or catalog
entry, no new runtime dependency, redaction never weakened, rule tables updated. Pull requests from
forks are not reviewed automatically (forks receive no secrets); a maintainer reviews them. Add the
label `skip-codex` to opt a pull request out. Release highlights and false-positive triage also use
Codex; see [docs/codex.md](docs/codex.md).
