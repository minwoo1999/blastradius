# blastradius

**Know what an infrastructure PR can break before you merge it.**

[![CI](https://github.com/minwoo1999/blastradius/actions/workflows/ci.yml/badge.svg)](https://github.com/minwoo1999/blastradius/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

`terraform plan` tells you *what* changes. Helm and Kustomize diffs tell you *which lines* changed. Neither tells a reviewer the thing they actually need to know:

- Will this destroy the production database because someone changed `engine`?
- Will `kubectl apply` reject this because a Deployment selector is immutable?
- Did renaming a label just leave the Service pointing at zero pods?
- Did this PR open SSH to the internet, or bind a group to `cluster-admin`?

blastradius reads a Terraform/OpenTofu plan, a CloudFormation/CDK change set, a Pulumi preview, or two sets of rendered Kubernetes manifests, runs deterministic rules over the **diff**, and reports only what got riskier. In CI it keeps one up-to-date comment on the pull request and can block the merge.

```text
$ blastradius terraform plan.json
blastradius · terraform · 1 replace
[CRITICAL] TF001   aws_db_instance.orders
           Database will be destroyed and recreated (data loss)
           - engine: "mysql" → "postgres" (forces replacement)
           - order: destroy old, then create new
           fix: Change the attribute in a way the provider can update in place, or migrate
                the data (snapshot and restore) in a planned change. ...

$ blastradius k8s --base rendered/main --head rendered/pr
blastradius · kubernetes · 1 update
[HIGH    ] K8S001  Deployment/shop/checkout
           Deployment pod selector cannot be changed in place; apply will be rejected
[HIGH    ] K8S003  Service/shop/checkout
           Service selector no longer matches any pods; traffic will go nowhere
           - spec.selector: {"app":"checkout"} (unchanged)
           - Deployment/shop/checkout pod labels: {"app.kubernetes.io/name":"checkout"}
```

**How accurate is it?** On 90 real Helm chart upgrades and 20 public Terraform plans, 32 of 33 decided findings were true (precision 0.97, up from 0.48 before the fixes the evaluation found); recall is not measured. Method, corpus and every label: [docs/evaluation.md](docs/evaluation.md).

## Why another tool?

| | Plan/diff commenters (tfcmt, TF-via-PR) | Static scanners (Checkov, tfsec, kube-linter) | **blastradius** |
|---|---|---|---|
| Looks at | the plan text | the code as it is | **the change between before and after** |
| Says *why* a resource is replaced | no | no | **yes, from `replace_paths`** |
| Data loss on stateful resources | shows `-/+` | no | **classified, ~110 stateful types** |
| Kubernetes apply failures (immutable fields) | no | no | **yes** |
| Cross-object breakage (Service ↔ pods) | no | partly | **yes** |
| Flags pre-existing issues on every PR | n/a | yes, noisy | **no, only what this PR made worse** |

It complements those tools rather than replacing them: keep your scanner for baseline posture, and use blastradius to review each change.

## Quick start

```bash
pip install "git+https://github.com/minwoo1999/blastradius"   # Python 3.10+
```

Terraform:

```bash
terraform plan -out=plan.out
terraform show -json plan.out > plan.json
blastradius terraform plan.json --fail-on high
```

Kubernetes (blastradius renders the working tree and the base ref for you):

```bash
blastradius kubernetes --kustomize k8s/overlays/prod --fail-on high
blastradius kubernetes --helm charts/app --values charts/app/values-prod.yaml --fail-on high
# already have rendered YAML (jsonnet, plain files)?
blastradius kubernetes --base base.yaml --head head.yaml --fail-on high
```

Base defaults to `origin/HEAD` (else `main`); change it with `--base-ref`. Rendering needs `kubectl` (or `kustomize`) or `helm` on `PATH`. See [docs/render.md](docs/render.md).

Output formats: `--format text` (default), `markdown` (PR comment), `json` (for other tools) and `sarif` (GitHub code scanning). `--quiet` prints nothing when there are no findings; the exit code and any `--output` file are unchanged. Exit codes: `0` ok, `1` a finding reached `--fail-on`, `2` input, usage or internal error (a crash never exits `1`, so it cannot be mistaken for "risk found").

### Several plans: monorepos, Terragrunt, OpenTofu

Pass several plan files, or a directory to search for them, and get one report:

```bash
blastradius terraform stacks/prod/plan.json stacks/dev/plan.json
blastradius terraform stacks/            # every *.json below it that is a plan
```

Directories are searched recursively; JSON files that are not plans and hidden folders such as `.terraform/` and `.terragrunt-cache/` are skipped. With more than one plan, each address is prefixed with its stack, the plan's directory (or its file name when several plans share a directory), for example `stacks/prod: aws_db_instance.main`, and the markdown report adds a per-stack table. `--ignore` globs match addresses with or without the stack prefix.

Terragrunt: have it write one JSON plan per unit into a separate directory, then point blastradius at that directory.

```bash
terragrunt run-all plan --terragrunt-out-dir "$PWD/.plans" --terragrunt-json-out-dir "$PWD/plans"
# newer CLI: terragrunt run --all plan --out-dir "$PWD/.plans" --json-out-dir "$PWD/plans"
blastradius terraform plans/
```

OpenTofu: `tofu show -json plan.out` produces the same format, so `blastradius terraform` reads it as is.

### CloudFormation and AWS CDK

```bash
# CDK: create the change set without executing it
npx cdk deploy MyStack --method=prepare-change-set --change-set-name blastradius
aws cloudformation describe-change-set --stack-name MyStack --change-set-name blastradius \
  --include-property-values > changeset.json
blastradius cloudformation changeset.json --fail-on high     # aliases: cfn, cdk
```

`--include-property-values` lets the security rules compare before/after values; without it you still get replacement and deletion findings. Details: [docs/cloudformation.md](docs/cloudformation.md).

### Pulumi

```bash
pulumi preview --stack prod --json --show-replacement-steps > preview.json
blastradius pulumi preview.json --fail-on high
```

`--show-replacement-steps` lets blastradius see whether a replacement deletes the old resource first (`deleteBeforeReplace`); without it Pulumi's default order is assumed. Several stacks: pass several files or a directory. The engine event stream (`PULUMI_ENABLE_STREAMING_JSON_PREVIEW=1`) is read as well. Details: [docs/pulumi.md](docs/pulumi.md).

### Argo CD / Flux: compare with what is running

```bash
argocd app manifests shop-prod --source live > live.yaml
blastradius kubernetes --base-live --base live.yaml --head head.yaml
```

With `--base-live` the base is a live export instead of rendered manifests, so drift is part of the review and server defaults (`clusterIP`, `volumeName`, `protocol: TCP` ...) are not reported as changes. blastradius only reads the file; it never connects to the cluster. Action input `base-live: "true"`, example [examples/argocd-live-pr.yml](examples/argocd-live-pr.yml), details [docs/gitops.md](docs/gitops.md).

Server-side apply (Argo CD `ServerSideApply=true`, Flux, `kubectl apply --server-side`) is followed through `metadata.managedFields`: fields only your controller owned are pruned, fields another manager owns (an HPA's `replicas`, a `kubectl edit`) stay. Name the manager with `--field-manager` (Action input `field-manager`) or let blastradius pick the single GitOps manager it finds.

### Coding agents (MCP)

`blastradius mcp` runs a Model Context Protocol server on stdio, so Codex, Claude Code and Cursor can check a Terraform, Kubernetes, CloudFormation or Pulumi change before opening the pull request.

```bash
codex mcp add blastradius -- blastradius mcp        # Codex CLI
claude mcp add blastradius -- blastradius mcp       # Claude Code
```

Tools: `analyze_terraform_plan`, `analyze_kubernetes`, `analyze_cloudformation`, `analyze_pulumi`, `list_rules`. The server only reads files below its working directory. Details in [docs/mcp.md](docs/mcp.md); notes for agents working on this repository are in [AGENTS.md](AGENTS.md).

### Codex: suggested fixes for risky changes

[examples/codex-fix-infra-pr.yml](examples/codex-fix-infra-pr.yml) runs blastradius on a pull request and, only when it finds a high or critical risk, asks Codex for a fix and posts it as a comment. Codex runs read-only and never pushes. This repository uses Codex the same way for its own pull request review, release highlights and false-positive triage; see [docs/codex.md](docs/codex.md).

## GitHub Action

```yaml
on: pull_request
permissions:
  contents: read
  pull-requests: write
jobs:
  blastradius:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: hashicorp/setup-terraform@v3
        with: { terraform_wrapper: false }
      - run: terraform init -input=false && terraform plan -input=false -out=plan.out
      - run: terraform show -json plan.out > plan.json
      - uses: minwoo1999/blastradius@main
        with:
          mode: terraform
          plan: plan.json
          fail-on: high
```

The action posts one comment per PR (and per `comment-key`) and updates it on every push instead of adding new ones. It also writes the report to the job summary and exposes `max-severity`, `findings-count`, `report-path` and `sarif-path` outputs.

Ready-to-copy workflows: [Terraform](examples/terraform-pr.yml) · [Pulumi](examples/pulumi-pr.yml) · [Helm](examples/helm-pr.yml) · [Kustomize](examples/kustomize-pr.yml).

| Input | Default | |
|---|---|---|
| `mode` | (required) | `terraform`, `kubernetes`, `cloudformation` or `pulumi` |
| `plan` | | plan JSON paths or directories, separated by spaces or newlines (terraform) |
| `base`, `head` | | rendered manifests, file or directory (kubernetes) |
| `changeset` | | describe-change-set JSON (cloudformation) |
| `preview` | | `pulumi preview --json` output paths or directories, separated by spaces or newlines (pulumi) |
| `fail-on` | `high` | `info` … `critical`, or `none` to never fail |
| `comment` | `true` | keep a sticky PR comment |
| `comment-key` | mode | lets several runs (e.g. per stack) coexist in one PR |
| `config` | | path to a config file; empty means no config (see [Configuration](#configuration)) |
| `sarif` | `false` | also write a SARIF file and set the `sarif-path` output |
| `explain` | `false` | add an AI-written summary (see below) |
| `openai-api-key`, `model` | | used only with `explain` |

### Code scanning (SARIF)

With `sarif: true` the action also writes a SARIF 2.1.0 file. Upload it yourself so findings show up in the Security tab and as alerts on the pull request:

```yaml
    permissions:
      contents: read
      pull-requests: write
      security-events: write
    steps:
      # ... produce plan.json as above
      - id: blastradius
        uses: minwoo1999/blastradius@main
        with:
          mode: terraform
          plan: plan.json
          sarif: true
      - if: always() && steps.blastradius.outputs.sarif-path != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.blastradius.outputs.sarif-path }}
          category: blastradius-terraform
```

Findings have no line numbers, so each alert points at line 1 of the plan file (or the `head` manifests in kubernetes mode) and names the resource address. Fingerprints are built from the rule id, address and title, so an unchanged finding stays one alert across pushes. Severities map to `error` (critical, high), `warning` (medium) and `note` (low, info); security findings also carry a `security-severity` score. From the command line: `blastradius terraform plan.json --format sarif -o blastradius.sarif`.

## Docker

For CI systems without Python, and for agents that run MCP servers in containers:

```bash
docker run --rm -v "$PWD:/work" ghcr.io/minwoo1999/blastradius terraform plan.json --fail-on high
docker run --rm -i -v "$PWD:/work" ghcr.io/minwoo1999/blastradius mcp      # MCP server on stdio
```

Images are published for `linux/amd64` and `linux/arm64` on every release (`latest`, `X.Y`, `X.Y.Z`) and run as a non-root user. The image has no `kubectl` or `helm`: pass rendered YAML (`--base`/`--head`) to it.

## GitLab CI and Atlantis

Any CI that can run a command can use the CLI.

- GitLab: [`examples/gitlab/.gitlab-ci.yml`](examples/gitlab/.gitlab-ci.yml) plans, runs blastradius and keeps one merge request note up to date with [`post_mr_note.py`](examples/gitlab/post_mr_note.py) (standard library only; needs a `GITLAB_TOKEN` project access token with `api` scope).
- Atlantis: [`examples/atlantis/repos.yaml`](examples/atlantis/repos.yaml) adds a step after `plan`, so the findings appear in the plan comment and a high finding fails the plan. [`examples/atlantis/Dockerfile`](examples/atlantis/Dockerfile) puts blastradius into the Atlantis image.

## pre-commit

Catch a risky manifest change before it leaves your machine. Add to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/minwoo1999/blastradius
    rev: v0.7.0
    hooks:
      - id: blastradius-k8s          # staged manifests vs HEAD
        args: [--fail-on, high]      # default; any blastradius option works (--ignore, --config, ...)
      # - id: blastradius-terraform  # only runs when a *plan*.json file is staged
```

`blastradius-k8s` compares the staged version of each changed YAML/JSON manifest with the one in `HEAD`, so unstaged edits are ignored, and it also picks up manifests you deleted (`git rm`), which pre-commit itself never passes to a hook. It needs rendered manifests: for Helm or Kustomize sources, run it on the rendered output or use the GitHub Action. The hook exits `1` when a finding is at or above `--fail-on` and prints nothing when the change is clean.

## Rules

Every finding has a stable id, a severity, the exact evidence that triggered it and a suggested fix.

### Terraform

| Id | Category | Catches |
|---|---|---|
| `TF001` | data-loss | Delete or replace of stateful resources across AWS, GCP, Azure and the Kubernetes provider (databases, buckets, disks, queues, streams, KMS keys, secrets, PVCs, namespaces …), with the attribute that forces replacement. Containers that take everything inside with them (Azure resource groups, GCP projects) are critical; CloudFormation stacks and Helm releases high; single S3 objects low. Old copies left by a failed `create_before_destroy` (deposed objects) are high |
| `TF002` | data-loss | Safety nets removed: `deletion_protection` (also load balancer `enable_deletion_protection`) off, `skip_final_snapshot`, `force_destroy`, backup retention 0, PITR off, versioning suspended |
| `TF003` | downtime | Replace of traffic-bearing resources (load balancers, instances, clusters, node groups, gateways, CDNs) — worse when destroy happens before create; DNS records deleted |
| `TF004` | downtime | Any other replace, with the reason; other deletes |
| `TF010` | security | Ingress newly opened to `0.0.0.0/0` or `::/0` (critical for SSH, RDP, databases, all ports) on AWS security groups, GCP firewalls and Azure NSGs. Openings already covered before the change (same or broader protocol and port range) are not reported. AWS network ACL allow rules are reported one level lower, since security groups still apply |
| `TF011` | security | IAM widened: `*` on `*`, `service:*`, `NotAction`, `Principal: *` without a condition, role inline policies, admin and `PowerUserAccess` attachments, GCP `owner`/`editor`/`allUsers`, Azure Owner. A policy only known at apply time is reported as info |
| `TF012` | security | Public exposure: `publicly_accessible`, S3 public access block weakened (or created with every setting off), public ACLs, Cloud SQL open to the world, unauthenticated function URLs |
| `TF013` | security | Encryption at rest or in transit disabled or removed |
| `TF014` | reliability | Audit logging stopped or deleted (CloudTrail, flow logs, Config, GuardDuty), Multi-AZ / HA turned off |

### Kubernetes

| Id | Category | Catches |
|---|---|---|
| `K8S001` | apply-failure | Immutable fields changed: workload selectors, StatefulSet `volumeClaimTemplates`/`serviceName`, Job templates, Service `clusterIP`, PVC spec (including shrinking storage), StorageClass parameters, `immutable: true` ConfigMaps/Secrets, binding `roleRef`, CloudNativePG `Cluster` storage shrink or `walStorage`/tablespace removal (rejected by the operator webhook) |
| `K8S002` | data-loss | PVC, PV (`reclaimPolicy: Delete`), Namespace (with a count of what lives in it, including stateful custom resources), CRD (with a count of its custom resources) or StatefulSet deleted; operator-managed data stores deleted: CloudNativePG, Zalando postgres-operator, Crunchy PGO, ECK Elasticsearch, RabbitMQ, Strimzi (Kafka, KafkaNodePool, KafkaTopic), MySQL InnoDBCluster, MongoDB Community, Percona XtraDB / MongoDB. Severity follows what the operator does with the volumes (`volumeClaimDeletePolicy`, `deleteClaim`, `whenDeleted`, `delete-*-pvc` finalizers) |
| `K8S003` | downtime | Workloads or Services deleted, replicas to 0, **Service selector no longer matching any pods**, `targetPort` matching no container port, load balancer replaced, `Recreate` strategy, `maxUnavailable` covering every replica |
| `K8S010` | security | Newly privileged containers, dangerous `hostPath` mounts, host namespaces, privilege escalation, running as root, dangerous capabilities |
| `K8S011` | security | RBAC widened: wildcards, `escalate`/`bind`/`impersonate`, `pods/exec`, secret reads, bindings to `cluster-admin` or to anonymous / all-authenticated groups |
| `K8S012` | security | Services newly exposed via NodePort/LoadBalancer, source ranges removed, internal LB switched to internet-facing, NetworkPolicy deleted |
| `K8S020` | reliability | Probes, requests/limits or PodDisruptionBudgets removed; `:latest` images; grace period 0 |

### CloudFormation / CDK

| Id | Category | Catches |
|---|---|---|
| `CFN001` | data-loss | Stateful resource removed or replaced (`Replacement: True/Conditional`), with the properties that require recreation; softened when `DeletionPolicy` retains or snapshots it |
| `CFN002` | data-loss | Deletion protection off, backup/PITR off, versioning suspended, `DeletionPolicy` moved from Retain/Snapshot to Delete |
| `CFN003` | downtime | Traffic-bearing resources replaced, DNS records removed |
| `CFN004` | downtime | Any other replacement or removal (skips resources CDK changes on every deploy) |
| `CFN005` | apply-failure | Replacement of a resource with a fixed custom name (`BucketName`, `TableName` …): CloudFormation cannot create the new one and rolls back |
| `CFN010`–`CFN014` | security / reliability | World-open ingress, IAM/resource policy widening, public exposure, encryption off, audit logging and Multi-AZ off |
| `CFN090` | reliability | A nested stack's change set was not included, so it was not analyzed |

### Pulumi

| Id | Category | Catches |
|---|---|---|
| `PUL001` | data-loss | Delete or replace of stateful resources, with the inputs that force the replacement (`detailedDiff`, `replaceReasons`). Uses the Terraform catalog through an explicit type table: pulumi-aws, pulumi-gcp, pulumi-azure, and the main azure-native and kubernetes types. Softened to high when the old state has `retainOnDelete` (resource is kept, orphaned) or `protect` (the update fails) |
| `PUL002` | data-loss | Same safety nets as `TF002`, plus `protect` or `retainOnDelete` removed from a stateful resource |
| `PUL003` | downtime | Replace of traffic-bearing resources (high with `deleteBeforeReplace`, medium with Pulumi's default create-first order); DNS records and entry points deleted |
| `PUL004` | downtime | Any other replace or delete, including types blastradius does not map (aws-native, random and other packages). Component resources, the stack and providers are skipped |
| `PUL010`–`PUL014` | security / reliability | The `TF010`–`TF014` checks, run on the inputs of pulumi-aws, pulumi-gcp and pulumi-azure resources (their inputs follow the Terraform schema) |

### Your own policies

| Rule | Category | What it catches |
|---|---|---|
| `BR001` | data-loss / reliability | A resource matched by a `protect` entry in `.blastradius.yml` is deleted or replaced (or created/updated, if listed in `actions`). Critical by default |
| `BR002` | security | A change matched by a `deny` entry. High by default |

Rules only report what the change made worse. A permission or port that was already open on the base branch does not show up again on every PR.

## Configuration

Optional `.blastradius.yml` in the working directory (or `--config path`, or `--no-config` to skip it):

```yaml
fail_on: high
ignore:
  - TF004                         # a rule everywhere
  - TF001:aws_s3_bucket.scratch*  # a rule on matching addresses
  - TF001:aws_db_instance.a[*]    # every count/for_each instance
  - K8S020:Deployment/batch/*
severity:
  K8S012: low                     # re-rank a rule for your environment
```

Name the resources that must never be lost, and the changes that need another team:

```yaml
protect:
  - address: "module.prod.aws_db_instance.*"
    reason: "Orders database; restore takes 4h"
deny:
  - type: "aws_iam_*"
    actions: [create, update]
    reason: "IAM changes go through the platform team"
```

`protect` (BR001) and `deny` (BR002) match by address and/or type glob and work for every source; see [docs/policy.md](docs/policy.md). Like `ignore`, the Action reads them from the base branch, never from the pull request under review.

`--ignore RULE[:ADDRESS_GLOB]` does the same from the command line. In address patterns only `*` and `?` are wildcards; `[0]` and `["key"]` match literally, so `aws_db_instance.a[0]` and `module.m["a"].aws_db_instance.a` work as written. A malformed file (wrong types, invalid YAML) stops the run with exit code 2 instead of being half-applied.

### Config in the GitHub Action

The action does **not** read `.blastradius.yml` from the pull request checkout. That file is part of the change under review, so a pull request could add an `ignore` entry or lower `fail_on` and silence its own findings. Without the `config` input the action runs with `--no-config`.

To use a config, read it from the base branch and pass the path:

```yaml
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - name: Config from the base branch
        run: git show "origin/${{ github.base_ref }}:.blastradius.yml" > "$RUNNER_TEMP/br.yml" || echo "{}" > "$RUNNER_TEMP/br.yml"
      - uses: minwoo1999/blastradius@main
        with:
          mode: terraform
          plan: plan.json
          config: ${{ runner.temp }}/br.yml
```

Changes to the config then take effect only after they are reviewed and merged. Local runs of the CLI still read `./.blastradius.yml` by default.

## AI summary (optional)

With `--explain` (or `explain: true` in the action), blastradius asks an OpenAI model to turn the findings into a few plain-language bullets for the reviewer.

- The model **only explains findings the rules already produced**. It never decides severity and never affects the exit code.
- Only findings are sent (rule id, resource address, attribute paths, short values). **Raw plans and manifests are never sent.**
- Values Terraform marks as sensitive, Pulumi secrets, Kubernetes `Secret` data and anything that looks like a password or token are redacted before they reach a report, a comment or the model. When an attribute forces a replacement, its values are shown only for identifier-like attributes (engine, instance class, zone, name, port, CIDR, numbers and booleans) and only when they do not look like a URL, connection string, token or key; otherwise the report names the attribute and says it changed.
- Resource names and other text from the change are sent as data between clear delimiters, and the model is told to ignore any instructions inside them. Links and HTML in the summary are dropped before it is posted. The API key is never sent to another host: redirects that change the host are refused.
- Requires `OPENAI_API_KEY`. `OPENAI_BASE_URL` and `BLASTRADIUS_MODEL` let you point it at any compatible endpoint or model. Without a key the summary is skipped and everything else still works.

## Development

```bash
python -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/python -m pytest -q
.venv/bin/ruff check .
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add a rule. False positives are bugs: please open an issue with a minimal fixture.

## Roadmap

- More operator and provider catalogs on request (open an issue with the CRD and its deletion semantics)

## License

[Apache-2.0](LICENSE)
