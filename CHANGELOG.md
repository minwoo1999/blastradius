# Changelog

## 0.1.0

- First release: Terraform plan analyzer (`TF` rules), Kubernetes manifest diff analyzer (`K8S` rules), markdown/text/JSON reports, `.blastradius.yml` config, optional LLM summary (`--explain`), and a GitHub Action that keeps one sticky PR comment up to date.

## 0.2.0

- Pulumi preview analyzer (`blastradius pulumi`, action `mode: pulumi` with input `preview`) with `PUL` rules. Reads `pulumi preview --json` and the engine event stream, maps Pulumi type tokens to the Terraform catalogs through an explicit table (pulumi-aws, pulumi-gcp, pulumi-azure, main azure-native and kubernetes types), runs the Terraform attribute, network and IAM checks on bridged providers, softens findings for `protect` and `retainOnDelete`, and drops secrets while loading.
- CloudFormation / AWS CDK change set analyzer (`blastradius cloudformation`, aliases `cfn`, `cdk`) with `CFN` rules, including `CFN005` for replacements that fail on a fixed custom name.
- `--format sarif` for GitHub code scanning; action input `sarif` and output `sarif-path`.
- Several Terraform/OpenTofu plans in one run (files or directories, e.g. Terragrunt run-all), with per-stack summary.
- `--quiet` prints nothing when there are no findings.
- `--no-config` skips `./.blastradius.yml`; the GitHub Action now uses it unless the `config` input is set.

### Fixed

- Secret redaction: replacement evidence (Terraform `replace_paths`, CloudFormation recreation details) printed before/after values of any attribute, so credentials in attributes such as `connection_url` or `settings[0].env.X` reached PR comments. Values are now shown only for identifier-like attributes and only when they do not look like a URL, connection string, token or key. The secret-name pattern also covers `url`, `uri`, `dsn`, `connection`, `auth`, `cookie`, `session`, `bearer`, `cert`, `private`, `env`/`environment` and more; a value marked sensitive on one side is redacted on both.
- False positives: `TF010` no longer reports openings already covered before the change (narrowing a rule, split or merged port ranges, broader protocols).
- False negatives: `TF010` covers AWS network ACLs (one level lower than security groups); `TF011` scans `aws_iam_role` inline policies, flags `PowerUserAccess`, and reports a policy that is unknown until apply as info; `TF001` covers deposed objects, Azure resource groups, GCP projects, CloudFormation stacks, Helm releases, Lightsail databases and S3 objects; `TF002` covers load balancer `enable_deletion_protection`; `TF012` fires when a public access block is created with every setting off.
- Exit codes: an unexpected error or invalid YAML exits `2` with a one-line message instead of a traceback with exit `1` (which looked like "risk found"). Malformed plan entries are skipped instead of crashing.
- Config safety: the GitHub Action no longer reads `.blastradius.yml` from the pull request under review (a PR could silence its own findings). Config values are type-checked (`ignore` must be a list, severities must be names), invalid YAML names the file, and `[0]` / `["key"]` in ignore patterns match literally.
- Markdown injection: backticks, links and HTML in resource addresses, policy Sids, titles, evidence and the AI summary are neutralized in PR comments.
- `--explain`: findings are sent as delimited, untrusted data the model is told not to follow, and redirects to another host are refused so the API key stays with the configured endpoint.

## 0.3.0

- Cloudflare in the Terraform catalogs: R2 buckets, D1 databases, Workers KV namespaces and queues are `TF001` data loss; zones, load balancers, Worker routes and scripts, tunnels and Spectrum apps are `TF003` downtime; `cloudflare_dns_record` (provider v5) joins `cloudflare_record` as a DNS record (#1).
- Oracle Cloud (OCI) in the Terraform catalogs: Autonomous Database, DB systems, MySQL/PostgreSQL DB systems, NoSQL tables, Object Storage buckets, block and boot volumes, file systems, vaults and keys are `TF001`; instances, OKE clusters and node pools, load balancers, public IPs, VCNs, subnets, gateways and DNS zones are `TF003`; `oci_dns_rrset` / `oci_dns_record` are DNS records.
- Alibaba Cloud in the Terraform catalogs: ApsaraDB RDS, PolarDB, MongoDB, Redis/Memcache, Tablestore, OSS buckets, disks, NAS, KMS keys and log projects are `TF001`; ECS instances, ACK clusters and node pools, SLB/ALB/NLB, EIPs, VPCs, vSwitches, NAT gateways and DNS domains are `TF003`; `alicloud_alidns_record` / `alicloud_dns_record` are DNS records (#2).
- pre-commit hooks `blastradius-k8s` (staged manifests against `HEAD`, including deleted files) and `blastradius-terraform` (staged plan JSON), via a new `blastradius-pre-commit` entry point (#4).
- GitLab CI example (`examples/gitlab/`): Terraform plan job plus a blastradius job that keeps one sticky merge request note up to date through a standard-library script, tested against a fake notes API (#5).
- Atlantis example (`examples/atlantis/`): server-side workflow that runs blastradius after `plan` and an image with blastradius installed (#5).

## 0.4.0

- Reports carry `notes`: limits of the analysis the reader should know (for example values that could not be compared). Shown in text and markdown, `notes` in JSON; never part of `--fail-on`.
- `blastradius kubernetes --base-live`: use a live export (`argocd app manifests --source live`, `kubectl get -o yaml`, Flux inventory) as the base. The head side becomes the predicted object after apply (live values for fields the manifest leaves out, fields dropped from `last-applied-configuration` removed, list items matched by name), so server defaults are not reported as changes. Argo CD masked Secret values are not compared and a note says so. No cluster access: the export is a file (#3).
- GitHub Action input `base-live`, example `examples/argocd-live-pr.yml` (read-only Argo CD token, no cluster credentials for blastradius) and [docs/gitops.md](docs/gitops.md) with export commands for Argo CD, Flux and kubectl (#3).
- Pulumi: pulumi-cloudflare, pulumi-oci and pulumi-alicloud tokens map to the new Terraform catalog entries (taken from each provider's `bridge-metadata.json`), so Pulumi previews get the same data-loss and downtime findings.

## 0.5.0

- `blastradius mcp`: a stdio Model Context Protocol server (`analyze_terraform_plan`, `analyze_kubernetes`, `analyze_cloudformation`, `analyze_pulumi`, `list_rules`) so coding agents such as Codex, Claude Code and Cursor can check an infrastructure change before opening a pull request. Paths are restricted to the working directory. See [docs/mcp.md](docs/mcp.md). `AGENTS.md` describes the repository for agents working on it.
- `--base-live` follows server-side apply: without a last-applied annotation (Argo CD `ServerSideApply=true`, Flux, `kubectl apply --server-side`) the prediction uses `metadata.managedFields`. Fields only our manager owned are removed, fields co-owned by another manager (HPA replicas, `kubectl edit`) stay, and list items are matched by their managedFields keys. New `--field-manager NAME` option, Action input `field-manager` and MCP argument `field_manager`; when several GitOps managers applied an object, nothing is pruned and a note lists them.
- Kubernetes: `K8S002` covers operator custom resources that hold data (CloudNativePG, Zalando, Crunchy PGO, ECK, RabbitMQ, Strimzi, MySQL InnoDBCluster, MongoDB Community, Percona), with severity softened by the fields the operators document; `K8S001` flags CloudNativePG storage shrink and walStorage/tablespace removal. Each entry was checked against the operator's documentation or source.

## 0.6.0

- Container image `ghcr.io/minwoo1999/blastradius` (amd64, arm64, non-root) published on each release; CI builds it and smoke-tests the CLI exit code and the MCP handshake on every change.
- kubernetes: `--kustomize DIR` / `--helm CHART_DIR` (with `--values`, `--set`, `--release`, `--namespace`, `--base-ref`) render head from the working tree and base from a git ref, without touching the index or `.git/worktrees`. Available in the CLI, the MCP `analyze_kubernetes` tool and the Action (`kustomize`, `helm-chart`, `helm-values`, `helm-set`, `base-ref` inputs); a path missing at the base ref is an empty base (all creates). The Kustomize and Helm examples are now one checkout and one step.

## 0.7.0

- Policies in `.blastradius.yml`: `protect` (rule `BR001`, critical by default) and `deny` (rule `BR002`, high by default) match changes by address and/or type glob in Terraform, Kubernetes, CloudFormation and Pulumi reports. See [docs/policy.md](docs/policy.md). Unknown top-level keys in the config file are now rejected (exit 2) instead of being ignored, so a typo no longer silently disables a setting.
- Codex automation for maintainers: pull request review against `AGENTS.md`, release highlights and false-positive issue triage (read-only Codex, skipped on forks and without `OPENAI_API_KEY`), plus `examples/codex-fix-infra-pr.yml` that asks Codex for a fix when blastradius finds a high or critical risk. See [docs/codex.md](docs/codex.md). A test checks every workflow pins actions to a commit SHA, never uses `pull_request_target` and sets explicit permissions.
- Evaluation: `scripts/eval/` re-runs blastradius on a pinned corpus (90 consecutive Helm chart versions from 44 public charts, 20 public Terraform plans) and scores it against hand labels; [docs/evaluation.md](docs/evaluation.md) publishes the result. Precision on that corpus went from 0.48 to 0.97 with the two fixes below.

### Fixed

- `K8S001` no longer reports Helm hooks and Argo CD hooks with the default (`BeforeHookCreation`) delete policy as immutable-field changes: they are deleted and recreated on every upgrade, never patched (27 false findings in ingress-nginx, kube-prometheus-stack, cert-manager, argo-cd and others).
- `--helm` puts objects without `metadata.namespace` in the release namespace, as Helm does, so a chart that starts writing the namespace is no longer reported as a delete plus a create.
