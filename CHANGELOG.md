# Changelog

## 0.1.0

- First release: Terraform plan analyzer (`TF` rules), Kubernetes manifest diff analyzer (`K8S` rules), markdown/text/JSON reports, `.blastradius.yml` config, optional LLM summary (`--explain`), and a GitHub Action that keeps one sticky PR comment up to date.

## Unreleased

- CloudFormation / AWS CDK change set analyzer (`blastradius cloudformation`, aliases `cfn`, `cdk`) with `CFN` rules, including `CFN005` for replacements that fail on a fixed custom name.
- `--format sarif` for GitHub code scanning; action input `sarif` and output `sarif-path`.
- Several Terraform/OpenTofu plans in one run (files or directories, e.g. Terragrunt run-all), with per-stack summary.
- `--quiet` prints nothing when there are no findings.
