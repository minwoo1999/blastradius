# Policy: protect and deny

Generic rules rate a change by what it does. A policy rates it by what it touches. `protect` and `deny` in `.blastradius.yml` name the resources your team treats as sacred and the changes that are not allowed, so they show up (and can fail the build) even when no generic rule fires.

```yaml
protect:
  - address: "module.prod.aws_db_instance.*"
    actions: [delete, replace]            # default
    severity: critical                    # default
    reason: "Orders database; restore takes 4h"
  - type: "aws_route53_zone"
  - type: "PersistentVolumeClaim"
    address: "PersistentVolumeClaim/payments/*"
deny:
  - type: "aws_iam_*"
    actions: [create, update]
    severity: high
    reason: "IAM changes go through the platform team"
```

## Rules

| Id | Section | Category | Default severity | Fires when |
|---|---|---|---|---|
| `BR001` | `protect` | `data-loss` for delete/replace, `reliability` for create/update | critical | a change matches a `protect` entry |
| `BR002` | `deny` | `security` | high | a change matches a `deny` entry |

One finding per matching change and rule. If several entries of a section match the same change, the one with the highest severity is used (the first one on a tie). A change can get both a `BR001` and a `BR002` finding. The finding's evidence is the change's own reasons (for example the attributes that force replacement); `reason` from the entry is added to the detail.

## Entry keys

| Key | Type | Default | Meaning |
|---|---|---|---|
| `address` | string glob | | matched against the resource address |
| `type` | string glob | | matched against the resource type |
| `actions` | list | `protect`: `[delete, replace]`; `deny`: all four | any of `create`, `update`, `delete`, `replace` |
| `severity` | string | `protect`: `critical`; `deny`: `high` | `info`, `low`, `medium`, `high`, `critical` |
| `reason` | string | | shown in the finding's detail |

At least one of `address` and `type` is required; when both are given, both must match. In globs only `*` and `?` are wildcards and square brackets are literal, exactly like `ignore`. Changes that do nothing (`no-op`, `read`) never match.

## What `address` and `type` look like per source

| Source | `address` | `type` |
|---|---|---|
| Terraform / OpenTofu | `module.prod.aws_db_instance.orders[0]` | `aws_db_instance` |
| Kubernetes | `PersistentVolumeClaim/payments/data` | the kind: `PersistentVolumeClaim`, `Deployment` |
| CloudFormation / CDK | logical id: `OrdersDb1A2B3C4D` | `AWS::RDS::DBInstance` |
| Pulumi | `aws:rds/instance:Instance::orders` | the Pulumi token: `aws:rds/instance:Instance` |

With several inputs in one run, addresses are shown as `<stack>: <address>`. A pattern matches either the full form or the bare address, the same as `ignore`: `aws_db_instance.orders` applies to every stack, `stacks/prod: *` to one.

## Interplay with the rest of the config

Policy findings are created inside `Config.apply`, so the CLI, the GitHub Action and the MCP server all get them. After that, `ignore` (`BR001`, `BR002:address`) and `severity` overrides (`BR001: high`) apply like to any other finding, and `fail_on` / `--fail-on` gate on them. A deliberate exception to a policy is an `ignore` entry or a lower `severity` on the base branch.

## Errors

A bad policy stops the run with exit code 2, naming the file and the entry: unknown keys, a missing `address`/`type`, a non-list `actions` or an action outside the four above, a bad `severity`. For example `.blastradius.yml: protect[1]: unknown action 'destroy' (choose from create, update, delete, replace)`.

## Security: load policies from the base branch

A policy is only as strong as the file it comes from. The GitHub Action therefore does **not** read `.blastradius.yml` from the pull request checkout: a pull request could delete its own `protect` entry, or add `ignore: [BR001]`, and sail through. Read the config from the base branch and pass it with `config:`; see [Config in the GitHub Action](../README.md#config-in-the-github-action). Changes to the policy then take effect only after they are reviewed and merged. Local CLI runs still read `./.blastradius.yml`.

## Examples

**Production database.** Replacing or deleting it must be loud, whatever the plan says about why.

```yaml
protect:
  - address: "module.prod.aws_db_instance.*"
    reason: "Orders database; restore takes 4h"
```

**Payments namespace.** Any delete or replace of a stateful or traffic-bearing object there.

```yaml
protect:
  - address: "*/payments/*"
    actions: [delete, replace]
    reason: "Payments team must approve"
```

**IAM changes go through the platform team.** Fail the build on any IAM change, with `fail_on: high`.

```yaml
fail_on: high
deny:
  - type: "aws_iam_*"          # CloudFormation: "AWS::IAM::*"
    actions: [create, update, delete, replace]
    severity: high
    reason: "IAM changes go through the platform team"
```
