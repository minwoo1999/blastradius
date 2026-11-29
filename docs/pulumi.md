# Pulumi

blastradius reads the JSON that `pulumi preview --json` prints and reports what the update can break: data loss, downtime and widened security. It runs the same checks as the Terraform analyzer, under `PUL` rule ids.

```text
$ blastradius pulumi preview.json
blastradius · pulumi · 1 replace
[CRITICAL] PUL001  aws:rds/instance:Instance::orders
           Database will be replaced (data loss)
           - engine: "mysql" → "postgres" (forces replacement)
           - order: create new, then delete old
```

## Getting the preview JSON

```bash
pulumi preview --stack prod --json --show-replacement-steps > preview.json
blastradius pulumi preview.json --fail-on high
```

`--show-replacement-steps` is optional. Without it the preview lists a replacement as one `replace` step and does not say whether `deleteBeforeReplace` is set; blastradius then assumes Pulumi's default (create the new resource first) and says so in the evidence. With it, the order of the `create-replacement` and `delete-replaced` steps shows which one happens first.

A preview that failed (a diagnostic with severity `error`, for example a protected resource that would be deleted) is rejected with exit code 2, since its list of steps is incomplete.

Several stacks: pass several files, or a directory that holds them.

```bash
for s in dev prod; do pulumi preview --stack "$s" --json > "previews/$s.json"; done
blastradius pulumi previews/
```

### Engine events

The engine event stream is accepted too: one JSON object per line, written by `pulumi preview --json` with `PULUMI_ENABLE_STREAMING_JSON_PREVIEW=1` (or by `--event-log FILE`, which the CLI only offers with `PULUMI_DEBUG_COMMANDS=1`). Only the `resourcePreEvent` entries are read. The event stream always includes the replacement steps, so the replacement order is known.

## What is compared

Each step has an old and a new state. blastradius compares their **inputs**, which are what the program sets and are present on both sides of every step in a preview. Outputs are not used.

Addresses are the end of the URN: `<type token>::<resource name>`, for example `aws:rds/instance:Instance::orders`. Ignore patterns match them as usual: `--ignore 'PUL004:random:*'`.

## Resource types

Resource types are mapped to the Terraform catalogs with an explicit table in [`src/blastradius/pulumi/catalog.py`](../src/blastradius/pulumi/catalog.py):

- **pulumi-aws, pulumi-gcp, pulumi-azure** are generated from the Terraform providers. Their tokens come from each provider's `bridge-metadata.json`. All rules run on them: inputs are converted back to Terraform names (`skipFinalSnapshot` → `skip_final_snapshot`, `allows` → `allow`) and shapes (a one-item block is an object in Pulumi and a list in Terraform JSON), and findings are written in Pulumi names again.
- **azure-native and kubernetes** have their own schemas. A short list of their stateful, traffic-bearing and DNS types is mapped for the delete and replace rules (`PUL001`, `PUL003`); their inputs are not checked.
- **Everything else** (aws-native, random, command, other packages) gets the generic replace/delete rule `PUL004`. Component resources (`custom: false`), the stack and provider resources are skipped by it.

## protect and retainOnDelete

| Option on the old state | Effect on `PUL001` |
|---|---|
| `retainOnDelete: true` | Critical findings drop to high; the title says the resource is retained (orphaned) and keeps costing money |
| `protect: true` | Critical findings drop to high; the title says the update will fail until `protect` is removed |

Removing either option from a stateful resource is reported as `PUL002`.

## Secrets and unknown values

`pulumi preview --json` prints secrets as `"[secret]"`; the engine events carry them as objects with the signature key `4dabf18193072939515e22adb298388d` and a `ciphertext` or `plaintext` field. Both forms are dropped while the file is loaded, before any rule runs, so a secret value cannot reach a report, a comment or the `--explain` model. An input that forces a replacement and holds a secret is reported by name only (`password changed (forces replacement)`). Rules do not judge a secret value, and treat it like a value that is unknown until the update runs (Pulumi's placeholder UUIDs).

## Limitations

- Inputs are compared, not the provider's outputs. A default the provider applies without writing it into the inputs is not seen.
- Inputs set from values that are unknown during preview (outputs of resources not created yet) cannot be judged; a policy document built that way is reported as `PUL011` info.
- `deleteBeforeReplace` is only visible with `--show-replacement-steps` or in the engine event stream.
