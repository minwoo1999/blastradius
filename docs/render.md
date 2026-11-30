# Render Kustomize and Helm for me

`blastradius kubernetes` compares two sets of rendered manifests. Instead of rendering both sides yourself,
point it at a Kustomize directory or a Helm chart and it renders the working tree (head) and the same path
at a git ref (base).

```bash
# Kustomize
blastradius kubernetes --kustomize k8s/overlays/prod

# Helm
blastradius kubernetes --helm charts/app --values charts/app/values-prod.yaml --set image.tag=v2 \
    --release app --namespace prod

# Compare against a specific commit, tag or branch
blastradius kubernetes --kustomize k8s/overlays/prod --base-ref v1.4.0
```

Run it inside the git repository, from any directory in it. Paths are relative to the current directory.

## Options

| Option | Meaning |
|---|---|
| `--kustomize DIR` | Render with `kubectl kustomize DIR`; `kustomize build DIR` if `kubectl` is not installed. |
| `--helm CHART_DIR` | Render with `helm template RELEASE CHART_DIR`. Needs `helm` on `PATH`, otherwise exit 2 with a one-line message. |
| `--values FILE` | Helm values file (`helm -f`), repeatable, order kept. |
| `--set KEY=VALUE` | Helm override (`helm --set`), repeatable. |
| `--release NAME` | Helm release name. Default: the chart directory name. |
| `--namespace NS` | Helm namespace (`helm --namespace`). |
| `--base-ref REF` | Where the base comes from. Default: `origin/HEAD` if it resolves, otherwise `main`. |

`--kustomize` and `--helm` are mutually exclusive, and both are mutually exclusive with `--base`, `--head` and
`--base-live`. `--values`, `--set`, `--release` and `--namespace` need `--helm`. Mixing them is an error (exit 2).

## How the base is built

blastradius never changes your working tree or your index.

1. It resolves the base ref to a commit. An unknown ref is an error that says to fetch more history.
2. It materializes that commit into a temporary directory with `git read-tree` into a throwaway index file and
   `git checkout-index --prefix`. The directory is removed when the run ends, also after a failure.
3. It renders the same path inside that directory with the same tool and options.

Why not `git worktree add` or `git archive`: a worktree writes into `.git/worktrees` (a killed run leaves a stale
entry, a read-only `.git` fails) and runs the `post-checkout` hook; `git archive` drops files marked
`export-ignore`, so an overlay that references one would fail to build on the base side only. The whole tree is
checked out, not only the target directory, because overlays reference bases such as `../../base`.

A path that does not exist at the base ref (a new app, or a directory with no `kustomization.yaml` or
`Chart.yaml` there) is an empty base: every object is reported as new. The report notes say so.

## Values files and `--set`

A values file path is resolved in each tree separately. Head reads the file from the working tree, base reads
`<same path>` from the base ref. A values file that does not exist at the base ref is skipped for the base,
and a note says so. Files outside the repository are used as they are on both sides. `--set`, `--release` and
`--namespace` are identical on both sides, so only chart and values changes show up.

`helm dependency build` runs only when a chart has a `Chart.lock` and no `charts/` directory. It needs network
access to the chart repositories, and on the head side it writes `charts/` into your working tree. Commit the
vendored `charts/`, or run `helm dependency build` yourself first, to avoid both.

## GitHub Action

```yaml
- uses: actions/checkout@v7
  with:
    fetch-depth: 0
- uses: minwoo1999/blastradius@main
  with:
    mode: kubernetes
    kustomize: k8s/overlays/prod        # or: helm-chart: charts/app
    # helm-values: charts/app/values-prod.yaml    (space or newline separated)
    # helm-set: image.tag=v2                      (space or newline separated)
    # base-ref: origin/release                    (default: the pull request base sha)
```

`base-ref` defaults to the pull request base sha. If the checkout is shallow and does not contain it, the action
fetches it with `git fetch --no-tags --depth=1 origin <sha>`, so `fetch-depth: 0` is optional. Outside pull
requests the CLI default applies. `kubectl` is preinstalled on `ubuntu-latest`; for Helm add
`azure/setup-helm`. Ready-to-copy workflows: [`examples/kustomize-pr.yml`](../examples/kustomize-pr.yml),
[`examples/helm-pr.yml`](../examples/helm-pr.yml).

## MCP

The `analyze_kubernetes` tool accepts `kustomize`, `helm`, `values`, `set`, `release`, `namespace` and `base_ref`
in place of `base` and `head`. Paths must stay inside the server's working directory, like every other path.

## Limits

- Remote Kustomize bases (`github.com/...` in `resources:`) and Helm charts from OCI or repository URLs are
  fetched by `kubectl` and `helm`, so they need network access, and a moving ref can differ between the two runs.
- Kustomize plugins and Helm post-renderers are not configured by blastradius.
- `--base-live` cannot be combined with rendering; export the live objects and use `--base`/`--head`
  (see [gitops.md](gitops.md)).
