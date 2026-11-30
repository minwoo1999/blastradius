# Live base for GitOps (Argo CD, Flux)

By default the Kubernetes analyzer compares manifests rendered from the base branch with manifests
rendered from the pull request. In GitOps setups the base branch is not always what runs: someone ran
`kubectl edit`, a sync failed halfway, a controller changed a field. `--base-live` compares the pull
request with the live objects instead.

```bash
argocd app manifests shop-prod --source live > live.yaml        # Argo CD
kubectl kustomize k8s/overlays/prod > head.yaml
blastradius kubernetes --base-live --base live.yaml --head head.yaml
```

## Exporting live objects

| Tool | Command |
|---|---|
| Argo CD | `argocd app manifests <app> --source live` |
| Flux (Kustomization) | `kubectl get -o yaml` on the objects listed in `flux tree kustomization <name>`, or `kubectl get <kinds> -n <ns> -l kustomize.toolkit.fluxcd.io/name=<name> -o yaml` |
| Plain kubectl | `kubectl get deploy,svc,cm,secret,pvc -n <ns> -o yaml` (a `kind: List` is expanded) |

blastradius reads the exported file only. It has no cluster client, so the GitHub Action needs no
kubeconfig; give the export step a read-only token (an Argo CD account with `applications, get` only).

## How the comparison works

Live objects carry fields the manifests never set: `status`, `metadata.uid`, `managedFields`, and
server defaults such as `spec.clusterIP`, `protocol: TCP`, `revisionHistoryLimit`, a claim's
`volumeName`. Compared as is, every one of them would look like "removed by this change", and some
(`clusterIP`, `volumeName`) would even be reported as immutable-field changes that fail on apply.

So the head side is the predicted object after apply:

1. Fields the manifest sets win.
2. Fields it does not set keep their live value.
3. Fields recorded in `kubectl.kubernetes.io/last-applied-configuration` that the manifest no longer
   sets are removed, the way client-side apply removes them. Keys other writers added to the same map
   (for example `deployment.kubernetes.io/revision`) stay.
4. List items are matched by `name` (containers, env, volumes, named ports), else by position when
   both lists have the same length; otherwise the manifest's list replaces the live one.

Objects that exist live but not in the manifests are reported as deletes (Argo CD prune, Flux
garbage collection), so dropping a PersistentVolumeClaim from Git is still `K8S002`.

## Limits

- Argo CD masks Secret values (`++++++++`). Masked values are not compared and the report says which
  Secrets were skipped.
- Server-side apply field ownership (`managedFields`) is not used; the prediction follows client-side
  apply. A field another manager owns and the manifest also sets is shown as the manifest's value.
- Mutating admission webhooks and defaulting of new objects are not simulated.
