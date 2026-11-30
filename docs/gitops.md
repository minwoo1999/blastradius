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
| Flux (Kustomization) | `kubectl get -o yaml --show-managed-fields` on the objects listed in `flux tree kustomization <name>`, or `kubectl get <kinds> -n <ns> -l kustomize.toolkit.fluxcd.io/name=<name> -o yaml --show-managed-fields` |
| Plain kubectl | `kubectl get deploy,svc,cm,secret,pvc -n <ns> -o yaml --show-managed-fields` (a `kind: List` is expanded) |

`kubectl get` hides `metadata.managedFields` unless `--show-managed-fields` is given. Objects applied
client-side do not need it (they carry the last-applied annotation); objects applied server-side do,
see [Server-side apply](#server-side-apply).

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

Objects applied server-side have no last-applied annotation; for them step 3 uses field ownership,
described next.

Objects that exist live but not in the manifests are reported as deletes (Argo CD prune, Flux
garbage collection), so dropping a PersistentVolumeClaim from Git is still `K8S002`.

## Server-side apply

Argo CD with the `ServerSideApply=true` sync option, Flux (kustomize-controller always applies
server-side) and `kubectl apply --server-side` do not write the last-applied annotation. They record
who owns which field in `metadata.managedFields` (`fieldsType: FieldsV1`). When a live object has no
last-applied annotation, or `--field-manager` is given, the prediction follows server-side apply:

1. Fields our manager owned that the manifest no longer sets are removed, unless another manager also
   owns them; then they stay, owned by that manager. A `kubectl edit` of an env value, for example,
   keeps that env entry alive after it is dropped from Git.
2. Fields only other managers own are left alone. An HPA owns `spec.replicas` through the scale
   subresource, so a manifest without `replicas` does not reset it.
3. Fields another manager owns that the manifest also sets take the manifest's value, as Argo CD and
   Flux apply with force.
4. List items are matched by the keys `managedFields` records: containers, env and volumes by
   `name`, container ports by `containerPort` + `protocol` (`protocol` defaults to `TCP`), set-like
   lists such as `finalizers` by value. Items only another manager owns (an injected sidecar) stay.
   Lists owned as a whole (`args`, `command`) are replaced by the manifest's list.

Which manager is ours:

- `--field-manager NAME` (Action input `field-manager`) names it: `argocd-controller` for Argo CD,
  `kustomize-controller` for Flux, `kubectl` (or your `--field-manager`) for `kubectl apply --server-side`.
  With the option, managedFields are used even when a last-applied annotation exists.
- Without it, ours is the one manager with an `Apply` entry among `argocd-controller`,
  `kustomize-controller`, `helm-controller` and `kubectl`. When several of them applied the same object,
  nothing is pruned and the report notes which managers were seen; pass `--field-manager` to choose.
- When the named manager has no `Apply` entry on an object, or the export has no managedFields at all,
  nothing is pruned for that object and the report says so.

```bash
kubectl get deploy,svc,cm,pvc -n shop -l kustomize.toolkit.fluxcd.io/name=shop \
  -o yaml --show-managed-fields > live.yaml                               # Flux
blastradius kubernetes --base-live --base live.yaml --head head.yaml --field-manager kustomize-controller
```

```yaml
- uses: minwoo1999/blastradius@main
  with:
    mode: kubernetes
    base: live.yaml
    head: head.yaml
    base-live: "true"
    field-manager: argocd-controller   # Argo CD with ServerSideApply=true
```

## Limits

- Argo CD masks Secret values (`++++++++`). Masked values are not compared and the report says which
  Secrets were skipped.
- The prediction has no schema: lists and maps are told apart by what `managedFields` records, and a
  path with no ownership entry is matched the client-side way (by `name`, else by position). Make sure
  the export contains `metadata.managedFields` for objects applied server-side.
- Mutating admission webhooks and defaulting of new objects are not simulated.
