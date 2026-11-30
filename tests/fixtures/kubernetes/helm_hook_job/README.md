# helm_hook_job

Minimized from the `ingress-nginx` chart of [kubernetes/ingress-nginx](https://github.com/kubernetes/ingress-nginx),
licensed under the Apache License 2.0. Copyright The Kubernetes Authors.

Rendered with `helm template rel ingress-nginx --repo https://kubernetes.github.io/ingress-nginx --version 4.15.0
--namespace eval` (base) and `--version 4.15.1` (head); only the admission-create Job is kept. It is a
`pre-install,pre-upgrade` hook with `before-hook-creation`, so Helm deletes it and creates it again on every upgrade:
its pod template change is not an in-place update of an immutable field.
