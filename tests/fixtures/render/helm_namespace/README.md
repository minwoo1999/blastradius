# helm_namespace

Minimized from the `prometheus` chart of [prometheus-community/helm-charts](https://github.com/prometheus-community/helm-charts),
licensed under the Apache License 2.0. Copyright The Prometheus Authors.

Rendered with `helm template rel prometheus --repo https://prometheus-community.github.io/helm-charts --version 22.7.0
--namespace eval` (base) and `--version 23.0.0` (head). Only the alertmanager Service and StatefulSet are kept, with
the fields the rules look at. Between the two versions the alertmanager subchart started writing
`metadata.namespace`; `helm upgrade` updates both objects in place in the release namespace.
