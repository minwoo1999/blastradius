# How accurate is blastradius?

This page reports how often blastradius is wrong on real changes it did not see during development, and how to
re-run the measurement. All numbers below come from one run of `scripts/eval/run_eval.py` on 2026-11-30 against
the corpus pinned in `scripts/eval/corpus.yaml`, with the labels in `scripts/eval/labels.yaml`.

**What is measured: precision only.** For every finding blastradius reported on the corpus, a person decided
whether it is true (the change really fails, loses data, interrupts traffic or widens access as the finding
says), false, or debatable. Precision is TP / (TP + FP); debatable findings are counted separately and left out
of the ratio.

**What is not measured: recall.** Nobody went through the 1,865 changed objects and resources to list every risk
that blastradius should have reported. A chart upgrade with zero findings may still contain a risk the rules do
not cover. The handful of documented breaking upgrades in the corpus (below) were all caught, but that is a
spot check, not a recall figure.

## Method

1. **Kubernetes.** 44 public Helm charts, 70 corpus entries, 90 version pairs. Each pair is two consecutive
   released versions of a chart, rendered with default values exactly as `blastradius kubernetes --helm` renders
   (`helm template rel <chart> --version X --namespace eval`, namespace-less objects placed in the release
   namespace). Charts that refuse to render with defaults (external-dns, loki, aws-load-balancer-controller) get
   the minimum `--set` values, recorded in the corpus; one Argo CD pair enables redis-ha to reach a documented
   break. Pairs were chosen three ways: the latest patch or minor release of popular charts (Bitnami,
   prometheus-community, ingress-nginx, cert-manager, Grafana, Argo CD, operators and platform charts); a major
   boundary for many of them; and breaking upgrades that the chart READMEs or release notes read for this
   evaluation document as needing manual action (prometheus 15.0, 21.0, 22.0 and 23.0, Bitnami MySQL 12.0.0 and
   PostgreSQL 14.0.0, Argo CD 9.1.0 with redis-ha, Vector 0.62.0). Those were picked because they are known to
   break, so they say something about what blastradius catches, not about how often upgrades break.
2. **Terraform.** 20 `terraform show -json` plans published in public GitHub repositories under MIT, Apache-2.0
   or MPL-2.0, found with GitHub code search for plan JSON with `resource_changes`, each pinned to a commit and a
   sha256. No plan was generated with cloud credentials. 15 carry the `configuration` block that `terraform show
   -json` writes, so they are most likely real Terraform output; 5 do not and were probably trimmed or written by
   hand for a test. Several (the tfplan2md demos) use synthetic resource types such as `example_resource`. Treat
   the Terraform numbers as weak evidence: this is a small, partly synthetic sample.
3. **Labeling.** Every finding was checked against the rendered manifests or the plan, and where possible against
   upstream documentation (chart README upgrade sections, release notes). The reason is stored next to each
   label. Labels are keyed by the same fingerprint SARIF uses (`report.fingerprint`: rule id, address, title), so a
   re-run shows which labeled findings changed.
4. **Fixing.** Each fix comes with a regression test built from a minimized fixture taken from the corpus,
   checked to fail without the fix. The corpus was then run on the code before (`a2b0326`, release 0.6.0) and
   after the fixes.

## Results

Before the fixes in this evaluation, 34 of 67 findings were false (precision 0.48). After them, 1 of 34 is
(precision 0.97). One finding is debatable in both runs.

| Family | Before fixes: findings | TP | FP | Precision | Now: findings | TP | FP | Debatable | Precision |
|---|---|---|---|---|---|---|---|---|---|
| kubernetes apply-failure | 34 | 7 | 27 | 0.21 | 7 | 7 | 0 | 0 | 1.00 |
| kubernetes data-loss | 1 | 0 | 1 | 0.00 | 0 | 0 | 0 | 0 | - |
| kubernetes downtime | 5 | 0 | 5 | 0.00 | 0 | 0 | 0 | 0 | - |
| kubernetes security | 3 | 1 | 1 | 0.50 | 3 | 1 | 1 | 1 | 0.50 |
| terraform data-loss | 4 | 4 | 0 | 1.00 | 4 | 4 | 0 | 0 | 1.00 |
| terraform downtime | 18 | 18 | 0 | 1.00 | 18 | 18 | 0 | 0 | 1.00 |
| terraform security | 2 | 2 | 0 | 1.00 | 2 | 2 | 0 | 0 | 1.00 |
| **all** | 67 | 32 | 34 | 0.48 | 34 | 32 | 1 | 1 | 0.97 |

"Before fixes" also had 1 debatable finding (the same Longhorn one). Kubernetes alone went from 8 TP / 34 FP
(0.19) to 8 TP / 1 FP (0.89); all 24 Terraform findings were true in both runs. These are small numbers: the
Kubernetes security row rests on 3 findings, and 9 of the 34 current findings are on synthetic resource types
(`example_resource`, `review_object`) in two tfplan2md demo plans.

The documented breaking upgrades that apply with default values were all reported as `K8S001`: prometheus 15.0
(kube-state-metrics Deployment selector), 21.0 and 22.0 (server Deployment selector), Bitnami MySQL 12.0.0
(StatefulSet `serviceName`), Argo CD 9.1.0 with redis-ha (haproxy Deployment selector) and Vector 0.62.0
(StatefulSet selector, plus the revert in 0.62.1). The prometheus 23.0 and PostgreSQL 14.0.0 notes concern
settings that are off by default, and neither run reported anything there.

## False positives fixed

| Commit | Rule | Findings removed | Cause | Fix |
|---|---|---|---|---|
| `dcf3d67` | K8S001 | 27 (18 distinct) | Helm hook Jobs (`helm.sh/hook`, e.g. admission-webhook certificate jobs, CRD upgrade jobs, migrations) in ingress-nginx, kube-prometheus-stack, cert-manager, argo-cd, velero, airflow, minio, gatekeeper, longhorn and kyverno were reported as immutable pod template changes. Helm deletes and recreates a hook on every run (`before-hook-creation` is the default when no deletion policy is set); it never patches it. | Skip K8S001 when the new object is a Helm hook, or an Argo CD hook whose deletion policy is unset or includes `BeforeHookCreation` (Argo CD's default). A named Argo CD hook with only `HookSucceeded` is still checked, because Argo CD creates it once and leaves it. Regression test: `tests/fixtures/kubernetes/helm_hook_job` (ingress-nginx 4.15.0 → 4.15.1, minimized) and a table test in `tests/test_kubernetes.py`. |
| `6a015bf` | K8S002, K8S003 | 6 | prometheus 22.7.0 → 23.0.0: the alertmanager and pushgateway subcharts started writing `metadata.namespace`. Objects without a namespace were keyed as `default`, so an in-place update looked like a StatefulSet, Deployment and three Services deleted from `default`. Helm installs namespace-less objects into the release namespace. | `--helm` now places namespaced objects without `metadata.namespace` in `--namespace` (default `default`), as Helm does. Regression test: `tests/fixtures/render/helm_namespace` (minimized alertmanager StatefulSet and Service) in `tests/test_kubernetes_render.py`. |

No true positive was removed by either fix: all 32 labeled true positives are still reported.

## False positives and limits left

- **K8S012, Bitnami Kafka 32.3.14 → 32.4.0** (`NetworkPolicy/eval/rel-kafka-broker` deleted). The chart defaults to
  `broker.replicaCount: 0`, so the policy selected no pod before or after, and 32.4.0 simply stops rendering it.
  Not fixed: deciding that a deleted policy "protected nothing" needs to know every pod it could select, and
  policies often target pods that are not in the same manifests (a separate network-policy repository, another
  release). Lowering the severity when no workload in the input matches the selector is a possible design;
  it would also hide real deletions in that separate-repository setup, so it is left open.
- **Debatable, K8S011, Longhorn 1.12.2 → 1.13.0** (`ClusterRole/longhorn-role`). The new `*` verbs are on new
  `longhorn.io` and `groupsnapshot.storage.k8s.io` resources only; the role already had `*` on CRDs,
  PersistentVolumes and StorageClasses, so the real widening is small. The rule reports it as high.
- **Severity understated, TF004** (`module.sql.azapi_resource.sql_delete`). An `azapi_resource` of type
  `Microsoft.Sql/servers/databases` is deleted and reported as a low "will be destroyed". It is a database:
  TF001 does not look at `azapi_resource.type`. Counted as a true positive, since the delete is real.
- **Pre-rendered input.** The namespace fix applies to `--helm`. When you pass `--base`/`--head` rendered with
  `helm template --namespace X`, the same subchart pattern still shows up as a delete plus a create; use `--helm`,
  or render with explicit namespaces.
- **Hooks in other rules.** Hook objects are skipped only by K8S001. A hook Job deleted between versions would
  still be reported by K8S003; that did not happen in this corpus.
- **Default values only.** Security and reliability rules (K8S010, K8S020) produced no findings on any chart:
  upgrades with default values rarely change privileges, probes or resources. Their precision is not measured
  here.
- **Operator custom resources.** The CloudNativePG `cluster`, ECK `eck-elasticsearch`, Percona `pxc-db` and
  `psmdb-db` charts render operator custom resources; none of their upgrades changed anything the catalog
  reports, so the catalog rules have no measured precision either.

## Corpus

Objects counts the union of objects in both renders (resources for Terraform). "Findings before fixes" is
release 0.6.0 (`a2b0326`); the TP / FP / debatable columns are for the current code.

### Kubernetes (Helm charts, default values)

| Chart | Versions | Objects | Findings before fixes | Findings now | TP | FP | Debatable |
|---|---|---|---|---|---|---|---|
| redis | 27.0.18 → 28.0.0 | 14 | 0 | 0 | 0 | 0 | 0 |
| redis | 28.2.4 → 28.3.0 | 14 | 0 | 0 | 0 | 0 | 0 |
| redis | 28.3.16 → 28.3.17 | 14 | 0 | 0 | 0 | 0 | 0 |
| postgresql | 18.12.28 → 18.12.29 | 7 | 0 | 0 | 0 | 0 | 0 |
| postgresql | 18.12.29 → 18.12.30 | 7 | 0 | 0 | 0 | 0 | 0 |
| mysql | 11.1.20 → 12.0.0 | 8 | 1 | 1 | 1 | 0 | 0 |
| mysql | 12.3.5 → 13.0.0 | 8 | 0 | 0 | 0 | 0 | 0 |
| mysql | 13.0.4 → 14.0.0 | 8 | 0 | 0 | 0 | 0 | 0 |
| mysql | 14.0.2 → 14.0.3 | 8 | 0 | 0 | 0 | 0 | 0 |
| postgresql | 13.4.6 → 14.0.1 | 7 | 0 | 0 | 0 | 0 | 0 |
| mongodb | 19.3.3 → 20.0.0 | 8 | 0 | 0 | 0 | 0 | 0 |
| mongodb | 20.0.23 → 20.0.24 | 8 | 0 | 0 | 0 | 0 | 0 |
| rabbitmq | 15.5.3 → 16.0.0 | 10 | 0 | 0 | 0 | 0 | 0 |
| rabbitmq | 16.0.13 → 16.0.14 | 10 | 0 | 0 | 0 | 0 | 0 |
| kafka | 31.5.0 → 32.0.0 | 13 | 0 | 0 | 0 | 0 | 0 |
| kafka | 32.3.14 → 32.4.0 | 12 | 1 | 1 | 0 | 1 | 0 |
| kafka | 32.4.0 → 32.4.2 | 11 | 0 | 0 | 0 | 0 | 0 |
| kafka | 32.4.2 → 32.4.3 | 11 | 0 | 0 | 0 | 0 | 0 |
| nginx | 24.0.4 → 25.0.0 | 6 | 0 | 0 | 0 | 0 | 0 |
| nginx | 25.2.19 → 25.2.20 | 6 | 0 | 0 | 0 | 0 | 0 |
| kube-prometheus-stack | 93.11.1 → 94.0.0 | 126 | 2 | 0 | 0 | 0 | 0 |
| kube-prometheus-stack | 94.2.1 → 94.2.2 | 126 | 2 | 0 | 0 | 0 | 0 |
| prometheus | 29.49.0 → 30.0.0 | 23 | 0 | 0 | 0 | 0 | 0 |
| prometheus | 30.0.0 → 30.0.1 | 23 | 0 | 0 | 0 | 0 | 0 |
| prometheus | 30.0.1 → 31.0.0 | 23 | 0 | 0 | 0 | 0 | 0 |
| prometheus | 14.12.0 → 15.0.0 | 27 | 1 | 1 | 1 | 0 | 0 |
| prometheus | 20.2.1 → 21.0.0 | 24 | 1 | 1 | 1 | 0 | 0 |
| prometheus | 21.0.0 → 21.1.2 | 24 | 0 | 0 | 0 | 0 | 0 |
| prometheus | 21.1.2 → 22.0.0 | 24 | 1 | 1 | 1 | 0 | 0 |
| prometheus | 22.7.0 → 23.0.0 | 23 | 6 | 0 | 0 | 0 | 0 |
| kube-prometheus-stack | 56.21.4 → 57.0.0 | 126 | 2 | 0 | 0 | 0 | 0 |
| kube-state-metrics | 8.8.0 → 9.0.0 | 5 | 0 | 0 | 0 | 0 | 0 |
| kube-state-metrics | 9.0.0 → 9.0.1 | 5 | 0 | 0 | 0 | 0 | 0 |
| kube-state-metrics | 9.0.1 → 9.1.0 | 5 | 0 | 0 | 0 | 0 | 0 |
| ingress-nginx | 4.14.5 → 4.15.0 | 18 | 2 | 0 | 0 | 0 | 0 |
| ingress-nginx | 4.15.0 → 4.15.1 | 18 | 2 | 0 | 0 | 0 | 0 |
| cert-manager | v1.20.5 → v1.21.0 | 46 | 1 | 0 | 0 | 0 | 0 |
| cert-manager | v1.21.2 → v1.21.3 | 44 | 1 | 0 | 0 | 0 | 0 |
| traefik | 42.4.2 → 42.4.3 | 6 | 0 | 0 | 0 | 0 | 0 |
| traefik | 42.4.3 → 43.0.0 | 6 | 0 | 0 | 0 | 0 | 0 |
| external-dns | 1.22.0 → 1.23.0 | 5 | 0 | 0 | 0 | 0 | 0 |
| external-dns | 1.23.0 → 1.24.0 | 5 | 0 | 0 | 0 | 0 | 0 |
| grafana | 9.4.5 → 10.0.0 | 12 | 0 | 0 | 0 | 0 | 0 |
| grafana | 10.5.14 → 10.5.15 | 12 | 0 | 0 | 0 | 0 | 0 |
| loki | 6.55.0 → 7.0.0 | 20 | 0 | 0 | 0 | 0 | 0 |
| loki | 7.6.0 → 7.7.0 | 20 | 0 | 0 | 0 | 0 | 0 |
| metrics-server | 3.12.2 → 3.13.0 | 9 | 0 | 0 | 0 | 0 | 0 |
| metrics-server | 3.13.0 → 3.13.1 | 9 | 0 | 0 | 0 | 0 | 0 |
| metrics-server | 3.13.1 → 3.14.0 | 10 | 0 | 0 | 0 | 0 | 0 |
| argo-cd | 9.7.1 → 10.0.0 | 58 | 1 | 0 | 0 | 0 | 0 |
| argo-cd | 10.19.1 → 10.20.0 | 58 | 1 | 0 | 0 | 0 | 0 |
| argo-cd (redis-ha.enabled=true) | 9.0.6 → 9.1.0 | 67 | 2 | 1 | 1 | 0 | 0 |
| argo-cd | 4.10.9 → 5.0.0 | 43 | 0 | 0 | 0 | 0 | 0 |
| external-secrets | 2.14.0 → 2.15.0 | 44 | 0 | 0 | 0 | 0 | 0 |
| keda | 2.20.2 → 2.21.0 | 29 | 0 | 0 | 0 | 0 | 0 |
| keda | 2.21.0 → 2.21.1 | 29 | 0 | 0 | 0 | 0 | 0 |
| velero | 11.4.0 → 12.0.0 | 14 | 1 | 0 | 0 | 0 | 0 |
| velero | 12.2.4 → 12.2.5 | 14 | 0 | 0 | 0 | 0 | 0 |
| cloudnative-pg | 0.28.3 → 0.29.0 | 22 | 0 | 0 | 0 | 0 | 0 |
| cloudnative-pg | 0.29.0 → 0.29.1 | 22 | 0 | 0 | 0 | 0 | 0 |
| cloudnative-pg | 0.29.1 → 0.29.2 | 22 | 0 | 0 | 0 | 0 | 0 |
| cluster | 0.8.0 → 0.8.1 | 3 | 0 | 0 | 0 | 0 | 0 |
| cluster | 0.8.1 → 0.9.0 | 3 | 0 | 0 | 0 | 0 | 0 |
| strimzi-kafka-operator | 0.51.0 → 1.0.0 | 17 | 0 | 0 | 0 | 0 | 0 |
| strimzi-kafka-operator | 1.3.0 → 1.3.1 | 17 | 0 | 0 | 0 | 0 | 0 |
| eck-operator | 2.16.1 → 3.0.0 | 20 | 0 | 0 | 0 | 0 | 0 |
| eck-operator | 3.4.1 → 3.5.0 | 22 | 0 | 0 | 0 | 0 | 0 |
| vault | 0.34.1 → 0.35.0 | 13 | 0 | 0 | 0 | 0 | 0 |
| airflow | 1.21.0 → 1.22.0 | 39 | 2 | 0 | 0 | 0 | 0 |
| harbor | 1.19.2 → 1.19.4 | 31 | 0 | 0 | 0 | 0 | 0 |
| aws-load-balancer-controller | 3.6.3 → 3.7.0 | 12 | 0 | 0 | 0 | 0 | 0 |
| cluster-autoscaler | 9.59.0 → 9.60.0 | 7 | 0 | 0 | 0 | 0 | 0 |
| cluster-autoscaler | 9.60.0 → 9.60.1 | 7 | 0 | 0 | 0 | 0 | 0 |
| jenkins | 4.12.1 → 5.0.0 | 15 | 0 | 0 | 0 | 0 | 0 |
| jenkins | 5.14.2 → 5.14.3 | 15 | 0 | 0 | 0 | 0 | 0 |
| longhorn | 1.12.2 → 1.13.0 | 64 | 5 | 2 | 1 | 0 | 1 |
| nats | 2.15.2 → 2.15.3 | 8 | 0 | 0 | 0 | 0 | 0 |
| oauth2-proxy | 9.0.1 → 10.0.0 | 5 | 0 | 0 | 0 | 0 | 0 |
| cilium | 1.20.4 → 1.20.5 | 25 | 0 | 0 | 0 | 0 | 0 |
| istiod | 1.30.7 → 1.30.8 | 17 | 0 | 0 | 0 | 0 | 0 |
| fluent-bit | 0.57.9 → 0.58.0 | 7 | 0 | 0 | 0 | 0 | 0 |
| kyverno | 3.9.2 → 3.10.0 | 84 | 3 | 0 | 0 | 0 | 0 |
| gatekeeper | 3.23.0 → 3.23.1 | 21 | 2 | 0 | 0 | 0 | 0 |
| minio | 4.1.0 → 5.0.0 | 8 | 0 | 0 | 0 | 0 | 0 |
| minio | 5.3.0 → 5.4.0 | 8 | 1 | 0 | 0 | 0 | 0 |
| vector | 0.61.0 → 0.62.0 | 5 | 1 | 1 | 1 | 0 | 0 |
| vector | 0.62.0 → 0.62.1 | 5 | 1 | 1 | 1 | 0 | 0 |
| eck-elasticsearch | 0.19.1 → 0.20.0 | 1 | 0 | 0 | 0 | 0 | 0 |
| pxc-db | 1.19.2 → 1.20.0 | 3 | 0 | 0 | 0 | 0 | 0 |
| psmdb-db | 1.23.3 → 1.23.4 | 1 | 0 | 0 | 0 | 0 | 0 |

### Terraform (public `terraform show -json` plans)

| Plan | Source | License | Has `configuration` | Resources | Findings | TP | FP | Debatable |
|---|---|---|---|---|---|---|---|---|
| [terracost-terraform-plan](https://raw.githubusercontent.com/cycloidio/terracost/683308f82b404bb5ff74acee4bbbd89cc6aaeee2/examples/terraform-plan.json) | cycloidio/terracost | MIT | yes | 5 | 0 | 0 | 0 | 0 |
| [opa-contrib-sampleplan-1](https://raw.githubusercontent.com/open-policy-agent/contrib/5b21e4cb42b8b3893a3ade1cf33423336c6176e1/academy-samples/terraform/lab-1/sampleplan_1.json) | open-policy-agent/contrib | Apache-2.0 | yes | 2 | 0 | 0 | 0 | 0 |
| [terraform-aws-pricing-all-resources](https://raw.githubusercontent.com/terraform-aws-modules/terraform-aws-pricing/552d88fb81ded6819075b0e3994a932136606d2f/examples/fixtures/all-resources/plan.json) | terraform-aws-modules/terraform-aws-pricing | Apache-2.0 | yes | 32 | 2 | 2 | 0 | 0 |
| [tirith-block-destroy](https://raw.githubusercontent.com/StackGuardian/tirith/63537cca5da66c079d2a47eb4d7b81f71e35b53d/src/tirith/tui/examples/04-block-destroy/input.json) | StackGuardian/tirith | Apache-2.0 | no | 2 | 1 | 1 | 0 | 0 |
| [tfplan2md-100-terraform-outputs](https://raw.githubusercontent.com/oocx/tfplan2md/e15b43c946d4b880356142eda1b80fe64b0d7fd3/docs/features/100-terraform-outputs/uat-plan.json) | oocx/tfplan2md | MIT | yes | 7 | 0 | 0 | 0 | 0 |
| [tfplan2md-111-azapi-output-values](https://raw.githubusercontent.com/oocx/tfplan2md/e15b43c946d4b880356142eda1b80fe64b0d7fd3/docs/features/111-azapi-output-values/uat-plan.json) | oocx/tfplan2md | MIT | yes | 3 | 1 | 1 | 0 | 0 |
| [tfplan2md-124-azuread-app-role-assignment](https://raw.githubusercontent.com/oocx/tfplan2md/e15b43c946d4b880356142eda1b80fe64b0d7fd3/docs/features/124-azuread-app-role-assignment/uat-plan.json) | oocx/tfplan2md | MIT | no | 3 | 1 | 1 | 0 | 0 |
| [tfplan2md-138-inline-relevant-attributes](https://raw.githubusercontent.com/oocx/tfplan2md/e15b43c946d4b880356142eda1b80fe64b0d7fd3/docs/features/138-inline-relevant-attributes/uat-plan.json) | oocx/tfplan2md | MIT | yes | 6 | 5 | 5 | 0 | 0 |
| [tfplan2md-148-compact-collection-diffs](https://raw.githubusercontent.com/oocx/tfplan2md/e15b43c946d4b880356142eda1b80fe64b0d7fd3/docs/features/148-compact-collection-diffs/uat-plan.json) | oocx/tfplan2md | MIT | yes | 33 | 5 | 5 | 0 | 0 |
| [tfplan2md-102-sensitive-info-exposure](https://raw.githubusercontent.com/oocx/tfplan2md/e15b43c946d4b880356142eda1b80fe64b0d7fd3/docs/issues/102-sensitive-info-exposure/uat-plan.json) | oocx/tfplan2md | MIT | no | 6 | 1 | 1 | 0 | 0 |
| [tfplan2md-api-management-policy-demo](https://raw.githubusercontent.com/oocx/tfplan2md/e15b43c946d4b880356142eda1b80fe64b0d7fd3/examples/api-management-policy-demo/plan.json) | oocx/tfplan2md | MIT | no | 1 | 0 | 0 | 0 | 0 |
| [tfplan2md-comprehensive-demo](https://raw.githubusercontent.com/oocx/tfplan2md/e15b43c946d4b880356142eda1b80fe64b0d7fd3/examples/comprehensive-demo/plan.json) | oocx/tfplan2md | MIT | yes | 60 | 5 | 5 | 0 | 0 |
| [tfplan2md-firewall-application-rules-demo](https://raw.githubusercontent.com/oocx/tfplan2md/e15b43c946d4b880356142eda1b80fe64b0d7fd3/examples/firewall-application-rules-demo/plan.json) | oocx/tfplan2md | MIT | yes | 6 | 1 | 1 | 0 | 0 |
| [tfplan2cai-compute-address](https://raw.githubusercontent.com/GoogleCloudPlatform/terraform-google-conversion/9ca0d837763b0563b2273c8a9c8ddaae7506976f/pkg/tfplan2cai/resolvers/compute_address.tfplan.json) | GoogleCloudPlatform/terraform-google-conversion | Apache-2.0 | yes | 3 | 0 | 0 | 0 | 0 |
| [tfplan2cai-compute-network](https://raw.githubusercontent.com/GoogleCloudPlatform/terraform-google-conversion/9ca0d837763b0563b2273c8a9c8ddaae7506976f/pkg/tfplan2cai/resolvers/compute_network.tfplan.json) | GoogleCloudPlatform/terraform-google-conversion | Apache-2.0 | yes | 3 | 0 | 0 | 0 | 0 |
| [tfplan2cai-iambinding](https://raw.githubusercontent.com/GoogleCloudPlatform/terraform-google-conversion/9ca0d837763b0563b2273c8a9c8ddaae7506976f/pkg/tfplan2cai/resolvers/iamBinding.tfplan.json) | GoogleCloudPlatform/terraform-google-conversion | Apache-2.0 | yes | 3 | 0 | 0 | 0 | 0 |
| [manning-book-ch09-plan](https://raw.githubusercontent.com/joatmon08/manning-book/fd656f029bfee0cfa6a2a4fe96ad651b01497d12/ch09/plan.json) | joatmon08/manning-book | MPL-2.0 | no | 1 | 1 | 1 | 0 | 0 |
| [trivy-checks-tfplan](https://raw.githubusercontent.com/aquasecurity/trivy-checks/b72848e1fab5a900e174348e7a2c535bd5a5d1a8/examples/terraform-plan/tfplan.json) | aquasecurity/trivy-checks | MIT | yes | 2 | 0 | 0 | 0 | 0 |
| [plan-analyzer-replace-cbd](https://raw.githubusercontent.com/u21-public/terraform-plan-analyzer/faab7da1e1ae70f561ade0f2014cf2900c40fc59/examples/plans_json/basic_example/tfplan-example4-replace-cbd.json) | u21-public/terraform-plan-analyzer | Apache-2.0 | yes | 1 | 1 | 1 | 0 | 0 |
| [psrule-azure-tfplan](https://raw.githubusercontent.com/Azure/PSRule.Rules.Azure/ea08553cc1422aed2ef76af18f14f4ee56810166/docs/examples/terraform/tfplan.json) | Azure/PSRule.Rules.Azure | MIT | yes | 5 | 0 | 0 | 0 | 0 |

## Re-running

```bash
# helm on PATH, network on the first run; renders and plans are cached in --cache
python scripts/eval/run_eval.py --cache ~/.cache/blastradius-eval --out eval-out
# later runs, or a CI job with a restored cache
python scripts/eval/run_eval.py --cache ~/.cache/blastradius-eval --out eval-out --offline
# measure another checkout (for example the previous release) with the same corpus and labels
BLASTRADIUS_SRC=/path/to/other/checkout/src python scripts/eval/run_eval.py --cache ~/.cache/blastradius-eval --out eval-old --offline
```

`eval-out/summary.md` has per-family, per-rule and per-case tables; `summary.json` has every finding with its label. The script exits 1
when a case fails to render or when a finding labeled true positive is no longer reported. New findings show up
as "unlabeled": label them in `labels.yaml` (with the reason) before quoting new numbers. A label can be
overridden for a single case with `cases: {<case id>: {label: ..., why: ...}}`. The harness is not part of the
pytest run and the test suite never needs network.

To grow the corpus, add an entry to `corpus.yaml` (pin exact versions; Terraform plans need the raw URL at a
commit and its sha256), run, and label the new findings.
