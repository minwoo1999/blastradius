"""Tests for the Kubernetes analyzer (loader, identity, rules, CLI)."""

from __future__ import annotations

import copy
import io
import json
from pathlib import Path

import pytest

from blastradius.cli import main
from blastradius.kubernetes import analyze, load_manifests
from blastradius.model import CATEGORIES, Report, Severity
from blastradius.report import render_json, render_markdown, render_text

FIXTURES = Path(__file__).parent / "fixtures" / "kubernetes"
SCENARIOS = sorted(p.name for p in FIXTURES.iterdir() if p.is_dir())


# ---------------------------------------------------------------- helpers


def scenario(name: str) -> Report:
    return analyze(load_manifests(str(FIXTURES / name / "base")), load_manifests(str(FIXTURES / name / "head")))


def rules(report: Report) -> list[tuple[str, str, str]]:
    """(rule_id, severity, address) for every finding, sorted."""
    return sorted((f.rule_id, f.severity.name, f.address) for f in report.findings)


def only(report: Report, rule_id: str) -> list:
    return [f for f in report.findings if f.rule_id == rule_id]


def deployment(name: str = "web", ns: str = "shop", labels: dict | None = None, **pod: object) -> dict:
    labels = labels or {"app": name}
    container = {"name": name, "image": f"ghcr.io/example/{name}:1.0.0",
                 "ports": [{"name": "http", "containerPort": 8080}]}
    spec = {"containers": [container], **pod}
    return {
        "apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": ns},
        "spec": {"replicas": 2, "selector": {"matchLabels": dict(labels)},
                 "template": {"metadata": {"labels": dict(labels)}, "spec": spec}},
    }


def service(name: str = "web", ns: str = "shop", selector: dict | None = None, **spec: object) -> dict:
    return {"apiVersion": "v1", "kind": "Service", "metadata": {"name": name, "namespace": ns},
            "spec": {"selector": selector or {"app": name},
                     "ports": [{"name": "http", "port": 80, "targetPort": "http"}], **spec}}


def container(obj: dict) -> dict:
    return obj["spec"]["template"]["spec"]["containers"][0]


def changed(obj: dict, fn) -> dict:
    new = copy.deepcopy(obj)
    fn(new)
    return new


# ---------------------------------------------------------------- loader


def test_loader_reads_directory_recursively():
    docs = load_manifests(str(FIXTURES / "clean" / "head"))
    assert [d["kind"] for d in docs] == ["Deployment", "Service"]


def test_loader_skips_empty_and_nameless_docs_and_expands_lists():
    docs = load_manifests(str(FIXTURES / "helm_multidoc" / "base" / "rendered.yaml"))
    assert [(d["kind"], d["metadata"]["name"]) for d in docs] == [
        ("ConfigMap", "app-config"), ("Service", "app"), ("Deployment", "app")]


def test_loader_invalid_yaml_names_the_file(tmp_path):
    bad = tmp_path / "broken.yaml"
    bad.write_text("kind: Service\nmetadata: {name: [unclosed\n")
    with pytest.raises(ValueError, match="broken.yaml"):
        load_manifests(str(tmp_path))


def test_loader_reads_json_and_stdin(tmp_path, monkeypatch):
    lst = {"apiVersion": "v1", "kind": "List", "items": [service()]}
    (tmp_path / "svc.json").write_text(json.dumps(lst))
    assert load_manifests(str(tmp_path))[0]["kind"] == "Service"
    monkeypatch.setattr("sys.stdin", io.StringIO("---\napiVersion: v1\nkind: Namespace\nmetadata: {name: a}\n"))
    assert load_manifests("-")[0]["metadata"]["name"] == "a"


def test_loader_missing_path():
    with pytest.raises(FileNotFoundError):
        load_manifests(str(FIXTURES / "does-not-exist"))


# ---------------------------------------------------------------- identity and changes


def test_api_version_migration_is_an_update_not_delete_and_create():
    old = {"apiVersion": "extensions/v1beta1", "kind": "Ingress", "metadata": {"name": "web", "namespace": "shop"},
           "spec": {"backend": {"serviceName": "web", "servicePort": 80}}}
    new = {"apiVersion": "networking.k8s.io/v1", "kind": "Ingress", "metadata": {"name": "web", "namespace": "shop"},
           "spec": {"defaultBackend": {"service": {"name": "web", "port": {"number": 80}}}}}
    report = analyze([old], [new])
    assert [(c.address, c.action) for c in report.changes] == [("Ingress/shop/web", "update")]
    assert report.findings == []


def test_cluster_scoped_kinds_ignore_namespace_and_server_fields_are_ignored():
    role = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
            "metadata": {"name": "reader", "namespace": "stray"}, "rules": []}
    live = changed(role, lambda r: (r.update(status={"x": 1}),
                                    r["metadata"].update(uid="1", resourceVersion="9", managedFields=[],
                                                         annotations={"kubectl.kubernetes.io/last-applied-"
                                                                      "configuration": "{}"})))
    report = analyze([live], [role])
    assert [(c.address, c.action) for c in report.changes] == [("ClusterRole/reader", "no-op")]


def test_update_reasons_and_duplicate_last_wins():
    d = deployment()
    report = analyze([d], [changed(d, lambda x: x["spec"].update(replicas=1)),
                           changed(d, lambda x: x["spec"].update(replicas=5))])
    assert len(report.changes) == 1
    assert report.changes[0].action == "update"
    assert report.changes[0].reasons == ["spec.replicas"]


# ---------------------------------------------------------------- fixture scenarios


def test_selector_change_is_rejected():
    report = scenario("selector_change")
    assert rules(report) == [("K8S001", "HIGH", "Deployment/shop/web")]
    assert "spec.selector.matchLabels.tier: (unset) -> frontend" in report.findings[0].evidence
    assert "recreate" in report.findings[0].remediation


def test_statefulset_volume_claim_template_change():
    report = scenario("statefulset_storage")
    assert rules(report) == [("K8S001", "HIGH", "StatefulSet/data/postgres")]
    evidence = report.findings[0].evidence
    assert evidence == ["spec.volumeClaimTemplates[data].spec.resources.requests.storage: 10Gi -> 20Gi"]


def test_pvc_deletion_is_critical():
    assert rules(scenario("pvc_deleted")) == [("K8S002", "CRITICAL", "PersistentVolumeClaim/shop/uploads")]


def test_namespace_deletion_counts_objects_inside():
    report = scenario("namespace_deleted")
    ns = [f for f in report.findings if f.address == "Namespace/legacy"][0]
    assert ns.severity == Severity.CRITICAL and "3 object(s)" in ns.title
    assert ("K8S003", "HIGH", "Service/legacy/api") in rules(report)


def test_service_selector_mismatch_after_label_rename():
    report = scenario("service_selector_mismatch")
    [f] = only(report, "K8S003")
    assert (f.severity, f.address) == (Severity.HIGH, "Service/shop/checkout")
    assert "traffic will go nowhere" in f.title
    assert any("Deployment/shop/checkout pod labels" in e for e in f.evidence)


def test_privileged_and_dangerous_host_path():
    found = {(f.severity.name, f.title) for f in scenario("privileged_added").findings}
    assert ("CRITICAL", "Container 'agent' now runs privileged (full access to the node)") in found
    assert ("CRITICAL", "Pods now mount host path /var/run/docker.sock from the node") in found
    assert ("HIGH", "Pods now use the node's pid namespace (hostPID: true)") in found
    assert ("HIGH", "Container 'agent' now runs as root (UID 0)") in found


def test_cluster_admin_binding():
    report = scenario("cluster_admin_binding")
    assert rules(report) == [("K8S011", "CRITICAL", "ClusterRoleBinding/deployer-admin")]
    assert "subjects: ServiceAccount/ci/deployer" in report.findings[0].evidence


def test_secret_and_env_values_never_appear_in_output():
    report = scenario("secret_value_change")
    assert ("K8S001", "HIGH", "Secret/shop/db-credentials") in rules(report)
    rendered = render_markdown(report) + render_json(report) + render_text(report)
    for value in ("QkFTRS1zZWNyZXQtdmFsdWUtNzc3", "SEVBRC1zZWNyZXQtdmFsdWUtODg4", "base-plaintext-token-9f1c",
                  "head-plaintext-token-2b7e", "base-env-password-4242", "head-env-password-5353"):
        assert value not in rendered
    assert "data.password changed (value not shown)" in rendered


def test_helm_multidoc_and_clean_have_no_findings():
    helm = scenario("helm_multidoc")
    assert helm.findings == [] and helm.action_counts() == {"no-op": 2, "update": 1}
    assert scenario("clean").findings == []


@pytest.mark.parametrize("name", SCENARIOS)
def test_every_finding_is_complete(name):
    for f in scenario(name).findings:
        assert f.category in CATEGORIES
        assert f.title and f.detail and f.remediation and f.evidence
        assert "\n" not in f.title


# ---------------------------------------------------------------- CLI


def _cli(name: str, *extra: str) -> int:
    d = FIXTURES / name
    return main(["kubernetes", "--base", str(d / "base"), "--head", str(d / "head"), "--format", "json", *extra])


def test_cli_json_and_exit_codes(capsys):
    assert _cli("clean", "--fail-on", "high") == 0
    assert json.loads(capsys.readouterr().out)["source"] == "kubernetes"
    assert _cli("selector_change", "--fail-on", "high") == 1
    out = json.loads(capsys.readouterr().out)
    assert out["max_severity"] == "high" and out["findings"][0]["rule_id"] == "K8S001"
    assert _cli("selector_change", "--fail-on", "critical") == 0


def test_cli_ignore_by_address_and_invalid_input(tmp_path, capsys):
    assert _cli("selector_change", "--fail-on", "high", "--ignore", "K8S001:Deployment/shop/*") == 0
    (tmp_path / "bad.yaml").write_text("a: [\n")
    assert main(["k8s", "--base", str(tmp_path), "--head", str(tmp_path)]) == 2
    assert "bad.yaml" in capsys.readouterr().err


# ---------------------------------------------------------------- K8S001 apply failure


def test_pvc_expansion_allowed_but_shrink_and_class_change_rejected():
    pvc = {"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {"name": "d", "namespace": "a"},
           "spec": {"storageClassName": "gp3", "resources": {"requests": {"storage": "10Gi"}}}}
    grow = changed(pvc, lambda p: p["spec"]["resources"]["requests"].update(storage="20Gi"))
    assert analyze([pvc], [grow]).findings == []
    shrink = changed(pvc, lambda p: p["spec"]["resources"]["requests"].update(storage="5120Mi"))
    assert "cannot shrink" in only(analyze([pvc], [shrink]), "K8S001")[0].evidence[0]
    klass = changed(pvc, lambda p: p["spec"].update(storageClassName="io2"))
    assert only(analyze([pvc], [klass]), "K8S001")[0].evidence == ["spec.storageClassName: gp3 -> io2"]


def test_service_cluster_ip_change_only_when_both_set():
    svc = service(clusterIP="10.0.0.10")
    assert only(analyze([svc], [service(clusterIP="10.0.0.20")]), "K8S001")
    assert not only(analyze([service()], [svc]), "K8S001")


def test_job_template_immutable_cronjob_mutable():
    job = {"apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": "m", "namespace": "a"},
           "spec": {"template": {"spec": {"containers": [{"name": "m", "image": "m:1"}]}}}}
    bump = changed(job, lambda j: j["spec"]["template"]["spec"]["containers"][0].update(image="m:2"))
    assert rules(analyze([job], [bump])) == [("K8S001", "HIGH", "Job/a/m")]
    cron = {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "m", "namespace": "a"},
            "spec": {"schedule": "* * * * *", "jobTemplate": {"spec": copy.deepcopy(job["spec"])}}}
    cbump = changed(cron, lambda c: c["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]
                    .update(image="m:2"))
    assert analyze([cron], [cbump]).findings == []


def test_helm_hook_job_is_recreated_not_patched():
    """ingress-nginx 4.15.0 -> 4.15.1: the admission Job is a pre-upgrade hook that Helm deletes and recreates."""
    assert scenario("helm_hook_job").findings == []


def _hook_job(annotations: dict | None, image: str) -> dict:
    meta = {"name": "migrate", "namespace": "a"}
    if annotations is not None:
        meta["annotations"] = annotations
    return {"apiVersion": "batch/v1", "kind": "Job", "metadata": meta,
            "spec": {"template": {"spec": {"containers": [{"name": "m", "image": image}]}}}}


@pytest.mark.parametrize("annotations, flagged", [
    (None, True),                                                       # plain Job: patched, rejected
    ({"helm.sh/hook": "test"}, False),                                  # Helm test hook: never upgraded
    ({"helm.sh/hook": "pre-upgrade"}, False),                           # Helm default: before-hook-creation
    ({"argocd.argoproj.io/hook": "PreSync"}, False),                    # Argo CD default: BeforeHookCreation
    ({"argocd.argoproj.io/hook": "Sync",
      "argocd.argoproj.io/hook-delete-policy": "HookSucceeded,BeforeHookCreation"}, False),
    ({"argocd.argoproj.io/hook": "PreSync",
      "argocd.argoproj.io/hook-delete-policy": "HookSucceeded"}, True),  # named hook kept, then patched
    ({"argocd.argoproj.io/hook": "Skip"}, True),                        # not a hook at all
])
def test_job_template_change_on_hooks(annotations, flagged):
    found = only(analyze([_hook_job(annotations, "m:1")], [_hook_job(annotations, "m:2")]), "K8S001")
    assert bool(found) is flagged


def test_role_binding_role_ref_and_storage_class_parameters():
    rb = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
          "metadata": {"name": "b", "namespace": "a"},
          "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "view"},
          "subjects": [{"kind": "User", "name": "dev"}]}
    assert rules(analyze([rb], [changed(rb, lambda b: b["roleRef"].update(name="edit"))])) == [
        ("K8S001", "HIGH", "RoleBinding/a/b")]
    sc = {"apiVersion": "storage.k8s.io/v1", "kind": "StorageClass", "metadata": {"name": "fast"},
          "provisioner": "ebs.csi.aws.com", "parameters": {"type": "gp3"}, "allowVolumeExpansion": False}
    assert only(analyze([sc], [changed(sc, lambda s: s["parameters"].update(type="io2"))]), "K8S001")
    assert not analyze([sc], [changed(sc, lambda s: s.update(allowVolumeExpansion=True))]).findings


# ---------------------------------------------------------------- K8S002 data loss


def test_crd_deletion_counts_instances():
    crd = {"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
           "metadata": {"name": "backups.example.io"},
           "spec": {"group": "example.io", "names": {"kind": "Backup", "plural": "backups"}}}
    inst = {"apiVersion": "example.io/v1", "kind": "Backup", "metadata": {"name": "nightly", "namespace": "a"}}
    [f] = only(analyze([crd, inst], [inst]), "K8S002")
    assert f.severity == Severity.CRITICAL and "instances in the base manifests: 1" in f.evidence


def test_statefulset_and_pv_deletion_severity_depends_on_retention():
    sts = {"apiVersion": "apps/v1", "kind": "StatefulSet", "metadata": {"name": "db", "namespace": "a"},
           "spec": {"template": {"spec": {"containers": [{"name": "db", "image": "db:1"}]}}}}
    assert only(analyze([sts], []), "K8S002")[0].severity == Severity.HIGH
    purge = changed(sts, lambda s: s["spec"].update(persistentVolumeClaimRetentionPolicy={"whenDeleted": "Delete"}))
    assert only(analyze([purge], []), "K8S002")[0].severity == Severity.CRITICAL
    pv = {"apiVersion": "v1", "kind": "PersistentVolume", "metadata": {"name": "pv1"},
          "spec": {"persistentVolumeReclaimPolicy": "Delete"}}
    assert only(analyze([pv], []), "K8S002")[0].severity == Severity.CRITICAL
    keep = changed(pv, lambda p: p["spec"].update(persistentVolumeReclaimPolicy="Retain"))
    assert only(analyze([keep], []), "K8S002")[0].severity == Severity.HIGH


# ---------------------------------------------------------------- K8S003 downtime


def test_scale_to_zero_and_ingress_deletion():
    d = deployment()
    assert rules(analyze([d], [changed(d, lambda x: x["spec"].update(replicas=0))])) == [
        ("K8S003", "HIGH", "Deployment/shop/web")]
    ing = {"apiVersion": "networking.k8s.io/v1", "kind": "Ingress", "metadata": {"name": "web", "namespace": "shop"}}
    assert rules(analyze([ing], [])) == [("K8S003", "MEDIUM", "Ingress/shop/web")]


def test_target_port_name_no_longer_declared():
    d, s = deployment(), service()
    renamed = changed(d, lambda x: container(x)["ports"][0].update(name="web"))
    [f] = only(analyze([d, s], [renamed, s]), "K8S003")
    assert f.severity == Severity.MEDIUM and "targetPort" in f.title


def test_load_balancer_removed_changes_address():
    lb = service(type="LoadBalancer")
    [f] = only(analyze([lb], [service()]), "K8S003")
    assert f.severity == Severity.MEDIUM and f.evidence == ["spec.type: LoadBalancer -> ClusterIP"]


def test_recreate_strategy_and_max_unavailable():
    d = deployment()
    recreate = changed(d, lambda x: x["spec"].update(strategy={"type": "Recreate"}))
    assert "Recreate" in only(analyze([d], [recreate]), "K8S003")[0].title
    wide = changed(d, lambda x: x["spec"].update(strategy={"rollingUpdate": {"maxUnavailable": "100%"}}))
    assert "every pod" in only(analyze([d], [wide]), "K8S003")[0].title


# ---------------------------------------------------------------- K8S010 workload security


def test_capabilities_only_dangerous_ones_flagged():
    d = deployment()
    caps = changed(d, lambda x: container(x).update(
        securityContext={"capabilities": {"add": ["NET_BIND_SERVICE", "CAP_SYS_ADMIN"]}}))
    [f] = only(analyze([d], [caps]), "K8S010")
    assert f.severity == Severity.HIGH and f.title.endswith("SYS_ADMIN")


def test_plain_host_path_is_high_and_existing_privileged_is_not_reported():
    d = deployment(volumes=[{"name": "cache", "hostPath": {"path": "/data/cache"}}])
    assert only(analyze([deployment()], [d]), "K8S010")[0].severity == Severity.HIGH
    priv = changed(d, lambda x: container(x).update(securityContext={"privileged": True}))
    assert analyze([priv], [changed(priv, lambda x: x["spec"].update(replicas=3))]).findings == []


def test_cronjob_pod_spec_is_inspected():
    cron = {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "c", "namespace": "a"},
            "spec": {"schedule": "@daily", "jobTemplate": {"spec": {"template": {"spec": {
                "initContainers": [{"name": "init", "image": "busybox:1.36", "securityContext": {"privileged": True}}],
                "containers": [{"name": "c", "image": "c:1"}]}}}}}}
    [f] = only(analyze([], [cron]), "K8S010")
    assert f.title.startswith("Init container 'init'")
    assert f.evidence[0].startswith("spec.jobTemplate.spec.template.spec.initContainers[init]")


def test_service_account_token_automount_reenabled():
    d = deployment(automountServiceAccountToken=False)
    on = changed(d, lambda x: x["spec"]["template"]["spec"].pop("automountServiceAccountToken"))
    assert rules(analyze([d], [on])) == [("K8S010", "MEDIUM", "Deployment/shop/web")]


# ---------------------------------------------------------------- K8S011 RBAC


def _role(kind: str, rules_: list) -> dict:
    meta = {"name": "r"} if kind == "ClusterRole" else {"name": "r", "namespace": "a"}
    return {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind, "metadata": meta, "rules": rules_}


def test_rbac_wildcards_and_escalation():
    base = _role("ClusterRole", [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}])
    star = _role("ClusterRole", [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}])
    assert only(analyze([base], [star]), "K8S011")[0].severity == Severity.CRITICAL
    esc = _role("Role", [{"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["roles"], "verbs": ["bind"]},
                         {"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["create"]},
                         {"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]}])
    found = {(f.severity.name, f.title.split(" (")[0]) for f in analyze([], [esc]).findings}
    assert found == {("HIGH", "Role gains privilege-escalation verbs"),
                     ("HIGH", "Role gains access to sensitive subresources"),
                     ("MEDIUM", "Role gains read access to Secrets")}


def test_rbac_only_new_permissions_count():
    star = _role("ClusterRole", [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}])
    more = changed(star, lambda r: r["rules"].append({"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}))
    assert analyze([star], [more]).findings == []


def test_binding_to_anonymous_is_critical():
    rb = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
          "metadata": {"name": "b", "namespace": "a"},
          "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "view"},
          "subjects": [{"kind": "User", "name": "dev"}]}
    opened = changed(rb, lambda b: b["subjects"].append({"kind": "Group", "name": "system:unauthenticated"}))
    [f] = analyze([rb], [opened]).findings
    assert (f.rule_id, f.severity) == ("K8S011", Severity.CRITICAL)
    assert "subjects: Group/system:unauthenticated" in f.evidence


# ---------------------------------------------------------------- K8S012 exposure


def test_service_newly_exposed():
    [f] = analyze([service()], [service(type="NodePort")]).findings
    assert (f.rule_id, f.severity) == ("K8S012", Severity.MEDIUM)


def test_load_balancer_restrictions_removed():
    internal = {"service.beta.kubernetes.io/aws-load-balancer-scheme": "internal"}
    lb = service(type="LoadBalancer", loadBalancerSourceRanges=["10.0.0.0/8"])
    lb["metadata"]["annotations"] = dict(internal)
    opened = changed(lb, lambda s: (s["spec"].pop("loadBalancerSourceRanges"), s["metadata"].pop("annotations")))
    titles = {f.title for f in only(analyze([lb], [opened]), "K8S012")}
    assert titles == {"Load balancer source restriction is removed; it now accepts traffic from anywhere",
                      "Load balancer switches from internal to internet-facing"}


def test_network_policy_deleted():
    np = {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
          "metadata": {"name": "deny-all", "namespace": "a"}, "spec": {"podSelector": {}}}
    assert rules(analyze([np], [])) == [("K8S012", "HIGH", "NetworkPolicy/a/deny-all")]


# ---------------------------------------------------------------- K8S020 reliability


def test_probes_and_requests_removed():
    d = deployment()
    container(d).update(livenessProbe={"tcpSocket": {"port": 8080}},
                        resources={"requests": {"memory": "128Mi", "cpu": "100m"}})
    stripped = changed(d, lambda x: (container(x).pop("livenessProbe"), container(x).pop("resources")))
    found = {(f.severity.name, f.title) for f in analyze([d], [stripped]).findings}
    assert found == {("MEDIUM", "livenessProbe removed from container 'web'"),
                     ("MEDIUM", "memory request removed from container 'web'"),
                     ("LOW", "cpu request removed from container 'web'")}


@pytest.mark.parametrize("image,flagged", [
    ("nginx", True), ("nginx:latest", True), ("registry:5000/team/app", True),
    ("registry:5000/team/app:1.2", False), ("nginx@sha256:" + "a" * 64, False),
])
def test_floating_image_tags(image, flagged):
    d = deployment()
    new = changed(d, lambda x: container(x).update(image=image))
    assert bool(only(analyze([d], [new]), "K8S020")) is flagged


def test_grace_period_zero_and_pdb_deleted():
    d = deployment()
    zero = changed(d, lambda x: x["spec"]["template"]["spec"].update(terminationGracePeriodSeconds=0))
    assert rules(analyze([d], [zero])) == [("K8S020", "LOW", "Deployment/shop/web")]
    pdb = {"apiVersion": "policy/v1", "kind": "PodDisruptionBudget", "metadata": {"name": "web", "namespace": "shop"},
           "spec": {"minAvailable": 1, "selector": {"matchLabels": {"app": "web"}}}}
    assert rules(analyze([pdb], [])) == [("K8S020", "MEDIUM", "PodDisruptionBudget/shop/web")]


# ---------------------------------------------------------------- review regressions: secrets and output safety


SECRETS = ("p4ssw0rd-base", "p4ssw0rd-head", "hunter2-base", "hunter2-head", "AKIAEXAMPLEBASE",
           "AKIAEXAMPLEHEAD", "restkey-base", "restkey-head", "ann-secret-base", "ann-secret-head",
           "cm-dsn-base", "cm-dsn-head", "cmd-token-base", "cmd-token-head", "from-base", "from-head")


def _secret_manifests(side: str) -> list[dict]:
    job = {"apiVersion": "batch/v1", "kind": "Job",
           "metadata": {"name": "migrate", "namespace": "a",
                        "annotations": {"example.com/api-token": f"ann-secret-{side}",
                                        "example.com/notes": f"ann-secret-{side}"}},
           "spec": {"template": {"spec": {"restartPolicy": "Never", "containers": [{
               "name": "m", "image": "m:1",
               "args": [f"--password=hunter2-{side}"],
               "command": ["sh", "-c", f"curl -H 'X: cmd-token-{side}'"],
               "env": [{"name": "DB_URL", "value": f"postgres://u:p4ssw0rd-{side}@h/db"},
                       {"name": "PLAIN", "value": f"from-{side}"}],
               "envFrom": [{"prefix": f"from-{side}", "secretRef": {"name": "s"}}]}]}}}}
    storage = {"apiVersion": "storage.k8s.io/v1", "kind": "StorageClass", "metadata": {"name": "sc"},
               "provisioner": "example.com/csi",
               "parameters": {"accessKey": f"AKIAEXAMPLE{side.upper()}", "restuserkey": f"restkey-{side}"}}
    svc = service(type="LoadBalancer")
    svc["metadata"]["annotations"] = {"service.beta.kubernetes.io/aws-load-balancer-type": f"nlb-{side}",
                                      "example.com/basic-auth": f"ann-secret-{side}",
                                      "example.com/owner": f"ann-secret-{side}"}
    cm = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cfg", "namespace": "a"},
          "immutable": True, "data": {"DATABASE_DSN": f"cm-dsn-{side}", "url": f"cm-dsn-{side}"}}
    return [job, storage, svc, cm]


def test_secrets_planted_everywhere_never_rendered():
    report = analyze(_secret_manifests("base"), _secret_manifests("head"))
    assert {f.rule_id for f in report.findings} >= {"K8S001", "K8S003"}  # the changes are noticed
    job = [f for f in report.findings if f.address == "Job/a/migrate"][0]
    assert "spec.template.spec.containers[m].args: changed" in job.evidence
    rendered = render_markdown(report) + render_json(report) + render_text(report)
    leaked = [s for s in SECRETS if s in rendered]
    assert leaked == []


def test_secret_paths_redact_values_but_plain_paths_do_not():
    from blastradius.kubernetes.paths import describe, hides_values

    for path in ("parameters.accessKey", "parameters.restuserkey", "data.DB_URL", "x.env[A].value", "x.args",
                 "spec.connectionString", "a.apikey", "a.bearerToken", "a.session", "x.command",
                 "s.credentials", "tls.key", "a.authorization", "x.envFrom[0].prefix"):
        assert hides_values(path), path
        assert describe(path, "v1", "v2") == f"{path}: (redacted) -> (redacted)"
    for path in ("spec.replicas", "spec.template.spec.containers[keycloak].image", "spec.securityContext.runAsUser",
                 "spec.storageClassName", "metadata.annotations[service.beta.kubernetes.io/aws-load-balancer-type]"):
        assert not hides_values(path), path
    # booleans and nulls carry no secret and stay readable
    assert describe("spec.automountServiceAccountToken", False, True) == \
        "spec.automountServiceAccountToken: false -> true"


def test_markdown_injection_is_neutralized():
    payload = "x`](https://evil.example) <img src=x>"
    base, head = service(type="LoadBalancer"), service(type="LoadBalancer")
    base["metadata"]["annotations"] = {"service.beta.kubernetes.io/aws-load-balancer-type": "nlb"}
    head["metadata"]["annotations"] = {"service.beta.kubernetes.io/aws-load-balancer-type": payload}
    [f] = only(analyze([base], [head]), "K8S003")
    joined = "\n".join(f.evidence) + f.title + f.address
    assert "evil.example" in joined  # the value is still shown, only defused
    assert "`" not in joined and "<" not in joined
    # names too: a hostile container name cannot open a code span or tag in titles and addresses
    d = deployment()
    bad = changed(d, lambda x: (container(x).update(name="a`<b>", securityContext={"privileged": True}),
                                x["metadata"].update(name="w`<x>")))
    for f in analyze([d], [bad]).findings + analyze([], [bad]).findings:
        assert "`" not in f.title + f.address + "".join(f.evidence)
        assert "<" not in f.title + f.address + "".join(f.evidence)
    for c in analyze([d], [bad]).changes:
        assert "`" not in c.address + "".join(c.reasons)


# ---------------------------------------------------------------- review regressions: identity


def test_missing_namespace_equals_default_namespace():
    plain = deployment()
    del plain["metadata"]["namespace"]
    pvc = {"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {"name": "data"},
           "spec": {"resources": {"requests": {"storage": "1Gi"}}}}
    explicit = [changed(o, lambda x: x["metadata"].update(namespace="default")) for o in (plain, pvc)]
    report = analyze([plain, pvc], explicit)
    assert report.findings == []
    assert {(c.address, c.action) for c in report.changes} == {
        ("Deployment/default/web", "no-op"), ("PersistentVolumeClaim/default/data", "no-op")}
    # a real namespace move is still a delete + create
    moved = changed(pvc, lambda x: x["metadata"].update(namespace="other"))
    assert ("K8S002", "CRITICAL", "PersistentVolumeClaim/default/data") in rules(analyze([pvc], [moved]))
    # cluster-scoped kinds keep no namespace
    ns = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "default"}}
    assert [c.address for c in analyze([ns], [ns]).changes] == ["Namespace/default"]


def test_cross_object_checks_use_normalized_namespace():
    d = deployment()
    del d["metadata"]["namespace"]
    svc = service(ns="default")
    # Service (explicit default) still finds the Deployment (no namespace): no selector finding
    assert analyze([d, svc], [d, svc]).findings == []
    renamed = changed(d, lambda x: x["spec"]["template"]["metadata"].update(labels={"app": "web2"}))
    assert ("K8S003", "HIGH", "Service/default/web") in rules(analyze([d, svc], [renamed, svc]))
    # deleting the default namespace counts objects that never spelled it out
    ns = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "default"}}
    [f] = [f for f in analyze([ns, d], [d]).findings if f.rule_id == "K8S002"]
    assert "1 object(s)" in f.title


# ---------------------------------------------------------------- review regressions: false positives


@pytest.mark.parametrize("annotation,value", [
    ("service.beta.kubernetes.io/aws-load-balancer-internal", "true"),
    ("service.beta.kubernetes.io/aws-load-balancer-scheme", "internal"),
    ("networking.gke.io/load-balancer-type", "Internal"),
    ("service.beta.kubernetes.io/azure-load-balancer-internal", "true"),
])
def test_new_internal_load_balancer_is_low(annotation, value):
    lb = service(type="LoadBalancer")
    lb["metadata"]["annotations"] = {annotation: value}
    [f] = only(analyze([], [lb]), "K8S012")
    assert f.severity == Severity.LOW and "internal" in f.title


def test_new_public_load_balancer_is_still_medium():
    lb = service(type="LoadBalancer")
    lb["metadata"]["annotations"] = {"service.beta.kubernetes.io/aws-load-balancer-scheme": "internet-facing"}
    [f] = only(analyze([], [lb]), "K8S012")
    assert f.severity == Severity.MEDIUM and f.title == "Service is now exposed as LoadBalancer"


def _public_binding(role: str, group: str, role_kind: str = "ClusterRole") -> dict:
    return {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": {"name": "b"},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": role_kind, "name": role},
            "subjects": [{"kind": "Group", "name": group}]}


@pytest.mark.parametrize("role,group,severity", [
    ("view", "system:authenticated", Severity.MEDIUM),
    ("system:discovery", "system:authenticated", Severity.MEDIUM),
    ("system:basic-user", "system:authenticated", Severity.MEDIUM),
    ("system:public-info-viewer", "system:unauthenticated", Severity.MEDIUM),
    ("view", "system:unauthenticated", Severity.CRITICAL),
    ("view", "system:anonymous", Severity.CRITICAL),
    ("edit", "system:authenticated", Severity.CRITICAL),
    ("admin", "system:authenticated", Severity.CRITICAL),
    ("custom-reader", "system:authenticated", Severity.CRITICAL),
])
def test_public_binding_severity_depends_on_role(role, group, severity):
    [f] = only(analyze([], [_public_binding(role, group)]), "K8S011")
    assert f.severity == severity


def test_public_binding_to_namespaced_role_named_view_is_not_trusted():
    [f] = only(analyze([], [_public_binding("view", "system:authenticated", "Role")]), "K8S011")
    assert f.severity == Severity.CRITICAL


def test_renamed_privileged_container_is_not_newly_privileged():
    d = deployment()
    container(d).update(securityContext={"privileged": True, "runAsUser": 0,
                                         "capabilities": {"add": ["NET_ADMIN"]}})
    renamed = changed(d, lambda x: container(x).update(name="web-v2"))
    assert only(analyze([d], [renamed]), "K8S010") == []
    # a rename that also adds new access is still reported
    worse = changed(renamed, lambda x: container(x)["securityContext"]["capabilities"].update(add=["SYS_ADMIN"]))
    [f] = only(analyze([d], [worse]), "K8S010")
    assert "SYS_ADMIN" in f.title
    # without a privileged predecessor the renamed container is reported
    plain = deployment()
    priv = changed(plain, lambda x: container(x).update(name="web-v2", securityContext={"privileged": True}))
    assert [f.severity for f in only(analyze([plain], [priv]), "K8S010")] == [Severity.CRITICAL]


# ---------------------------------------------------------------- review regressions: false negatives


def _rollout(**pod: object) -> dict:
    d = deployment(**pod)
    d.update(apiVersion="argoproj.io/v1alpha1", kind="Rollout")
    return d


def test_argo_rollout_and_custom_pod_templates_are_workloads():
    r = _rollout()
    priv = changed(r, lambda x: (container(x).update(securityContext={"privileged": True}),
                                 x["spec"]["template"]["spec"].update(hostPID=True)))
    found = {(f.rule_id, f.severity.name) for f in analyze([r], [priv]).findings}
    assert found == {("K8S010", "CRITICAL"), ("K8S010", "HIGH")}
    # reliability and Service selection see it as well
    container(r).update(readinessProbe={"tcpSocket": {"port": 8080}})
    noprobe = changed(r, lambda x: container(x).pop("readinessProbe"))
    assert rules(analyze([r], [noprobe])) == [("K8S020", "MEDIUM", "Rollout/shop/web")]
    svc = service()
    relabel = changed(r, lambda x: x["spec"]["template"]["metadata"].update(labels={"app": "x"}))
    assert ("K8S003", "HIGH", "Service/shop/web") in rules(analyze([r, svc], [relabel, svc]))
    # a custom kind without a pod template is not a workload
    other = {"apiVersion": "example.com/v1", "kind": "Widget", "metadata": {"name": "w", "namespace": "a"},
             "spec": {"template": {"privileged": True}}}
    assert analyze([], [other]).findings == []


@pytest.mark.parametrize("old,new,flagged", [
    ("None", None, True), (None, "None", True), ("None", "10.0.0.5", True),
    (None, None, False), ("None", "None", False), (None, "10.0.0.5", False),
])
def test_headless_service_switch_is_immutable(old, new, flagged):
    def svc(ip):
        return service(clusterIP=ip) if ip else service()
    assert bool(only(analyze([svc(old)], [svc(new)]), "K8S001")) is flagged


def _job(**spec: object) -> dict:
    return {"apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": "j", "namespace": "a"},
            "spec": {"template": {"spec": {"containers": [{"name": "m", "image": "m:1"}]}}, **spec}}


def test_job_completions_immutable_unless_indexed_parallelism_mutable():
    assert only(analyze([_job(completions=3)], [_job(completions=5)]), "K8S001")[0].evidence == \
        ["spec.completions: 3 -> 5"]
    assert not only(analyze([_job(parallelism=1)], [_job(parallelism=4)]), "K8S001")
    indexed = {"completionMode": "Indexed"}
    assert not only(analyze([_job(completions=3, **indexed)], [_job(completions=5, **indexed)]), "K8S001")
    assert only(analyze([_job()], [_job(**indexed)]), "K8S001")


def _cluster_role(labels: dict | None = None, rules_: list | None = None, **extra: object) -> dict:
    meta = {"name": "extra", **({"labels": labels} if labels else {})}
    return {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": meta,
            "rules": rules_ if rules_ is not None else [], **extra}


def test_aggregation_label_with_wide_rules_is_high():
    wide = [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "update"]}]
    label = {"rbac.authorization.k8s.io/aggregate-to-view": "true"}
    found = only(analyze([_cluster_role(rules_=wide)], [_cluster_role(label, wide)]), "K8S011")
    assert [(f.severity, f.title) for f in found] == [
        (Severity.HIGH, "ClusterRole now aggregates its rules into other ClusterRoles")]
    # read-only rules on ordinary resources, an unrelated label, or a label already present: nothing new
    narrow = [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}]
    assert not only(analyze([_cluster_role(rules_=narrow)], [_cluster_role(label, narrow)]), "K8S011")
    assert not only(analyze([_cluster_role(rules_=wide)], [_cluster_role({"team": "a"}, wide)]), "K8S011")
    assert not only(analyze([_cluster_role(label, wide)], [_cluster_role(label, wide)]), "K8S011")


def test_aggregation_rule_added_is_high():
    rule = {"clusterRoleSelectors": [{"matchLabels": {"example.com/aggregate-to-ops": "true"}}]}
    [f] = only(analyze([_cluster_role()], [_cluster_role(aggregationRule=rule)]), "K8S011")
    assert f.severity == Severity.HIGH and "aggregates rules from other" in f.title
    assert not only(analyze([_cluster_role(aggregationRule=rule)], [_cluster_role(aggregationRule=rule)]), "K8S011")


def _pdb(**spec: object) -> dict:
    return {"apiVersion": "policy/v1", "kind": "PodDisruptionBudget", "metadata": {"name": "web", "namespace": "a"},
            "spec": {"selector": {"matchLabels": {"app": "web"}}, **spec}}


@pytest.mark.parametrize("old,new,flagged", [
    ({"minAvailable": 2}, {"minAvailable": 0}, True),
    ({"minAvailable": "50%"}, {"minAvailable": "0%"}, True),
    ({"maxUnavailable": 1}, {"maxUnavailable": 3}, True),
    ({"maxUnavailable": "10%"}, {"maxUnavailable": "50%"}, True),
    ({"minAvailable": 2}, {"minAvailable": 1}, False),
    ({"maxUnavailable": 3}, {"maxUnavailable": 1}, False),
    ({"maxUnavailable": 1}, {"maxUnavailable": "50%"}, False),
])
def test_pdb_loosening(old, new, flagged):
    found = only(analyze([_pdb(**old)], [_pdb(**new)]), "K8S020")
    assert bool(found) is flagged
    if flagged:
        assert found[0].severity == Severity.MEDIUM


# ---------------------------------------------------------------- review regressions: robustness


@pytest.mark.parametrize("ranges", [5, "10.0.0.0/8", None, {"a": 1}])
def test_odd_load_balancer_source_ranges_do_not_crash(ranges):
    lb = service(type="LoadBalancer", loadBalancerSourceRanges=ranges)
    analyze([lb], [service(type="LoadBalancer")])


@pytest.mark.parametrize("storage", ["NaN", "sNaN", "Infinity", "-Infinity", "1e999999999Ki", "abc"])
def test_unparseable_pvc_storage_is_reported_not_raised(storage):
    pvc = {"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {"name": "d", "namespace": "a"},
           "spec": {"resources": {"requests": {"storage": "1Gi"}}}}
    odd = changed(pvc, lambda p: p["spec"]["resources"]["requests"].update(storage=storage))
    assert only(analyze([pvc], [odd]), "K8S001")


def test_yaml_alias_bomb_and_recursion_are_rejected(tmp_path):
    lines = ['a: &a ["x","x","x","x","x","x","x","x","x"]']
    for i in range(8):
        prev, cur = chr(97 + i), chr(98 + i)
        lines.append(f"{cur}: &{cur} [" + ",".join([f"*{prev}"] * 9) + "]")
    (tmp_path / "bomb.yaml").write_text("\n".join(lines) + "\n")
    with pytest.raises(ValueError, match="bomb.yaml"):
        load_manifests(str(tmp_path / "bomb.yaml"))
    (tmp_path / "loop.yaml").write_text("kind: List\nitems: &a [*a]\n")
    with pytest.raises(ValueError, match="loop.yaml"):
        load_manifests(str(tmp_path / "loop.yaml"))
    (tmp_path / "bin.yaml").write_bytes(b"\xff\xfe\x00bad")
    with pytest.raises(ValueError, match="bin.yaml"):
        load_manifests(str(tmp_path / "bin.yaml"))
    # ordinary anchors still load
    (tmp_path / "ok.yaml").write_text("apiVersion: v1\nkind: Service\n"
                                      "metadata: {name: s, labels: &l {app: web}}\nspec: {selector: *l}\n")
    assert [d["kind"] for d in load_manifests(str(tmp_path / "ok.yaml"))] == ["Service"]
