"""--base-live: live cluster export as the base side (Argo CD, Flux, kubectl get)."""

import copy
import json
from pathlib import Path

import yaml

from blastradius.cli import main
from blastradius.kubernetes import analyze
from blastradius.kubernetes.live import predict

LIVE = Path(__file__).parent / "fixtures" / "kubernetes-live"


def docs(name: str) -> list[dict]:
    return [d for d in yaml.safe_load_all((LIVE / name).read_text()) if d]


def run(live: list[dict], head: list[dict]):
    base, predicted, notes = predict(live, head)
    report = analyze(base, predicted)
    report.notes += notes
    return report


def by_kind(items: list[dict], kind: str) -> dict:
    return next(d for d in items if d["kind"] == kind)


def rules(report) -> list[tuple[str, str]]:
    return sorted((f.rule_id, f.address) for f in report.findings)


def test_server_defaults_are_not_changes():
    report = run(docs("live.yaml"), docs("head.yaml"))
    assert rules(report) == []
    actions = {c.address: (c.action, c.reasons) for c in report.changes}
    assert actions["Service/shop/web"] == ("no-op", [])
    assert actions["PersistentVolumeClaim/shop/uploads"] == ("no-op", [])
    assert actions["Deployment/shop/web"] == ("update", ["spec.template"])


def test_without_the_flag_defaults_look_like_immutable_changes():
    report = analyze(docs("live.yaml"), docs("head.yaml"))
    assert ("K8S001", "PersistentVolumeClaim/shop/uploads") in rules(report)


def test_field_dropped_from_manifest_is_removed_like_kubectl_apply():
    _, predicted, _ = predict(docs("live.yaml"), docs("head.yaml"))
    container = by_kind(predicted, "Deployment")["spec"]["template"]["spec"]["containers"][0]
    assert [e["name"] for e in container["env"]] == ["LOG_LEVEL"]            # LEGACY_MODE dropped
    assert container["image"] == "ghcr.io/acme/web:1.5.0"
    assert container["terminationMessagePath"] == "/dev/termination-log"     # default kept
    assert container["ports"] == [{"containerPort": 8080, "protocol": "TCP"}]  # merged by position


def test_annotations_added_by_controllers_survive_an_empty_applied_map():
    _, predicted, _ = predict(docs("live.yaml"), docs("head.yaml"))
    annotations = by_kind(predicted, "Deployment")["metadata"]["annotations"]
    assert annotations["deployment.kubernetes.io/revision"] == "7"


def test_applied_field_removed_from_manifest_is_a_change():
    head = docs("head.yaml")
    del by_kind(head, "Deployment")["spec"]["replicas"]
    _, predicted, _ = predict(docs("live.yaml"), head)
    assert "replicas" not in by_kind(predicted, "Deployment")["spec"]


def test_selector_change_is_still_rejected():
    head = docs("head.yaml")
    dep = by_kind(head, "Deployment")
    dep["spec"]["selector"]["matchLabels"]["tier"] = "frontend"
    dep["spec"]["template"]["metadata"]["labels"]["tier"] = "frontend"
    assert ("K8S001", "Deployment/shop/web") in rules(run(docs("live.yaml"), head))


def test_explicit_cluster_ip_change_is_still_rejected():
    head = docs("head.yaml")
    by_kind(head, "Service")["spec"]["clusterIP"] = "10.96.0.99"
    assert ("K8S001", "Service/shop/web") in rules(run(docs("live.yaml"), head))


def test_object_missing_from_manifests_is_pruned_data_loss():
    head = [d for d in docs("head.yaml") if d["kind"] != "PersistentVolumeClaim"]
    report = run(docs("live.yaml"), head)
    assert ("K8S002", "PersistentVolumeClaim/shop/uploads") in rules(report)


def test_masked_secret_is_not_compared_and_noted():
    report = run(docs("live.yaml"), docs("head.yaml"))
    assert [c.action for c in report.changes if c.type == "Secret"] == ["no-op"]
    assert report.notes == ["Secret values are masked in the live export and were not compared: Secret/shop/web-env"]


def test_unmasked_secret_values_are_compared():
    live = docs("live.yaml")
    by_kind(live, "Secret")["data"]["API_TOKEN"] = "b2xk"
    report = run(live, docs("head.yaml"))
    assert [c.action for c in report.changes if c.type == "Secret"] == ["update"]
    assert report.notes == []


def test_inputs_are_not_mutated():
    live, head = docs("live.yaml"), docs("head.yaml")
    before = copy.deepcopy((live, head))
    predict(live, head)
    assert (live, head) == before


def test_kubectl_list_export_and_cli_flag(tmp_path, capsys):
    items = docs("live.yaml")
    (tmp_path / "live.yaml").write_text(yaml.safe_dump({"apiVersion": "v1", "kind": "List", "items": items}))
    code = main(["kubernetes", "--base-live", "--base", str(tmp_path / "live.yaml"),
                 "--head", str(LIVE / "head.yaml"), "--no-config", "--format", "json", "--fail-on", "high"])
    out = json.loads(capsys.readouterr().out)
    assert code == 0 and out["findings"] == [] and len(out["notes"]) == 1
