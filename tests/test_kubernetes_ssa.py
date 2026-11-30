"""Server-side apply: managedFields (FieldsV1) ownership for --base-live."""

import copy
import json
from pathlib import Path

import pytest
import yaml

from blastradius.cli import main
from blastradius.kubernetes import analyze
from blastradius.kubernetes.live import LAST_APPLIED, predict
from blastradius.kubernetes.managed import canonical, ownership, parse_element, parse_fields_v1

# ---------------------------------------------------------------- FieldsV1 parser


def test_path_elements():
    assert parse_element("f:spec") == ("f", "spec")
    assert parse_element("f:") == ("f", "")
    assert parse_element('k:{"protocol":"TCP","containerPort":8080}') == \
        ("k", canonical({"containerPort": 8080, "protocol": "TCP"}))
    assert parse_element('v:"finalizers.example.com"') == ("v", '"finalizers.example.com"')
    assert parse_element("v:3") == ("v", "3")
    assert parse_element("i:2") == ("i", 2)
    assert parse_element("x:anything") is None  # unknown type letters are ignored


@pytest.mark.parametrize("bad", ["f", "fspec", "i:two", "k:[1]", "k:{bad", "v:{"])
def test_invalid_path_elements(bad):
    with pytest.raises(ValueError):
        parse_element(bad)


def test_leaf_dot_and_children():
    tree = parse_fields_v1({
        "f:metadata": {"f:labels": {".": {}, "f:app": {}}},
        "f:spec": {
            "f:replicas": {},
            "f:template": {"f:spec": {"f:containers": {
                'k:{"name":"web"}': {".": {}, "f:image": {}, "f:name": {},
                                     "f:ports": {'k:{"containerPort":8080,"protocol":"TCP"}': {
                                         ".": {}, "f:containerPort": {}}}},
            }}},
        },
        "f:finalizers": {'v:"example.com/protect"': {}},
        "f:status": None,
        "z:future": {},
    })
    meta = tree.child(("f", "metadata"))
    assert meta is not None and not meta.member                     # only children listed: not a member
    labels = meta.child(("f", "labels"))
    assert labels.member and labels.child(("f", "app")).member      # "." marks the map itself
    assert tree.child(("f", "spec")).child(("f", "replicas")).member  # {} is a leaf member
    containers = tree.child(("f", "spec")).child(("f", "template")).child(("f", "spec")).child(("f", "containers"))
    web = containers.child(("k", canonical({"name": "web"})))
    assert web.member and web.child(("f", "image")).member
    assert containers.keys() == [{"name": "web"}]
    port = web.child(("f", "ports")).child(("k", canonical({"containerPort": 8080, "protocol": "TCP"})))
    assert port.member and port.child(("f", "containerPort")).member
    assert tree.child(("f", "finalizers")).child(("v", '"example.com/protect"')).member
    assert tree.child(("f", "status")).member                       # null is the same as {}
    assert set(tree.children) == {("f", "metadata"), ("f", "spec"), ("f", "finalizers"), ("f", "status")}


def test_json_text_and_index_elements():
    tree = parse_fields_v1('{"f:args":{"i:0":{},"i:1":{}}}')
    assert tree.child(("f", "args")).kinds() == {"i"}
    assert tree.child(("f", "args")).child(("i", 1)).member


def _doc(*entries):
    return {"metadata": {"managedFields": [
        {"manager": m, "operation": op, "apiVersion": "apps/v1", "fieldsType": "FieldsV1", "fieldsV1": f}
        for m, op, f in entries]}}


def test_known_apply_manager_is_ours():
    doc = _doc(("kustomize-controller", "Apply", {"f:spec": {"f:paused": {}}}),
               ("kube-controller-manager", "Update", {"f:spec": {"f:replicas": {}}}))
    o = ownership(doc)
    assert o.manager == "kustomize-controller" and o.apply_managers == ["kustomize-controller"]
    assert o.ours.child(("f", "spec")).child(("f", "paused")).member
    assert o.ours.child(("f", "spec")).child(("f", "replicas")) is None
    assert o.others.child(("f", "spec")).child(("f", "replicas")).member


def test_several_known_apply_managers_are_ambiguous():
    doc = _doc(("argocd-controller", "Apply", {"f:spec": {}}), ("kubectl", "Apply", {"f:spec": {}}))
    o = ownership(doc)
    assert o.manager is None and o.ours is None
    assert o.apply_managers == ["argocd-controller", "kubectl"]
    assert ownership(doc, "kubectl").manager == "kubectl"


def test_unknown_apply_manager_needs_the_flag():
    doc = _doc(("my-deployer", "Apply", {"f:spec": {}}))
    assert ownership(doc).manager is None
    assert ownership(doc, "my-deployer").manager == "my-deployer"
    assert ownership(doc, "someone-else").manager is None


def test_update_entry_of_our_manager_belongs_to_others():
    doc = _doc(("kubectl", "Apply", {"f:data": {"f:a": {}}}), ("kubectl", "Update", {"f:data": {"f:b": {}}}))
    o = ownership(doc)
    assert set(o.ours.child(("f", "data")).children) == {("f", "a")}
    assert set(o.others.child(("f", "data")).children) == {("f", "b")}


# ---------------------------------------------------------------- prediction with managedFields

LIVE = Path(__file__).parent / "fixtures" / "kubernetes-live"


def docs(name: str) -> list[dict]:
    return [d for d in yaml.safe_load_all((LIVE / name).read_text()) if d]


def by_kind(items: list[dict], kind: str) -> dict:
    return next(d for d in items if d["kind"] == kind)


def run(live: list[dict], head: list[dict], field_manager: str | None = None):
    base, predicted, notes = predict(live, head, field_manager)
    report = analyze(base, predicted)
    report.notes += notes
    return report


def rules(report) -> list[tuple[str, str]]:
    return sorted((f.rule_id, f.address) for f in report.findings)


def web(predicted: list[dict]) -> dict:
    return by_kind(predicted, "Deployment")["spec"]["template"]["spec"]["containers"][0]


def test_ssa_export_has_no_spurious_changes_or_findings():
    report = run(docs("ssa-live.yaml"), docs("ssa-head.yaml"))
    assert rules(report) == [] and report.notes == []
    actions = {c.address: (c.action, c.reasons) for c in report.changes}
    assert actions["Service/shop/web"] == ("no-op", [])          # protocol: TCP filled in for the k: key
    assert actions["PersistentVolumeClaim/shop/uploads"] == ("no-op", [])
    assert actions["Deployment/shop/web"] == ("update", ["spec.template"])


def test_field_only_we_owned_is_removed():
    _, predicted, _ = predict(docs("ssa-live.yaml"), docs("ssa-head.yaml"))
    assert "LEGACY_MODE" not in [e["name"] for e in web(predicted)["env"]]
    assert web(predicted)["args"] == ["--listen=:8080"]          # atomic list: the manifest replaces it
    assert web(predicted)["image"] == "ghcr.io/acme/web:1.5.0"
    assert web(predicted)["terminationMessagePath"] == "/dev/termination-log"  # never owned: kept


def test_field_co_owned_by_another_manager_is_kept():
    _, predicted, _ = predict(docs("ssa-live.yaml"), docs("ssa-head.yaml"))
    assert {"name": "FEATURE_X", "value": "on"} in web(predicted)["env"]  # kubectl-edit owns it too


def test_replicas_owned_by_the_hpa_are_kept():
    report = run(docs("ssa-live.yaml"), docs("ssa-head.yaml"))
    _, predicted, _ = predict(docs("ssa-live.yaml"), docs("ssa-head.yaml"))
    assert by_kind(predicted, "Deployment")["spec"]["replicas"] == 5
    assert "spec.replicas" not in next(c for c in report.changes if c.type == "Deployment").reasons


def test_manifest_value_wins_over_another_managers_field():
    head = docs("ssa-head.yaml")
    by_kind(head, "Deployment")["spec"]["replicas"] = 2
    _, predicted, _ = predict(docs("ssa-live.yaml"), head)
    assert by_kind(predicted, "Deployment")["spec"]["replicas"] == 2


def test_label_we_owned_is_removed_but_controller_annotation_stays():
    head = docs("ssa-head.yaml")
    del by_kind(head, "Deployment")["metadata"]["labels"]["kustomize.toolkit.fluxcd.io/namespace"]
    _, predicted, _ = predict(docs("ssa-live.yaml"), head)
    meta = by_kind(predicted, "Deployment")["metadata"]
    assert "kustomize.toolkit.fluxcd.io/namespace" not in meta["labels"]
    assert meta["annotations"] == {"deployment.kubernetes.io/revision": "9"}


def test_dropped_volume_and_whole_container_are_removed():
    head = docs("ssa-head.yaml")
    del by_kind(head, "Deployment")["spec"]["template"]["spec"]["volumes"]
    _, predicted, _ = predict(docs("ssa-live.yaml"), head)
    assert "volumes" not in by_kind(predicted, "Deployment")["spec"]["template"]["spec"]


def test_item_only_another_manager_owns_stays():
    live = docs("ssa-live.yaml")
    dep = by_kind(live, "Deployment")
    dep["spec"]["template"]["spec"]["containers"].append({"name": "istio-proxy", "image": "istio/proxyv2:1.24"})
    dep["metadata"]["managedFields"].append({
        "manager": "pilot-agent", "operation": "Update", "fieldsType": "FieldsV1",
        "fieldsV1": {"f:spec": {"f:template": {"f:spec": {"f:containers": {
            'k:{"name":"istio-proxy"}': {".": {}, "f:image": {}, "f:name": {}}}}}}}})
    _, predicted, _ = predict(live, docs("ssa-head.yaml"))
    names = [c["name"] for c in by_kind(predicted, "Deployment")["spec"]["template"]["spec"]["containers"]]
    assert names == ["web", "istio-proxy"]


def test_set_items_follow_value_ownership():
    live = docs("ssa-live.yaml")
    pvc = by_kind(live, "PersistentVolumeClaim")
    pvc["metadata"]["finalizers"] = ["kubernetes.io/pvc-protection", "example.com/backup"]
    pvc["metadata"]["managedFields"][0]["fieldsV1"]["f:metadata"] = {"f:finalizers": {'v:"example.com/backup"': {}}}
    pvc["metadata"]["managedFields"][1]["fieldsV1"]["f:metadata"]["f:finalizers"] = {
        ".": {}, 'v:"kubernetes.io/pvc-protection"': {}}
    _, predicted, _ = predict(live, docs("ssa-head.yaml"))
    assert by_kind(predicted, "PersistentVolumeClaim")["metadata"]["finalizers"] == ["kubernetes.io/pvc-protection"]


def test_ambiguous_managers_are_noted_and_nothing_is_pruned():
    live = docs("ssa-live.yaml")
    dep = by_kind(live, "Deployment")
    argo = copy.deepcopy(dep["metadata"]["managedFields"][0])
    argo["manager"] = "argocd-controller"
    dep["metadata"]["managedFields"].append(argo)
    report = run(live, docs("ssa-head.yaml"))
    _, predicted, _ = predict(live, docs("ssa-head.yaml"))
    assert "LEGACY_MODE" in [e["name"] for e in web(predicted)["env"]]
    assert report.notes == [
        "Server-side apply manager is ambiguous (Apply by argocd-controller, kustomize-controller), so fields "
        "dropped from the manifests were not pruned; pass --field-manager to choose: Deployment/shop/web"]
    _, chosen, notes = predict(live, docs("ssa-head.yaml"), "argocd-controller")
    # chosen: no ambiguity note, but kustomize-controller still owns LEGACY_MODE, so it stays
    assert "LEGACY_MODE" in [e["name"] for e in web(chosen)["env"]]
    assert not any("ambiguous" in n for n in notes)
    assert "Deployment/shop/web" not in notes[0]  # only the Service and PVC lack an argocd-controller entry


def test_unknown_field_manager_is_noted_and_nothing_is_pruned():
    _, predicted, notes = predict(docs("ssa-live.yaml"), docs("ssa-head.yaml"), "argocd-controller")
    assert "LEGACY_MODE" in [e["name"] for e in web(predicted)["env"]]
    assert notes == ["No server-side apply entry by field manager 'argocd-controller', so fields dropped from "
                     "the manifests were not pruned: Deployment/shop/web, Service/shop/web, "
                     "PersistentVolumeClaim/shop/uploads"]


def test_selector_change_is_still_rejected():
    head = docs("ssa-head.yaml")
    dep = by_kind(head, "Deployment")
    dep["spec"]["selector"]["matchLabels"]["tier"] = "frontend"
    dep["spec"]["template"]["metadata"]["labels"]["tier"] = "frontend"
    assert ("K8S001", "Deployment/shop/web") in rules(run(docs("ssa-live.yaml"), head))


def test_pvc_dropped_from_manifests_is_data_loss():
    head = [d for d in docs("ssa-head.yaml") if d["kind"] != "PersistentVolumeClaim"]
    assert ("K8S002", "PersistentVolumeClaim/shop/uploads") in rules(run(docs("ssa-live.yaml"), head))


def test_last_applied_wins_without_the_flag():
    live = docs("ssa-live.yaml")
    dep = by_kind(live, "Deployment")
    # client-side apply recorded only LOG_LEVEL and LEGACY_MODE; FEATURE_X was never applied that way
    applied = copy.deepcopy(docs("ssa-head.yaml")[0])
    applied["spec"]["template"]["spec"]["containers"][0]["env"] = [
        {"name": "LOG_LEVEL", "value": "info"}, {"name": "LEGACY_MODE", "value": "1"}]
    dep["metadata"]["annotations"][LAST_APPLIED] = json.dumps(applied)
    _, predicted, _ = predict(live, docs("ssa-head.yaml"))
    assert [e["name"] for e in web(predicted)["env"]] == ["LOG_LEVEL"]  # client-side: named list follows head
    _, ssa, _ = predict(live, docs("ssa-head.yaml"), "kustomize-controller")
    assert [e["name"] for e in web(ssa)["env"]] == ["LOG_LEVEL", "FEATURE_X"]


def test_field_manager_without_managed_fields_is_noted():
    _, _, notes = predict(docs("live.yaml"), docs("head.yaml"), "kubectl")
    assert notes[-1].startswith("--field-manager was given but the live export has no managedFields")
    assert "Deployment/shop/web" in notes[-1]


def test_inputs_are_not_mutated():
    live, head = docs("ssa-live.yaml"), docs("ssa-head.yaml")
    before = copy.deepcopy((live, head))
    predict(live, head)
    assert (live, head) == before


def test_cli_field_manager_flag(tmp_path, capsys):
    args = ["kubernetes", "--base-live", "--base", str(LIVE / "ssa-live.yaml"), "--head", str(LIVE / "ssa-head.yaml"),
            "--no-config", "--format", "json", "--fail-on", "high"]
    assert main([*args, "--field-manager", "kustomize-controller"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["findings"] == [] and "notes" not in out
    assert main([*args, "--field-manager", "argocd-controller"]) == 0
    assert "No server-side apply entry" in json.loads(capsys.readouterr().out)["notes"][0]


def test_cli_field_manager_needs_base_live(capsys):
    code = main(["kubernetes", "--base", str(LIVE / "ssa-live.yaml"), "--head", str(LIVE / "ssa-head.yaml"),
                 "--no-config", "--field-manager", "kubectl"])
    assert code == 2 and "--field-manager needs --base-live" in capsys.readouterr().err
