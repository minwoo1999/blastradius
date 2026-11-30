"""Server-side apply: managedFields (FieldsV1) ownership for --base-live."""

import pytest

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
