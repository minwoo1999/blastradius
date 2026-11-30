"""Tests for the stateful custom resource catalog (K8S002 deletes, K8S001 operator-rejected changes)."""

from __future__ import annotations

import copy
from pathlib import Path

from blastradius.kubernetes import analyze, load_manifests
from blastradius.kubernetes.catalog import CATALOG
from blastradius.model import Severity

FIXTURES = Path(__file__).parent / "fixtures" / "kubernetes"


def cr(api_version: str, kind: str, name: str = "db", ns: str = "a", **fields: object) -> dict:
    metadata = {"name": name, "namespace": ns}
    metadata.update(fields.pop("metadata", {}))  # type: ignore[arg-type]
    return {"apiVersion": api_version, "kind": kind, "metadata": metadata, **fields}


def deleted(obj: dict, *others: dict):
    """The K8S002 findings when ``obj`` disappears and ``others`` stay."""
    report = analyze([obj, *others], list(others))
    return [f for f in report.findings if f.rule_id == "K8S002" and f.address.endswith(f"/{obj['metadata']['name']}")]


def only_one(findings: list):
    assert len(findings) == 1, findings
    return findings[0]


def with_spec(obj: dict, **changes: object) -> dict:
    new = copy.deepcopy(obj)
    new.setdefault("spec", {}).update(changes)
    return new


# ---------------------------------------------------------------- CloudNativePG


def test_cnpg_cluster_deletion_is_critical_and_shows_sizes():
    obj = cr("postgresql.cnpg.io/v1", "Cluster", spec={"instances": 3, "storage": {"size": "100Gi"}})
    f = only_one(deleted(obj))
    assert f.severity == Severity.CRITICAL and "garbage-collected" in f.title
    assert "spec.instances: 3" in f.evidence and "spec.storage.size: 100Gi" in f.evidence


def test_cnpg_fixture_namespace_scenario_lists_the_cluster():
    report = analyze(load_manifests(str(FIXTURES / "cnpg_cluster_deleted" / "base")),
                     load_manifests(str(FIXTURES / "cnpg_cluster_deleted" / "head")))
    [f] = [f for f in report.findings if f.rule_id == "K8S002"]
    assert (f.address, f.severity) == ("Cluster/shop/orders-db", Severity.CRITICAL)
    assert "spec.backup.barmanObjectStore.destinationPath: s3://example-backups/orders-db" in f.evidence


def test_cnpg_storage_shrink_walstorage_and_tablespace_removal_are_rejected():
    base = cr("postgresql.cnpg.io/v1", "Cluster", spec={
        "storage": {"size": "100Gi"}, "walStorage": {"size": "20Gi"},
        "tablespaces": [{"name": "fast", "storage": {"size": "10Gi"}}, {"name": "old", "storage": {"size": "5Gi"}}]})
    grow = with_spec(base, storage={"size": "200Gi"})
    assert analyze([base], [grow]).findings == []
    head = with_spec(base, storage={"size": "50Gi"}, tablespaces=[{"name": "fast", "storage": {"size": "5Gi"}}])
    del head["spec"]["walStorage"]
    [f] = analyze([base], [head]).findings
    assert (f.rule_id, f.severity) == ("K8S001", Severity.HIGH)
    assert f.evidence == [
        "spec.storage.size: 100Gi -> 50Gi (storage cannot shrink)",
        "spec.walStorage removed (cannot be disabled once configured)",
        "spec.tablespaces[fast].storage.size: 10Gi -> 5Gi (storage cannot shrink)",
        "spec.tablespaces[old] removed (no tablespace can be deleted once created)",
    ]


def test_same_kind_in_another_group_is_not_cnpg():
    capi = cr("cluster.x-k8s.io/v1beta1", "Cluster", spec={"storage": {"size": "100Gi"}})
    assert analyze([capi], []).findings == []
    shrunk = with_spec(capi, storage={"size": "10Gi"})
    assert analyze([capi], [shrunk]).findings == []


def test_namespace_deletion_lists_the_stateful_custom_resources_inside():
    ns = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "a"}}
    db = cr("postgresql.cnpg.io/v1", "Cluster", spec={"instances": 1})
    cm = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cfg", "namespace": "a"}}
    report = analyze([ns, db, cm], [])
    [f] = [f for f in report.findings if f.address == "Namespace/a"]
    assert "stateful custom resources in the namespace: 1" in f.evidence and "Cluster/a/db" in f.evidence
    plain = analyze([ns, cm], [])
    assert not any("stateful" in e for f in plain.findings for e in f.evidence)


# ---------------------------------------------------------------- not in the catalog


def test_custom_resource_outside_the_catalog_has_no_finding():
    obj = cr("example.io/v1", "Widget", spec={"storage": {"size": "10Gi"}})
    assert analyze([obj], []).findings == []
    # a catalog kind under a different API group is not matched either
    assert analyze([cr("example.io/v1", "KafkaTopic")], []).findings == []


def test_catalog_entries_have_a_group_kind_and_remediation():
    for (group, kind), entry in CATALOG.items():
        assert "." in group and kind and entry.noun and entry.remediation
