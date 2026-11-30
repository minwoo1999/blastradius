"""Catalog of stateful custom resources. Extend ``CATALOG`` to teach the rules about more operators.

Operators keep data in volumes they create for a custom resource. What happens to those volumes when
the resource is deleted is operator specific, so every entry carries an ``assess`` function that reads
the deleted object (and its siblings) and returns the severity, with the spec field that decides it.

    K8S002  deleting the resource (see ``Assessment``)
    K8S001  in-place changes the operator's admission webhook rejects (see ``Rejection``)

Each entry was checked against the operator's own docs or source; the URL is given next to it.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass

from ..model import Severity
from .objects import ObjectKey
from .paths import ABSENT, describe, get, parse_quantity, short

Finder = Callable[[dict, dict], list[str]]


@dataclass(frozen=True)
class Assessment:
    severity: Severity
    outcome: str          # tail of the finding title: what happens to the data
    detail: str
    evidence: list[str]


@dataclass(frozen=True)
class Rejection:
    what: str             # "storage size or WAL storage", used in the finding title
    find: Finder          # (base, head) -> evidence lines; empty = nothing rejected
    remediation: str


Assess = Callable[[ObjectKey, dict, Mapping[ObjectKey, dict]], Assessment]


@dataclass(frozen=True)
class StatefulCR:
    noun: str
    assess: Assess
    remediation: str
    rejection: Rejection | None = None


def _facts(obj: dict, *paths: str) -> list[str]:
    """``path: value`` lines for the paths that are set."""
    out = []
    for path in paths:
        value = get(obj, path, ABSENT)
        if value is not ABSENT:
            out.append(f"{path}: {short(value, path)}")
    return out


def _evidence(key: ObjectKey, lines: list[str]) -> list[str]:
    return lines or [f"deleted: {key.address}"]


def _finalizers(obj: dict) -> list[str]:
    value = get(obj, "metadata.finalizers")
    return [f for f in value if isinstance(f, str)] if isinstance(value, list) else []


# ----------------------------------------------------------------------------------------------
# Volumes are removed together with the resource
# ----------------------------------------------------------------------------------------------

# CloudNativePG. Instance PVCs carry ownerReferences set by the operator (the `kubectl cnpg destroy
# --keep-pvc` flag works by removing them), so deleting the Cluster lets garbage collection remove them.
#   https://github.com/cloudnative-pg/cloudnative-pg/blob/main/docs/src/kubectl-plugin.md (Destroy)
#   https://github.com/cloudnative-pg/cloudnative-pg/blob/main/internal/controller/cluster_restore.go
# The admission webhook rejects shrinking storage, removing walStorage or tablespaces:
#   https://github.com/cloudnative-pg/cloudnative-pg/blob/main/internal/webhook/v1/cluster_webhook.go
def _cnpg(key: ObjectKey, obj: dict, base: Mapping[ObjectKey, dict]) -> Assessment:
    return Assessment(
        Severity.CRITICAL, "its volumes are garbage-collected with it",
        "CloudNativePG sets owner references on the instance PersistentVolumeClaims, so deleting the Cluster "
        "lets Kubernetes remove them and, with the usual reclaimPolicy Delete, the disks. Only data already "
        "archived to the backup object store survives.",
        _evidence(key, _facts(obj, "spec.instances", "spec.storage.size", "spec.storage.storageClass",
                              "spec.walStorage.size", "spec.backup.barmanObjectStore.destinationPath")))


def _cnpg_rejected(base: dict, head: dict) -> list[str]:
    out = []
    for path in ("spec.storage.size", "spec.walStorage.size"):
        old, new = get(base, path), get(head, path)
        qo, qn = parse_quantity(old), parse_quantity(new)
        if qo is not None and qn is not None and qn < qo:
            out.append(describe(path, old, new) + " (storage cannot shrink)")
    if get(base, "spec.walStorage") and not get(head, "spec.walStorage"):
        out.append("spec.walStorage removed (cannot be disabled once configured)")
    old_ts = {t.get("name"): t for t in get(base, "spec.tablespaces") or [] if isinstance(t, dict)}
    new_ts = {t.get("name"): t for t in get(head, "spec.tablespaces") or [] if isinstance(t, dict)}
    for name, tablespace in sorted(old_ts.items(), key=lambda i: str(i[0])):
        if name not in new_ts:
            out.append(f"spec.tablespaces[{name}] removed (no tablespace can be deleted once created)")
            continue
        old, new = get(tablespace, "storage.size"), get(new_ts[name], "storage.size")
        qo, qn = parse_quantity(old), parse_quantity(new)
        if qo is not None and qn is not None and qn < qo:
            out.append(describe(f"spec.tablespaces[{name}].storage.size", old, new) + " (storage cannot shrink)")
    return out


# Zalando postgres-operator. The operator deletes the PVCs together with the postgresql resource
# (operator option enable_persistent_volume_claim_deletion, default true); no manifest field changes that.
#   https://github.com/zalando/postgres-operator/blob/master/docs/reference/operator_parameters.md
#   https://github.com/zalando/postgres-operator/blob/master/docs/quickstart.md (Delete a Postgres cluster)
def _zalando(key: ObjectKey, obj: dict, base: Mapping[ObjectKey, dict]) -> Assessment:
    return Assessment(
        Severity.CRITICAL, "its volumes are deleted with it",
        "By default the operator deletes the PersistentVolumeClaims when the postgresql resource is removed "
        "(enable_persistent_volume_claim_deletion: true), whatever the StatefulSet retention policy says. "
        "That operator setting is not visible in this manifest; backups in the object store remain.",
        _evidence(key, _facts(obj, "spec.numberOfInstances", "spec.volume.size", "spec.volume.storageClass")))


# CrunchyData PGO. Data, WAL, tablespace and pgBackRest repo volumes get a controller reference to the
# PostgresCluster (setControllerReference in postgres.go and pgbackrest.go), so they are garbage-collected.
#   https://github.com/CrunchyData/postgres-operator/blob/main/internal/controller/postgrescluster/postgres.go
def _pgo(key: ObjectKey, obj: dict, base: Mapping[ObjectKey, dict]) -> Assessment:
    repos = get(obj, "spec.backups.pgbackrest.repos") or []
    remote = sorted({kind for r in repos if isinstance(r, dict) for kind in ("s3", "gcs", "azure") if kind in r})
    evidence = _facts(obj, "spec.postgresVersion")
    evidence.append("off-cluster pgBackRest repository: " + (", ".join(remote) if remote
                                                             else "none (volume repository only)"))
    return Assessment(
        Severity.CRITICAL, "its volumes are garbage-collected with it",
        "The data, WAL and pgBackRest repository volumes are owned by the PostgresCluster, so deleting it removes "
        "them. A backup repository in S3, GCS or Azure survives and can be used to restore into a new cluster."
        if remote else
        "The data, WAL and pgBackRest repository volumes are owned by the PostgresCluster, so deleting it removes "
        "them, including the backups kept on the cluster's own repository volume.",
        evidence)


# Elasticsearch on ECK. spec.volumeClaimDeletePolicy defaults to DeleteOnScaledownAndClusterDeletion.
#   https://github.com/elastic/cloud-on-k8s/blob/main/docs/reference/api-reference/main.md (VolumeClaimDeletePolicy)
def _eck(key: ObjectKey, obj: dict, base: Mapping[ObjectKey, dict]) -> Assessment:
    policy = get(obj, "spec.volumeClaimDeletePolicy") or "DeleteOnScaledownAndClusterDeletion"
    keeps = policy == "DeleteOnScaledownOnly"
    node_sets = [n.get("name") for n in get(obj, "spec.nodeSets") or [] if isinstance(n, dict)]
    return Assessment(
        Severity.HIGH if keeps else Severity.CRITICAL,
        "its volumes are left behind" if keeps else "its volumes are deleted with it",
        "volumeClaimDeletePolicy is DeleteOnScaledownOnly: the PersistentVolumeClaims outlive the cluster, but "
        "nothing uses them until a cluster with the same node set names is created." if keeps else
        "volumeClaimDeletePolicy defaults to DeleteOnScaledownAndClusterDeletion, so ECK deletes the "
        "PersistentVolumeClaims of every node set together with the cluster.",
        [f"spec.volumeClaimDeletePolicy: {policy}" + ("" if get(obj, "spec.volumeClaimDeletePolicy")
                                                       else " (default)")]
        + ([f"spec.nodeSets: {', '.join(str(n) for n in node_sets)}"] if node_sets else []))


# RabbitMQ Cluster Operator. The StatefulSet is built with persistentVolumeClaimRetentionPolicy
# whenDeleted: Delete; spec.override.statefulSet can replace it.
#   https://github.com/rabbitmq/cluster-operator/blob/main/internal/resource/statefulset.go
def _rabbitmq(key: ObjectKey, obj: dict, base: Mapping[ObjectKey, dict]) -> Assessment:
    path = "spec.override.statefulSet.spec.persistentVolumeClaimRetentionPolicy.whenDeleted"
    when_deleted = get(obj, path)
    keeps = when_deleted == "Retain"
    return Assessment(
        Severity.HIGH if keeps else Severity.CRITICAL,
        "its volumes are left behind" if keeps else "its volumes are deleted with it",
        "The override sets whenDeleted: Retain, so the PersistentVolumeClaims stay after the cluster is gone. "
        "Queues and messages on them are not served until a cluster with the same name reuses the claims."
        if keeps else
        "The operator creates the StatefulSet with persistentVolumeClaimRetentionPolicy whenDeleted: Delete, so "
        "deleting the RabbitmqCluster deletes the PersistentVolumeClaims with every queue and message on them.",
        _evidence(key, _facts(obj, "spec.replicas", "spec.persistence.storage", "spec.persistence.storageClassName")
                  + [f"{path}: {when_deleted or '(unset, operator default Delete)'}"]))


# ----------------------------------------------------------------------------------------------
# Volumes are kept unless a field or finalizer says otherwise
# ----------------------------------------------------------------------------------------------

# Strimzi. Kafka cluster PVCs are retained unless the storage sets deleteClaim: true; since the KRaft
# node pools the storage lives on KafkaNodePool (spec.storage, volumes under JBOD), older Kafka resources
# carry spec.kafka.storage. A KafkaTopic is removed from the Kafka cluster with its messages.
#   https://github.com/strimzi/strimzi-kafka-operator/blob/main/documentation/assemblies/deploying/assembly-deploy-intro-operators.adoc
#   https://github.com/strimzi/strimzi-kafka-operator/blob/main/documentation/modules/operators/con-deleting-managed-topics.adoc
#   https://github.com/strimzi/strimzi-kafka-operator/blob/main/documentation/modules/operators/proc-converting-managed-topics.adoc
def _deletes_claim(storage: object) -> bool:
    if not isinstance(storage, dict):
        return False
    if storage.get("deleteClaim") is True:
        return True
    volumes = storage.get("volumes")
    return isinstance(volumes, list) and any(_deletes_claim(v) for v in volumes)


def _node_pools(key: ObjectKey, base: Mapping[ObjectKey, dict]) -> list[tuple[ObjectKey, dict]]:
    return [(k, o) for k, o in sorted(base.items())
            if k.kind == "KafkaNodePool" and k.group == key.group and k.namespace == key.namespace
            and get(o, ("metadata", "labels", "strimzi.io/cluster")) == key.name]


def _strimzi_outcome(destroying: list[str], what: str, deletes: str) -> Assessment:
    if destroying:
        return Assessment(
            Severity.CRITICAL, "its volumes are deleted with it",
            f"deleteClaim: true is set on the storage of {what}, so the Cluster Operator deletes those "
            f"PersistentVolumeClaims when the {deletes} is removed.",
            [f"deleteClaim: true in {d}" for d in destroying])
    return Assessment(
        Severity.HIGH, "its volumes are left behind",
        f"No storage of {what} sets deleteClaim: true (default false), so the PersistentVolumeClaims are "
        "retained. The brokers stop and the data stays on the claims until they are reused or removed by hand.",
        [f"deleteClaim: false or unset in {what}"])


def _kafka(key: ObjectKey, obj: dict, base: Mapping[ObjectKey, dict]) -> Assessment:
    pools = _node_pools(key, base)
    destroying = [p.address for p, o in pools if _deletes_claim(get(o, "spec.storage"))]
    if _deletes_claim(get(obj, "spec.kafka.storage")):
        destroying.append(f"{key.address} spec.kafka.storage")
    what = f"{len(pools)} node pool(s) and the cluster" if pools else "the cluster"
    return _strimzi_outcome(destroying, what, "Kafka resource")


def _kafka_node_pool(key: ObjectKey, obj: dict, base: Mapping[ObjectKey, dict]) -> Assessment:
    destroying = [f"{key.address} spec.storage"] if _deletes_claim(get(obj, "spec.storage")) else []
    return _strimzi_outcome(destroying, "this node pool", "node pool")


def _kafka_topic(key: ObjectKey, obj: dict, base: Mapping[ObjectKey, dict]) -> Assessment:
    if get(obj, ("metadata", "annotations", "strimzi.io/managed")) == "false":
        return Assessment(
            Severity.LOW, "the Kafka topic is kept (strimzi.io/managed: \"false\")",
            "The Topic Operator ignores this resource, so the topic and its messages stay in the Kafka cluster.",
            ["metadata.annotations[strimzi.io/managed]: false"])
    return Assessment(
        Severity.HIGH, "the Kafka topic and its messages are deleted",
        "The Topic Operator deletes the topic from the Kafka cluster when the managed KafkaTopic resource is "
        "removed. Messages that were not yet consumed, and any consumer that replays the topic, are lost.",
        _evidence(key, _facts(obj, "spec.partitions", "spec.replicas", "spec.config.retention.ms")
                  + [f"cluster: {get(obj, ('metadata', 'labels', 'strimzi.io/cluster'), '(no strimzi.io/cluster label)')}"]))


# MySQL Operator for Kubernetes. Pods come from a StatefulSet with volumeClaimTemplates and no retention
# policy, so the claims are kept when the InnoDBCluster is deleted.
#   https://github.com/mysql/mysql-operator/blob/trunk/mysqloperator/controller/innodbcluster/cluster_objects.py
def _innodb(key: ObjectKey, obj: dict, base: Mapping[ObjectKey, dict]) -> Assessment:
    return Assessment(
        Severity.HIGH, "its volumes are left behind",
        "The operator builds a StatefulSet with volumeClaimTemplates and no persistentVolumeClaimRetentionPolicy, "
        "so the data PersistentVolumeClaims are not removed. The server pods stop and the claims stay unused.",
        _evidence(key, _facts(obj, "spec.instances", "spec.datadirVolumeClaimTemplate.resources.requests.storage")))


# MongoDB Community operator: "When you delete MongoDB resources, persistent volumes remain".
#   https://github.com/mongodb/mongodb-kubernetes/blob/master/docs/mongodbcommunity/deploy-configure.md
def _mongodb_community(key: ObjectKey, obj: dict, base: Mapping[ObjectKey, dict]) -> Assessment:
    return Assessment(
        Severity.HIGH, "its volumes are left behind",
        "The operator documents that persistent volumes remain when the resource is deleted. The replica set "
        "stops, and a new resource with the same name and volumes picks the data up again.",
        _evidence(key, _facts(obj, "spec.members", "spec.type", "spec.version")))


# Percona operators keep the volumes unless a delete-*-pvc finalizer is on the resource: the controller
# deletes the StatefulSet PVCs only when that finalizer is processed.
#   https://github.com/percona/percona-xtradb-cluster-operator/blob/main/deploy/cr.yaml (finalizers)
#   https://github.com/percona/percona-xtradb-cluster-operator/blob/main/pkg/controller/pxc/controller.go
#   https://github.com/percona/percona-server-mongodb-operator/blob/main/deploy/cr.yaml (finalizers)
#   https://github.com/percona/percona-server-mongodb-operator/blob/main/pkg/controller/perconaservermongodb/finalizers.go
def _percona(finalizers: tuple[str, ...], system: str) -> Assess:
    def assess(key: ObjectKey, obj: dict, base: Mapping[ObjectKey, dict]) -> Assessment:
        found = [f for f in _finalizers(obj) if f in finalizers]
        if found:
            return Assessment(
                Severity.CRITICAL, "its volumes are deleted with it",
                f"The finalizer {found[0]} makes the operator delete the {system} PersistentVolumeClaims "
                "before the resource disappears.",
                [f"metadata.finalizers: {', '.join(found)}"])
        return Assessment(
            Severity.HIGH, "its volumes are left behind",
            f"No delete-pvc finalizer is set, so the operator leaves the {system} PersistentVolumeClaims in place. "
            "The pods stop and the claims stay unused.",
            _evidence(key, [f"metadata.finalizers: {', '.join(_finalizers(obj)) or '(none)'}"]))
    return assess


_BASE_REMEDIATION = ("Confirm the data is no longer needed and take a backup or snapshot first. Keep the "
                        "resource, or switch the operator's volume retention to keep the volumes where it is "
                        "configurable.")


def _remedy(extra: str = "") -> str:
    return f"{_BASE_REMEDIATION} {extra}".strip()


CATALOG: dict[tuple[str, str], StatefulCR] = {
    ("postgresql.cnpg.io", "Cluster"): StatefulCR(
        "CloudNativePG Cluster", _cnpg, _remedy(),
        Rejection("storage size, WAL storage or tablespaces", _cnpg_rejected,
                  "Storage can only grow, and walStorage and tablespaces cannot be removed once configured. "
                  "Keep the previous sizes; to move to smaller volumes create a new Cluster that bootstraps "
                  "from a backup or a recovery of this one.")),
    ("acid.zalan.do", "postgresql"): StatefulCR("Zalando postgresql", _zalando, _remedy()),
    ("postgres-operator.crunchydata.com", "PostgresCluster"): StatefulCR(
        "Crunchy PostgresCluster", _pgo, _remedy()),
    ("elasticsearch.k8s.elastic.co", "Elasticsearch"): StatefulCR(
        "ECK Elasticsearch", _eck,
        _remedy("Set spec.volumeClaimDeletePolicy: DeleteOnScaledownOnly to keep the claims.")),
    ("rabbitmq.com", "RabbitmqCluster"): StatefulCR(
        "RabbitmqCluster", _rabbitmq,
        _remedy("Set spec.override.statefulSet.spec.persistentVolumeClaimRetentionPolicy.whenDeleted: "
        "Retain to keep the claims.")),
    ("kafka.strimzi.io", "Kafka"): StatefulCR(
        "Strimzi Kafka", _kafka,
        _remedy("Keep deleteClaim: false on the storage of every node pool.")),
    ("kafka.strimzi.io", "KafkaNodePool"): StatefulCR(
        "Strimzi KafkaNodePool", _kafka_node_pool,
        _remedy("Move the partitions off the pool's brokers first, and keep deleteClaim: false.")),
    ("kafka.strimzi.io", "KafkaTopic"): StatefulCR(
        "Strimzi KafkaTopic", _kafka_topic,
        "Annotate the resource with strimzi.io/managed: \"false\" before removing it from Git to keep the topic, "
        "or confirm the topic is unused."),
    ("mysql.oracle.com", "InnoDBCluster"): StatefulCR(
        "MySQL InnoDBCluster", _innodb, _remedy()),
    ("mongodbcommunity.mongodb.com", "MongoDBCommunity"): StatefulCR(
        "MongoDBCommunity", _mongodb_community, _remedy()),
    ("pxc.percona.com", "PerconaXtraDBCluster"): StatefulCR(
        "Percona XtraDB Cluster", _percona(("percona.com/delete-pxc-pvc",), "XtraDB"),
        _remedy("Do not add the percona.com/delete-pxc-pvc finalizer unless the data is disposable.")),
    ("psmdb.percona.com", "PerconaServerMongoDB"): StatefulCR(
        "Percona Server for MongoDB", _percona(("percona.com/delete-psmdb-pvc", "delete-psmdb-pvc"), "MongoDB"),
        _remedy("Do not add the percona.com/delete-psmdb-pvc finalizer unless the data is "
        "disposable.")),
}


def lookup(key: ObjectKey) -> StatefulCR | None:
    return CATALOG.get((key.group, key.kind))
