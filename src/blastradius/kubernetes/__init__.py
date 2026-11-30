"""Kubernetes analyzer: compare rendered manifests (base vs head) with deterministic rules.

Input is the output of ``helm template``, ``kustomize build`` or plain YAML for both
sides of a pull request.

    K8S001 apply-failure  immutable field changes the API server (or an operator webhook) rejects
    K8S002 data-loss      deleting PVCs, PVs, namespaces, CRDs, StatefulSets, operator databases and brokers
    K8S003 downtime       deleted workloads/routes, scale to zero, selectors that match nothing
    K8S010 security       privileged pods, host namespaces, hostPath, root, capabilities
    K8S011 security       RBAC widening and cluster-admin / anonymous bindings
    K8S012 security       new external exposure, removed NetworkPolicies or LB restrictions
    K8S020 reliability    removed probes, requests/limits, PDBs; floating image tags

Operator custom resources that hold data (CloudNativePG, Strimzi, ECK ...) are listed in ``catalog.py``.
"""

from __future__ import annotations

from .analyzer import analyze
from .loader import load_manifests

__all__ = ["analyze", "load_manifests"]
