"""Deterministic Kubernetes rules. Each module exposes RULES: callables taking a Context."""

from __future__ import annotations

from . import apply_failure, data_loss, downtime, exposure, rbac, reliability, workload_security
from .base import Context, Rule

ALL_RULES: tuple[Rule, ...] = (
    *apply_failure.RULES,       # K8S001
    *data_loss.RULES,           # K8S002
    *downtime.RULES,            # K8S003
    *workload_security.RULES,   # K8S010
    *rbac.RULES,                # K8S011
    *exposure.RULES,            # K8S012
    *reliability.RULES,         # K8S020
)

__all__ = ["ALL_RULES", "Context", "Rule"]
