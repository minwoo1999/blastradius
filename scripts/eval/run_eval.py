"""Evaluate blastradius on real, pinned changes and measure precision against hand labels.

    python scripts/eval/run_eval.py --cache ~/.cache/blastradius-eval --out eval-out

Reads ``corpus.yaml`` (Helm chart version pairs and public Terraform plan URLs), renders or downloads each
input into the cache directory (skipped when already cached), runs the blastradius analyzers in-process and
writes ``summary.json`` and ``summary.md`` to ``--out``. Findings are matched to ``labels.yaml`` by the same
fingerprint SARIF uses (``report.fingerprint``: rule id, address, title), so a re-run after a rule change
shows which labeled findings disappeared and which new ones still need a label.

Needs ``helm`` on PATH and network on the first run. ``--offline`` uses only the cache. Not part of the
pytest run. Set ``BLASTRADIUS_SRC`` to another checkout's ``src`` directory to measure that version instead.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.request
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
SRC = Path(os.environ.get("BLASTRADIUS_SRC") or HERE.parent.parent / "src").resolve()
sys.path.insert(0, str(SRC))

from blastradius import __version__, kubernetes, terraform  # noqa: E402
from blastradius.kubernetes.loader import parse_manifests  # noqa: E402
from blastradius.report import fingerprint  # noqa: E402

try:
    from blastradius.kubernetes.render import in_release_namespace  # noqa: E402
except ImportError:  # before 0.6.x --helm left namespace-less objects in "default"; measure that as it was
    def in_release_namespace(docs: list[dict], namespace: str) -> list[dict]:
        return docs

LABELS = ("tp", "fp", "debatable")
RELEASE = "rel"
NAMESPACE = "eval"
RENDER_TIMEOUT = 300


@dataclass
class Case:
    id: str
    kind: str                      # helm | terraform
    source: str                    # chart reference or plan URL
    versions: str = ""             # "A -> B" for helm
    objects: int = 0               # objects compared (union of base and head) / resource changes
    changed: int = 0               # objects or resources that change
    error: str = ""
    findings: list[dict] = field(default_factory=list)


def _safe_name(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text)


def _chart_ref(entry: dict) -> tuple[str, list[str]]:
    repo = entry["repo"]
    if repo.startswith("oci://"):
        return f"{repo.rstrip('/')}/{entry['chart']}", []
    return entry["chart"], ["--repo", repo]


def render_chart(entry: dict, version: str, cache: Path, offline: bool) -> str:
    sets = entry.get("set", [])
    variant = "-" + hashlib.sha256("\0".join(sets).encode()).hexdigest()[:8] if sets else ""
    out = cache / "helm" / _safe_name(entry["repo"] + "_" + entry["chart"]) / f"{_safe_name(version)}{variant}.yaml"
    if out.is_file():
        return out.read_text()
    if offline:
        raise RuntimeError(f"not cached: {out}")
    ref, extra = _chart_ref(entry)
    cmd = ["helm", "template", RELEASE, ref, "--version", version, "--namespace", NAMESPACE, *extra]
    for s in sets:
        cmd += ["--set", s]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=RENDER_TIMEOUT, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"helm template failed: {proc.stderr.strip()[:400]}")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(proc.stdout)
    return proc.stdout


def fetch_plan(entry: dict, cache: Path, offline: bool) -> dict:
    out = cache / "terraform" / f"{_safe_name(entry['name'])}.json"
    if not out.is_file():
        if offline:
            raise RuntimeError(f"not cached: {out}")
        req = urllib.request.Request(entry["url"], headers={"User-Agent": "blastradius-eval"})
        with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310 - URLs come from the pinned corpus
            data = resp.read()
        if entry.get("sha256") and hashlib.sha256(data).hexdigest() != entry["sha256"]:
            raise RuntimeError("sha256 mismatch: the pinned plan changed upstream")
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)
    return json.loads(out.read_text())


def _findings(report, case_id: str, labels: dict) -> list[dict]:
    rows = []
    for f in report.sorted_findings():
        fp = fingerprint(f)
        label = labels.get(fp, {})
        label = {**label, **(label.get("cases") or {}).get(case_id, {})}
        rows.append({
            "case": case_id, "rule": f.rule_id, "family": f"{report.source} {f.category}",
            "severity": f.severity.name.lower(), "address": f.address,
            "title": f.title, "evidence": f.evidence, "fingerprint": fp,
            "label": label.get("label", "unlabeled"), "why": label.get("why", ""),
        })
    return rows


def run_helm(entry: dict, cache: Path, offline: bool, labels: dict) -> list[Case]:
    cases = []
    versions = entry["versions"]
    for old, new in zip(versions, versions[1:], strict=False):
        case = Case(id=f"{entry['name']}@{old}..{new}", kind="helm", source=entry["repo"] + " " + entry["chart"],
                    versions=f"{old} -> {new}")
        try:
            # Same steps as `blastradius kubernetes --helm CHART --namespace eval` (kubernetes/render.py).
            base = in_release_namespace(parse_manifests(render_chart(entry, old, cache, offline), old), NAMESPACE)
            head = in_release_namespace(parse_manifests(render_chart(entry, new, cache, offline), new), NAMESPACE)
            report = kubernetes.analyze(base, head)
        except Exception as exc:  # noqa: BLE001 - one broken input must not stop the run
            case.error = str(exc)
            cases.append(case)
            continue
        case.objects = len(report.changes)
        case.changed = sum(1 for c in report.changes if c.action != "no-op")
        case.findings = _findings(report, case.id, labels)
        cases.append(case)
    return cases


def run_terraform(entry: dict, cache: Path, offline: bool, labels: dict) -> Case:
    case = Case(id=f"tf:{entry['name']}", kind="terraform", source=entry["url"])
    try:
        report = terraform.analyze(fetch_plan(entry, cache, offline))
    except Exception as exc:  # noqa: BLE001
        case.error = str(exc)
        return case
    case.objects = len(report.changes)
    case.changed = sum(1 for c in report.changes if c.action not in ("no-op", "read"))
    case.findings = _findings(report, case.id, labels)
    return case


def _tally(counts: Counter) -> dict:
    decided = counts["tp"] + counts["fp"]
    return {**{k: counts[k] for k in (*LABELS, "unlabeled")}, "total": sum(counts.values()),
            "precision": round(counts["tp"] / decided, 3) if decided else None}


def summarize(cases: list[Case], labels: dict, partial: bool) -> dict:
    per_rule: dict[str, Counter] = defaultdict(Counter)
    per_family: dict[str, Counter] = defaultdict(Counter)
    total: Counter = Counter()
    for c in cases:
        for f in c.findings:
            per_rule[f["rule"]][f["label"]] += 1
            per_family[f["family"]][f["label"]] += 1
            total[f["label"]] += 1
    seen = {f["fingerprint"] for c in cases for f in c.findings}
    gone = [] if partial else sorted(fp for fp in labels if fp not in seen)
    return {
        "blastradius": __version__, "src": str(SRC),
        "cases": len(cases), "cases_failed": sum(1 for c in cases if c.error),
        "objects": sum(c.objects for c in cases), "changed": sum(c.changed for c in cases),
        "findings": sum(total.values()), "labels": {k: total[k] for k in (*LABELS, "unlabeled")},
        "precision": _tally(total)["precision"],
        "rules": {k: _tally(v) for k, v in sorted(per_rule.items())},
        "families": {k: _tally(v) for k, v in sorted(per_family.items())},
        # Labeled false positives that a later commit removed: expected to stay gone.
        "fixed": [fp for fp in gone if labels[fp].get("fixed_by")],
        # Anything else that disappeared, true positives above all: a regression unless a rule change meant it.
        "missing": [fp for fp in gone if not labels[fp].get("fixed_by")],
    }


def _table(title: str, rows: dict) -> list[str]:
    lines = [f"| {title} | Findings | TP | FP | Debatable | Unlabeled | Precision |", "|---|---|---|---|---|---|---|"]
    for name, r in rows.items():
        lines.append(f"| {name} | {r['total']} | {r['tp']} | {r['fp']} | {r['debatable']} | {r['unlabeled']} "
                     f"| {r['precision'] if r['precision'] is not None else '-'} |")
    return lines + [""]


def markdown(cases: list[Case], summary: dict, labels: dict) -> str:
    lines = ["# blastradius evaluation", "", f"blastradius {summary['blastradius']} from `{summary['src']}`", "",
             f"{summary['cases']} cases ({summary['cases_failed']} failed to render or load), "
             f"{summary['objects']} objects or resources compared ({summary['changed']} changed), "
             f"{summary['findings']} findings: " + ", ".join(f"{v} {k}" for k, v in summary["labels"].items()) + ".",
             "", f"Precision TP / (TP + FP): {summary['precision']}", ""]
    lines += _table("Family", summary["families"]) + _table("Rule", summary["rules"])
    lines += ["| Case | Versions | Objects | Changed | Findings | TP | FP | Debatable | Unlabeled |",
              "|---|---|---|---|---|---|---|---|---|"]
    for c in cases:
        cnt = Counter(f["label"] for f in c.findings)
        if c.error:
            lines.append(f"| {c.id} | {c.versions} | error: {c.error[:120]} | | | | | | |")
            continue
        lines.append(f"| {c.id} | {c.versions} | {c.objects} | {c.changed} | {len(c.findings)} | {cnt['tp']} "
                     f"| {cnt['fp']} | {cnt['debatable']} | {cnt['unlabeled']} |")
    unlabeled = [f for c in cases for f in c.findings if f["label"] == "unlabeled"]
    if unlabeled:
        lines += ["", "## Unlabeled findings", ""]
        lines += [f"- `{f['fingerprint'][:16]}` {f['case']} {f['rule']} {f['address']}: {f['title']}" for f in unlabeled]
    if summary["missing"]:
        lines += ["", f"## Labeled findings no longer reported ({len(summary['missing'])})", "",
                  "A rule change removed or reworded these. A missing true positive is a regression."]
        lines += [f"- `{fp[:16]}` {labels[fp]['label']} {labels[fp].get('rule', '')} {labels[fp].get('address', '')}"
                  for fp in summary["missing"]]
    if summary["fixed"]:
        lines += ["", f"Fixed false positives, still gone: {len(summary['fixed'])}."]
    return "\n".join(lines) + "\n"


def load_labels(path: Path) -> dict:
    if not path.is_file():
        return {}
    data = yaml.safe_load(path.read_text()) or {}
    out = {}
    for fp, entry in (data.get("labels") or {}).items():
        if entry.get("label") not in LABELS:
            raise SystemExit(f"labels.yaml: {fp}: label must be one of {LABELS}")
        out[fp] = entry
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus", type=Path, default=HERE / "corpus.yaml")
    ap.add_argument("--labels", type=Path, default=HERE / "labels.yaml")
    ap.add_argument("--cache", type=Path, required=True, help="where rendered charts and plans are kept")
    ap.add_argument("--out", type=Path, required=True, help="directory for summary.json and summary.md")
    ap.add_argument("--offline", action="store_true", help="use only cached renders and plans")
    ap.add_argument("--only", help="regex: run only cases whose name matches")
    args = ap.parse_args(argv)

    corpus = yaml.safe_load(args.corpus.read_text())
    labels = load_labels(args.labels)
    only = re.compile(args.only) if args.only else None
    cases: list[Case] = []
    for entry in corpus.get("helm", []):
        if only and not only.search(entry["name"]):
            continue
        cases += run_helm(entry, args.cache, args.offline, labels)
        print(f"helm {entry['name']}: done", file=sys.stderr)
    for entry in corpus.get("terraform", []):
        if only and not only.search(entry["name"]):
            continue
        cases.append(run_terraform(entry, args.cache, args.offline, labels))

    summary = summarize(cases, labels, partial=bool(only))
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "summary.json").write_text(json.dumps(
        {"summary": summary, "cases": [c.__dict__ for c in cases]}, indent=2, ensure_ascii=False) + "\n")
    (args.out / "summary.md").write_text(markdown(cases, summary, labels))
    print(f"{summary['cases']} cases, {summary['findings']} findings, labels {summary['labels']}, "
          f"precision {summary['precision']}", file=sys.stderr)
    lost_tp = [fp for fp in summary["missing"] if labels[fp]["label"] == "tp"]
    if lost_tp:
        print(f"{len(lost_tp)} labeled true positive(s) no longer reported", file=sys.stderr)
    return 1 if summary["cases_failed"] or lost_tp else 0


if __name__ == "__main__":
    raise SystemExit(main())
