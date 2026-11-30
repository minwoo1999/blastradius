"""Render a Report as markdown (PR comment), plain text (terminal), JSON or SARIF (code scanning).

Every renderer has the same signature: ``render(report, ctx=None) -> str``.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path, PurePath

from . import __version__
from .model import Finding, Report, Severity

PROJECT_URL = "https://github.com/minwoo1999/blastradius"


@dataclass(frozen=True)
class RenderContext:
    """Presentation options that are not part of the analysis result."""

    title: str | None = None  # heading for the markdown report

ICON = {
    Severity.CRITICAL: "🟥",
    Severity.HIGH: "🟧",
    Severity.MEDIUM: "🟨",
    Severity.LOW: "🟦",
    Severity.INFO: "⬜",
}

ACTION_ORDER = ("replace", "delete", "update", "create", "read", "no-op")


def comment_marker(source: str) -> str:
    """Hidden marker so the GitHub Action can find and update its own comment."""
    return f"<!-- blastradius:{source} -->"


# Addresses, titles and evidence carry user-controlled text (for_each keys, policy Sids, names).
# Markdown cannot escape a backtick inside a code span, so backticks become ' everywhere, and text
# outside code spans gets HTML-special and link characters escaped.
_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>!|#~])")
_LINK = re.compile(r"!?\[([^\]]*)\]\([^)]*\)")


def _code(text: str, table: bool = False) -> str:
    """Content for inside a code span: no backticks, no newlines, pipes escaped in table cells."""
    out = " ".join(str(text).replace("`", "'").split())
    return out.replace("|", "\\|") if table else out


def _md_escape(text: str) -> str:
    """Plain text outside code spans: markdown, HTML and link syntax neutralized, one line."""
    out = " ".join(str(text).replace("`", "'").split())
    out = out.replace("&", "&amp;")
    return _MD_SPECIAL.sub(lambda m: {"<": "&lt;", ">": "&gt;"}.get(m.group(1), "\\" + m.group(1)), out)


def _explanation(text: str) -> list[str]:
    """LLM summary as a blockquote. Links and raw HTML are dropped: the model saw untrusted names."""
    lines = []
    for line in text.strip().splitlines():
        line = _LINK.sub(r"\1", line).replace("<", "&lt;").replace(">", "&gt;")
        lines.append("> " + line if line else ">")
    return lines


def _counts_summary(counts: dict[str, int]) -> str:
    parts = [f"{counts[a]} {a}" for a in ACTION_ORDER if counts.get(a) and a != "no-op"]
    return ", ".join(parts) if parts else "no changes"


def _action_summary(report: Report) -> str:
    return _counts_summary(report.action_counts())


def _stack_table(report: Report) -> list[str]:
    lines = ["| Stack | Changes | Findings | Highest |", "|---|---|---|---|"]
    for label, (counts, n, top) in report.stack_summary().items():
        highest = f"{ICON[top]} {top.name.lower()}" if top is not None else "—"
        lines.append(f"| `{_code(label, table=True)}` | {_counts_summary(counts)} | {n} | {highest} |")
    return lines + [""]


def render_markdown(report: Report, ctx: RenderContext | None = None) -> str:
    ctx = ctx or RenderContext()
    lines: list[str] = [comment_marker(report.source)]
    heading = ctx.title or f"blastradius · {report.source}"
    top = report.max_severity
    if top is None:
        verdict = "✅ No risky changes found"
    else:
        verdict = f"{ICON[top]} Highest risk: **{top.name}**"
    lines += [f"### {heading}", "", f"{verdict} · {_action_summary(report)}", ""]

    if report.stacks:
        lines += _stack_table(report)

    if report.explanation:
        lines += _explanation(report.explanation)
        lines.append("")

    if report.notes:
        lines += [f"> ℹ️ {_md_escape(n)}" for n in report.notes]
        lines.append("")

    findings = report.sorted_findings()
    if findings:
        lines += ["| | Rule | Resource | What happens |", "|---|---|---|---|"]
        for f in findings:
            lines.append(
                f"| {ICON[f.severity]} {f.severity.name.lower()} | `{_code(f.rule_id, table=True)}` "
                f"| `{_code(f.address, table=True)}` | {_md_escape(f.title)} |"
            )
        lines.append("")
        lines += ["<details><summary>Why, and what to do</summary>", ""]
        for f in findings:
            lines.append(f"#### `{_code(f.rule_id)}` {_md_escape(f.title)}")
            lines.append(f"`{_code(f.address)}` · {_md_escape(f.category)}")
            lines.append("")
            if f.detail:
                lines += [_md_escape(f.detail), ""]
            if f.evidence:
                lines += [f"- `{_code(e)}`" for e in f.evidence]
                lines.append("")
            if f.remediation:
                lines += [f"**Fix:** {_md_escape(f.remediation)}", ""]
        lines += ["</details>", ""]

    changed = [c for c in report.changes if c.action not in ("no-op", "read")]
    if changed:
        lines += [f"<details><summary>All changes ({len(changed)})</summary>", ""]
        for c in sorted(changed, key=lambda c: (ACTION_ORDER.index(c.action) if c.action in ACTION_ORDER else 99, c.address)):
            reason = f" — forced by {', '.join(f'`{_code(r)}`' for r in c.reasons)}" if c.reasons else ""
            lines.append(f"- **{_md_escape(c.action)}** `{_code(c.address)}`{reason}")
        lines += ["", "</details>", ""]

    lines.append(f"<sub>Generated by [blastradius]({PROJECT_URL}). "
                 "Findings come from deterministic rules; the summary above (if any) is AI-written.</sub>")
    return "\n".join(lines) + "\n"


def render_text(report: Report, ctx: RenderContext | None = None) -> str:
    out = [f"blastradius · {report.source} · {_action_summary(report)}"]
    findings = report.sorted_findings()
    if not findings:
        out.append("No risky changes found.")
    for f in findings:
        out.append(f"[{f.severity.name:<8}] {f.rule_id:<7} {f.address}")
        out.append(f"           {f.title}")
        for e in f.evidence:
            out.append(f"           - {e}")
        if f.remediation:
            out.append(f"           fix: {f.remediation}")
    for n in report.notes:
        out.append(f"note: {n}")
    if report.explanation:
        out += ["", report.explanation.strip()]
    return "\n".join(out) + "\n"


def render_json(report: Report, ctx: RenderContext | None = None) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"


# ---------------------------------------------------------------- SARIF 2.1.0

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
# GitHub code scanning reads this property (0.1-10.0) to rank security alerts.
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "7.5",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "3.0",
    Severity.INFO: "1.0",
}
FINGERPRINT_KEY = "blastradius/v1"


def fingerprint(f: Finding) -> str:
    """Stable across runs so code scanning keeps one alert per finding instead of one per upload."""
    return hashlib.sha256(f"{f.rule_id}\0{f.address}\0{f.title}".encode()).hexdigest()


def _artifact_location(path: str) -> dict:
    p = PurePath(path)
    if p.is_absolute():
        return {"uri": Path(path).as_uri()}
    return {"uri": p.as_posix(), "uriBaseId": "%SRCROOT%"}  # relative to the repository root


def _sarif_rule(rule_id: str, findings: list[Finding]) -> dict:
    top = max(findings, key=lambda f: f.severity)  # findings arrive sorted, so ties keep the first
    remediation = next((f.remediation for f in findings if f.remediation), "")
    rule: dict = {
        "id": rule_id,
        "name": rule_id,
        "shortDescription": {"text": top.title},
        "helpUri": f"{PROJECT_URL}#rules",
        "defaultConfiguration": {"level": SARIF_LEVEL[top.severity]},
        "properties": {"tags": [top.category]},
    }
    if remediation:
        rule["help"] = {"text": remediation}
    if top.category == "security":
        rule["properties"]["security-severity"] = SECURITY_SEVERITY[top.severity]
    return rule


def _sarif_message(f: Finding) -> str:
    parts = [f.title]
    if f.detail:
        parts.append(f.detail)
    if f.evidence:
        parts.append("\n".join(f"- {e}" for e in f.evidence))
    if f.remediation:
        parts.append(f"Fix: {f.remediation}")
    return "\n\n".join(parts)


def render_sarif(report: Report, ctx: RenderContext | None = None) -> str:
    findings = report.sorted_findings()
    by_rule: dict[str, list[Finding]] = {}
    for f in findings:
        by_rule.setdefault(f.rule_id, []).append(f)
    rule_ids = sorted(by_rule)
    rule_index = {rid: i for i, rid in enumerate(rule_ids)}

    results = []
    for f in findings:
        location: dict = {"logicalLocations": [{"fullyQualifiedName": f.address, "kind": "resource"}]}
        artifact = report.inputs.get(f.stack)
        if artifact and artifact != "-":
            location["physicalLocation"] = {
                "artifactLocation": _artifact_location(artifact),
                "region": {"startLine": 1},
            }
        result: dict = {
            "ruleId": f.rule_id,
            "ruleIndex": rule_index[f.rule_id],
            "level": SARIF_LEVEL[f.severity],
            "message": {"text": _sarif_message(f)},
            "locations": [location],
            "partialFingerprints": {FINGERPRINT_KEY: fingerprint(f)},
            "properties": {"severity": f.severity.name.lower(), "category": f.category},
        }
        if f.category == "security":
            result["properties"]["security-severity"] = SECURITY_SEVERITY[f.severity]
        if f.stack:
            result["properties"]["stack"] = f.stack
        results.append(result)

    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "blastradius",
                "version": __version__,
                "semanticVersion": __version__,
                "informationUri": PROJECT_URL,
                "rules": [_sarif_rule(rid, by_rule[rid]) for rid in rule_ids],
            }},
            "results": results,
            "properties": {"source": report.source},
        }],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"


RENDERERS = {"markdown": render_markdown, "text": render_text, "json": render_json, "sarif": render_sarif}
