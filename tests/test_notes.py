"""Report.notes: shown in text, markdown and JSON; never part of the gate."""

import json

from blastradius.model import Report, Severity
from blastradius.report import render_json, render_markdown, render_text


def test_notes_render_everywhere_and_escape_markdown():
    r = Report(source="kubernetes", notes=["Secret `db` values were <b>masked</b>"])
    assert "note: Secret `db` values were <b>masked</b>" in render_text(r)
    md = render_markdown(r)
    assert "> ℹ️ Secret 'db' values were &lt;b&gt;masked&lt;/b&gt;" in md
    assert json.loads(render_json(r))["notes"] == ["Secret `db` values were <b>masked</b>"]


def test_no_notes_key_when_empty_and_notes_do_not_gate():
    r = Report(source="terraform")
    assert "notes" not in json.loads(render_json(r))
    r.notes.append("something")
    assert r.max_severity is None and not r.exceeds(Severity.INFO)
