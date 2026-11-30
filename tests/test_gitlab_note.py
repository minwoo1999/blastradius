"""examples/gitlab/post_mr_note.py against a fake GitLab notes API."""

import importlib.util
import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parent.parent / "examples" / "gitlab" / "post_mr_note.py"
spec = importlib.util.spec_from_file_location("post_mr_note", SCRIPT)
post_mr_note = importlib.util.module_from_spec(spec)
spec.loader.exec_module(post_mr_note)

REPORT = "<!-- blastradius:terraform -->\n## blastradius\nTF001 ..."


class FakeGitLab(BaseHTTPRequestHandler):
    notes: list[dict] = []
    calls: list[tuple[str, str, str | None]] = []

    def log_message(self, *args):
        pass

    def _reply(self, payload):
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return json.loads(self.rfile.read(int(self.headers["Content-Length"])))

    def do_GET(self):
        self.calls.append(("GET", self.path, self.headers.get("PRIVATE-TOKEN")))
        page = int(urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)["page"][0])
        self._reply(self.notes[(page - 1) * 100: page * 100])

    def do_POST(self):
        body = self._body()
        self.calls.append(("POST", self.path, body["body"]))
        self.notes.append({"id": 1000 + len(self.notes), "body": body["body"]})
        self._reply(self.notes[-1])

    def do_PUT(self):
        body = self._body()
        self.calls.append(("PUT", self.path, body["body"]))
        self._reply({})


@pytest.fixture
def gitlab():
    FakeGitLab.notes, FakeGitLab.calls = [], []
    server = HTTPServer(("127.0.0.1", 0), FakeGitLab)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/api/v4"
    server.shutdown()


def test_creates_then_updates_same_note(gitlab):
    assert post_mr_note.post(REPORT, gitlab, "group/app", "7", "t0k") == "created"
    assert FakeGitLab.calls[-1][:2] == ("POST", "/api/v4/projects/group%2Fapp/merge_requests/7/notes")
    assert post_mr_note.post(REPORT + "\nchanged", gitlab, "group/app", "7", "t0k") == "updated"
    assert FakeGitLab.calls[-1][:2] == ("PUT", "/api/v4/projects/group%2Fapp/merge_requests/7/notes/1000")
    assert all(c[2] == "t0k" for c in FakeGitLab.calls if c[0] == "GET")


def test_finds_note_past_first_page_and_ignores_other_markers(gitlab):
    FakeGitLab.notes = [{"id": i, "body": "chat"} for i in range(150)]
    FakeGitLab.notes.append({"id": 999, "body": "<!-- blastradius:kubernetes -->"})
    FakeGitLab.notes.append({"id": 777, "body": REPORT})
    assert post_mr_note.post(REPORT, gitlab, "1", "2", "t") == "updated"
    assert FakeGitLab.calls[-1][1].endswith("/notes/777")


def test_empty_or_unmarked_report_posts_nothing(gitlab):
    assert post_mr_note.post("", gitlab, "1", "2", "t") == "skipped"
    assert post_mr_note.post("no marker here", gitlab, "1", "2", "t") == "skipped"
    assert FakeGitLab.calls == []


def test_main_requires_ci_variables(tmp_path, monkeypatch, capsys):
    for k in ("CI_API_V4_URL", "CI_PROJECT_ID", "CI_MERGE_REQUEST_IID", "GITLAB_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    (tmp_path / "r.md").write_text(REPORT)
    assert post_mr_note.main(["x", str(tmp_path / "r.md")]) == 2
    assert "GITLAB_TOKEN" in capsys.readouterr().err
