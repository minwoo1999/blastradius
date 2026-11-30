"""Post or update one blastradius note on a GitLab merge request.

    python post_mr_note.py report.md

Reads the GitLab predefined variables CI_API_V4_URL, CI_PROJECT_ID and
CI_MERGE_REQUEST_IID, and a token in GITLAB_TOKEN (a project access token with
the `api` scope and at least Reporter role; CI_JOB_TOKEN cannot write notes).
The note is found again by the hidden `<!-- blastradius:... -->` marker that
`--format markdown` puts on the first line, so every pipeline edits the same
note instead of adding a new one. An empty report deletes nothing and posts
nothing. Standard library only, so it runs on any image with Python 3.
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.parse
import urllib.request

MARKER = re.compile(r"<!-- blastradius:[\w-]+ -->")


def _request(method: str, url: str, token: str, body: dict | None = None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "PRIVATE-TOKEN": token, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 - URL comes from CI variables
        return json.loads(resp.read() or b"null")


def find_note(notes_url: str, token: str, marker: str) -> int | None:
    page = 1
    while True:
        notes = _request("GET", f"{notes_url}?per_page=100&page={page}&sort=asc", token)
        for note in notes:
            if marker in (note.get("body") or ""):
                return note["id"]
        if len(notes) < 100:
            return None
        page += 1


def post(report: str, api: str, project: str, mr: str, token: str) -> str:
    match = MARKER.search(report)
    if not report.strip() or not match:
        return "skipped"
    notes_url = f"{api}/projects/{urllib.parse.quote(project, safe='')}/merge_requests/{mr}/notes"
    note_id = find_note(notes_url, token, match.group(0))
    if note_id is None:
        _request("POST", notes_url, token, {"body": report})
        return "created"
    _request("PUT", f"{notes_url}/{note_id}", token, {"body": report})
    return "updated"


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__.strip().splitlines()[0], file=sys.stderr)
        return 2
    env = os.environ
    missing = [k for k in ("CI_API_V4_URL", "CI_PROJECT_ID", "CI_MERGE_REQUEST_IID", "GITLAB_TOKEN") if not env.get(k)]
    if missing:
        print(f"post_mr_note: missing {', '.join(missing)}", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        report = fh.read()
    result = post(report, env["CI_API_V4_URL"], env["CI_PROJECT_ID"], env["CI_MERGE_REQUEST_IID"], env["GITLAB_TOKEN"])
    print(f"post_mr_note: {result}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
