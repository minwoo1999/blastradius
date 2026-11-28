import io
import json
import urllib.error

import pytest

from blastradius import cli
from blastradius import explain as explain_mod
from blastradius.explain import ExplainError, explain
from blastradius.model import Finding, Report, ResourceChange, Severity


def make_report(n: int = 2) -> Report:
    findings = [
        Finding(
            rule_id="TF001",
            severity=Severity.CRITICAL if i == 0 else Severity.MEDIUM,
            category="data-loss",
            address=f"aws_db_instance.db{i}",
            title="database will be replaced",
            detail="engine change forces replacement",
            evidence=["engine: postgres -> mysql"],
        )
        for i in range(n)
    ]
    changes = [ResourceChange(address="aws_db_instance.db0", type="aws_db_instance", action="replace")]
    return Report(source="terraform", changes=changes, findings=findings)


class FakeResp:
    def __init__(self, payload):
        self._b = payload if isinstance(payload, bytes) else json.dumps(payload).encode()

    def read(self):
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


OK = {
    "output": [
        {"type": "reasoning", "summary": []},
        {"type": "message", "content": [{"type": "output_text", "text": "- TF001: db replaced"}]},
    ]
}


@pytest.fixture(autouse=True)
def env(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret-123")
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
    monkeypatch.delenv("BLASTRADIUS_MODEL", raising=False)


def capture(monkeypatch, payload=OK):
    seen = {}

    def fake(req, timeout=None):
        seen["req"], seen["timeout"] = req, timeout
        return FakeResp(payload)

    monkeypatch.setattr("urllib.request.urlopen", fake)
    return seen


def test_request_and_parse(monkeypatch):
    seen = capture(monkeypatch)
    assert explain(make_report()) == "- TF001: db replaced"
    req = seen["req"]
    assert req.full_url == "https://api.openai.com/v1/responses"
    assert req.get_header("Authorization") == "Bearer sk-secret-123"
    assert seen["timeout"] == 60
    body = json.loads(req.data)
    assert body["model"] == explain_mod.DEFAULT_MODEL
    assert body["store"] is False
    sent = json.loads(body["input"])
    assert sent["change_counts"] == {"replace": 1}
    assert set(sent["findings"][0]) == {
        "rule_id", "severity", "category", "address", "title", "detail", "evidence"}
    assert "sk-secret" not in req.data.decode()


def test_model_precedence_and_base_url(monkeypatch):
    seen = capture(monkeypatch)
    monkeypatch.setenv("BLASTRADIUS_MODEL", "env-model")
    monkeypatch.setenv("OPENAI_BASE_URL", "http://localhost:9/v1/")
    explain(make_report())
    assert json.loads(seen["req"].data)["model"] == "env-model"
    assert seen["req"].full_url == "http://localhost:9/v1/responses"
    explain(make_report(), model="arg-model")
    assert json.loads(seen["req"].data)["model"] == "arg-model"


def test_output_text_fallback(monkeypatch):
    capture(monkeypatch, {"output_text": "- fallback"})
    assert explain(make_report()) == "- fallback"


def test_missing_key(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY")
    with pytest.raises(ExplainError, match="OPENAI_API_KEY"):
        explain(make_report())


def test_http_error_hides_key(monkeypatch):
    err = urllib.error.HTTPError("u", 401, "x", {}, io.BytesIO(b'{"error":{"message":"bad key"}}'))

    def boom(req, timeout=None):
        raise err

    monkeypatch.setattr("urllib.request.urlopen", boom)
    with pytest.raises(ExplainError) as e:
        explain(make_report())
    assert "401" in str(e.value) and "sk-secret" not in str(e.value)


def test_network_and_json_errors(monkeypatch):
    def boom(req, timeout=None):
        raise urllib.error.URLError("dns")

    monkeypatch.setattr("urllib.request.urlopen", boom)
    with pytest.raises(ExplainError, match="could not reach"):
        explain(make_report())
    monkeypatch.setattr("urllib.request.urlopen", lambda req, timeout=None: FakeResp(b"not json"))
    with pytest.raises(ExplainError, match="invalid JSON"):
        explain(make_report())
    monkeypatch.setattr("urllib.request.urlopen", lambda req, timeout=None: FakeResp({"output": []}))
    with pytest.raises(ExplainError, match="no text"):
        explain(make_report())


def test_truncation(monkeypatch):
    seen = capture(monkeypatch)
    explain(make_report(80))
    sent = json.loads(json.loads(seen["req"].data)["input"])
    assert len(sent["findings"]) == 50
    assert sent["total_findings"] == 80 and "note" in sent
    assert sent["findings"][0]["severity"] == "critical"


def test_cli_explain_without_key_skips(monkeypatch, capsys):
    monkeypatch.delenv("OPENAI_API_KEY")
    monkeypatch.chdir("/")
    monkeypatch.setattr(cli, "run", lambda args: make_report())
    rc = cli.main(["terraform", "plan.json", "--explain"])
    out = capsys.readouterr()
    assert rc == 0
    assert "--explain skipped" in out.err and "OPENAI_API_KEY" in out.err
    assert "TF001" in out.out
