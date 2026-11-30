"""MCP server: JSON-RPC handling in-process, plus one end-to-end run over pipes."""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from blastradius import __version__
from blastradius.mcp import RULES, TOOLS, handle_line, handle_message

TESTS = Path(__file__).parent
SRC = TESTS.parent / "src"


@pytest.fixture(autouse=True)
def in_tests_dir(monkeypatch):
    monkeypatch.chdir(TESTS)
    monkeypatch.delenv("BLASTRADIUS_MCP_ALLOW_ANY_PATH", raising=False)


def rpc(method, params=None, id=1):
    msg = {"jsonrpc": "2.0", "method": method}
    if id is not None:
        msg["id"] = id
    if params is not None:
        msg["params"] = params
    return msg


def call(name, arguments=None):
    reply = handle_message(rpc("tools/call", {"name": name, "arguments": arguments or {}}))
    assert reply["id"] == 1
    return reply.get("result", reply)


# ---------------------------------------------------------------- protocol


@pytest.mark.parametrize("asked", ["2025-06-18", "2025-03-26", "2024-11-05"])
def test_initialize_echoes_supported_version(asked):
    reply = handle_message(rpc("initialize", {"protocolVersion": asked, "capabilities": {}}))
    assert reply["result"]["protocolVersion"] == asked
    assert reply["result"]["capabilities"] == {"tools": {}}
    assert reply["result"]["serverInfo"] == {"name": "blastradius", "version": __version__}


def test_initialize_unknown_version_falls_back():
    reply = handle_message(rpc("initialize", {"protocolVersion": "1999-01-01"}))
    assert reply["result"]["protocolVersion"] == "2025-06-18"


def test_notifications_get_no_reply():
    assert handle_message(rpc("notifications/initialized", id=None)) is None
    assert handle_message(rpc("no/such/notification", id=None)) is None
    assert handle_line(json.dumps(rpc("notifications/initialized", id=None))) is None
    assert handle_line("") is None


def test_ping():
    assert handle_message(rpc("ping"))["result"] == {}


def test_tools_list():
    tools = handle_message(rpc("tools/list"))["result"]["tools"]
    assert [t["name"] for t in tools] == [
        "analyze_terraform_plan", "analyze_kubernetes", "analyze_cloudformation", "analyze_pulumi", "list_rules"]
    for t in tools:
        assert t["description"] and t["inputSchema"]["type"] == "object"
    by_name = {t["name"]: t["inputSchema"] for t in tools}
    assert by_name["analyze_kubernetes"]["required"] == []
    assert {"kustomize", "helm", "values", "set", "release", "namespace", "base_ref"} <= set(
        by_name["analyze_kubernetes"]["properties"])
    assert "base_live" in by_name["analyze_kubernetes"]["properties"]
    assert "fail_on" in by_name["analyze_terraform_plan"]["properties"]


def test_error_codes():
    assert json.loads(handle_line("{not json"))["error"]["code"] == -32700
    assert handle_message({"jsonrpc": "1.0", "method": "ping", "id": 1})["error"]["code"] == -32600
    assert handle_message({"jsonrpc": "2.0", "method": 5, "id": 1})["error"]["code"] == -32600
    assert handle_message("ping")["error"]["code"] == -32600
    assert handle_message(rpc("nope"))["error"]["code"] == -32601
    assert handle_message(rpc("nope", id="abc"))["id"] == "abc"
    assert handle_message(rpc("tools/call", {"name": "nope"}))["error"]["code"] == -32602
    assert handle_message(rpc("tools/call", {}))["error"]["code"] == -32602
    assert handle_message(rpc("tools/call", {"name": "analyze_pulumi", "arguments": {}}))["error"]["code"] == -32602
    assert handle_message(rpc("tools/call", {"name": "analyze_pulumi", "arguments": {"paths": "x"}}))["error"]["code"] == -32602
    assert handle_message(rpc("ping", [1]))["error"]["code"] == -32602
    assert json.loads(handle_line("[]"))["error"]["code"] == -32600


def test_batch_skips_notifications():
    out = json.loads(handle_line(json.dumps([rpc("ping"), rpc("notifications/initialized", id=None)])))
    assert len(out) == 1 and out[0]["result"] == {}


# ---------------------------------------------------------------- tools


def test_terraform_blocked_and_markdown():
    result = call("analyze_terraform_plan", {"paths": ["fixtures/terraform/rds_replace.json"],
                                                  "fail_on": "high", "no_config": True})
    assert "isError" not in result
    structured = result["structuredContent"]
    assert structured["max_severity"] == "critical"
    assert structured["blocked"] is True and structured["fail_on"] == "high"
    assert "TF001" in {f["rule_id"] for f in structured["findings"]}
    assert result["content"][0]["type"] == "text" and "TF001" in result["content"][0]["text"]


def test_terraform_not_blocked_without_fail_on_or_below_threshold():
    clean = call("analyze_terraform_plan", {"paths": ["fixtures/terraform/clean.json"], "fail_on": "low"})
    assert clean["structuredContent"]["blocked"] is False
    assert clean["structuredContent"]["max_severity"] is None
    risky = call("analyze_terraform_plan", {"paths": ["fixtures/terraform/rds_replace.json"], "no_config": True})
    assert risky["structuredContent"]["blocked"] is False and risky["structuredContent"]["fail_on"] is None


def test_terraform_ignore_and_directory():
    full = call("analyze_terraform_plan", {"paths": ["fixtures/terraform/sg_ssh_world.json"], "no_config": True})
    ids = {f["rule_id"] for f in full["structuredContent"]["findings"]}
    assert "TF010" in ids
    ignored = call("analyze_terraform_plan", {"paths": ["fixtures/terraform/sg_ssh_world.json"],
                                                    "ignore": ["TF010"], "no_config": True})
    assert "TF010" not in {f["rule_id"] for f in ignored["structuredContent"]["findings"]}
    many = call("analyze_terraform_plan", {"paths": ["fixtures/terraform"], "no_config": True})
    assert "isError" not in many and many["structuredContent"]["findings"]


def test_config_loaded_from_cwd_unless_no_config(tmp_path, monkeypatch):
    (tmp_path / ".blastradius.yml").write_text("ignore:\n  - TF010\n")
    (tmp_path / "plan.json").write_text((TESTS / "fixtures/terraform/sg_ssh_world.json").read_text())
    monkeypatch.chdir(tmp_path)
    with_cfg = call("analyze_terraform_plan", {"paths": ["plan.json"]})
    assert "TF010" not in {f["rule_id"] for f in with_cfg["structuredContent"]["findings"]}
    without = call("analyze_terraform_plan", {"paths": ["plan.json"], "no_config": True})
    assert "TF010" in {f["rule_id"] for f in without["structuredContent"]["findings"]}


def test_kubernetes_render_arguments(monkeypatch):
    from blastradius.kubernetes import render

    seen = []

    def fake_pair(opts):
        seen.append(opts)
        return [], [], ["rendered"]

    monkeypatch.setattr(render, "render_pair", fake_pair)
    result = call("analyze_kubernetes", {"helm": "fixtures/render/helm/v1", "values": ["fixtures/render/helm/v1/values.yaml"],
                                         "set": ["a=b"], "release": "r", "namespace": "n", "base_ref": "main"})
    assert "isError" not in result and result["structuredContent"]["notes"] == ["rendered"]
    opts = seen[0]
    assert (opts.helm, opts.values, opts.sets, opts.release, opts.namespace, opts.base_ref) == (
        "fixtures/render/helm/v1", ["fixtures/render/helm/v1/values.yaml"], ["a=b"], "r", "n", "main")
    call("analyze_kubernetes", {"kustomize": "fixtures/render/kustomize/v1"})
    assert seen[1].kustomize == "fixtures/render/kustomize/v1" and seen[1].helm is None


def test_kubernetes_render_argument_errors():
    for arguments in ({}, {"base": "a"}, {"kustomize": "a", "base": "b"}, {"helm": "a", "base_live": True},
                      {"base": "a", "head": "b", "set": ["k=v"]}, {"kustomize": "a", "set": "k=v"}):
        reply = handle_message(rpc("tools/call", {"name": "analyze_kubernetes", "arguments": arguments}))
        assert reply["error"]["code"] == -32602, arguments
    # render-time problems are tool errors, not protocol errors
    both = call("analyze_kubernetes", {"kustomize": "a", "helm": "b"})
    assert both["isError"] is True and "cannot be combined" in both["content"][0]["text"]
    values = call("analyze_kubernetes", {"kustomize": "a", "values": ["v.yaml"]})
    assert values["isError"] is True and "only apply with --helm" in values["content"][0]["text"]
    outside = call("analyze_kubernetes", {"helm": "../outside"})
    assert outside["isError"] is True and "outside the server working directory" in outside["content"][0]["text"]
    outside_values = call("analyze_kubernetes", {"helm": "fixtures", "values": ["../../x.yaml"]})
    assert outside_values["isError"] is True


def test_kubernetes():
    result = call("analyze_kubernetes", {"base": "fixtures/kubernetes/privileged_added/base",
                                         "head": "fixtures/kubernetes/privileged_added/head", "fail_on": "high"})
    assert "K8S010" in {f["rule_id"] for f in result["structuredContent"]["findings"]}
    assert result["structuredContent"]["blocked"] is True
    live = call("analyze_kubernetes", {"base": "fixtures/kubernetes-live/live.yaml", "head": "fixtures/kubernetes-live/head.yaml",
                                       "base_live": True})
    assert "isError" not in live
    ssa = call("analyze_kubernetes", {"base": "fixtures/kubernetes-live/ssa-live.yaml",
                                      "head": "fixtures/kubernetes-live/ssa-head.yaml",
                                      "base_live": True, "field_manager": "kustomize-controller", "fail_on": "high"})
    assert "isError" not in ssa and ssa["structuredContent"]["blocked"] is False


def test_cloudformation():
    result = call("analyze_cloudformation", {"path": "fixtures/cloudformation/rds_engine_replace.json", "fail_on": "critical"})
    assert result["structuredContent"]["findings"]
    assert result["structuredContent"]["blocked"] is (result["structuredContent"]["max_severity"] == "critical")


def test_pulumi():
    result = call("analyze_pulumi", {"paths": ["fixtures/pulumi/rds_replace.json"], "fail_on": "high"})
    assert any(f["rule_id"].startswith("PUL") for f in result["structuredContent"]["findings"])
    assert result["structuredContent"]["blocked"] is True


def test_list_rules():
    result = call("list_rules")
    rules = result["structuredContent"]["rules"]
    assert {r["id"] for r in rules} >= {"TF001", "K8S020", "CFN005", "PUL001"}
    assert all(r["severity"] and r["category"] and r["description"] for r in rules)
    assert "TF001" in result["content"][0]["text"]


def test_rule_index_covers_every_rule_id_in_source():
    used = set()
    for path in (SRC / "blastradius").rglob("*.py"):
        used |= set(re.findall(r"[\"']((?:TF|K8S|CFN|PUL)\d{3})[\"']", path.read_text()))
    documented = {rid for rid, _, _ in RULES}
    assert used <= documented, sorted(used - documented)
    assert len(documented) == len(RULES)


def test_tool_names_unique():
    assert len({t["name"] for t in TOOLS}) == len(TOOLS)


# ---------------------------------------------------------------- errors and path restriction


def test_missing_file_is_tool_error():
    result = call("analyze_terraform_plan", {"paths": ["fixtures/terraform/missing.json"]})
    assert result["isError"] is True
    text = result["content"][0]["text"]
    assert text.startswith("blastradius: error:") and "\n" not in text


def test_invalid_json_is_tool_error(tmp_path, monkeypatch):
    (tmp_path / "bad.json").write_text("{nope")
    monkeypatch.chdir(tmp_path)
    for tool, args in (("analyze_terraform_plan", {"paths": ["bad.json"]}), ("analyze_cloudformation", {"path": "bad.json"}),
                       ("analyze_pulumi", {"paths": ["bad.json"]})):
        assert call(tool, args)["isError"] is True


def test_invalid_config_is_tool_error(tmp_path, monkeypatch):
    (tmp_path / ".blastradius.yml").write_text("fail_on: [")
    (tmp_path / "plan.json").write_text((TESTS / "fixtures/terraform/clean.json").read_text())
    monkeypatch.chdir(tmp_path)
    assert call("analyze_terraform_plan", {"paths": ["plan.json"]})["isError"] is True
    assert "isError" not in call("analyze_terraform_plan", {"paths": ["plan.json"], "no_config": True})


def test_bad_fail_on_is_tool_error():
    result = call("analyze_terraform_plan", {"paths": ["fixtures/terraform/clean.json"], "fail_on": "severe"})
    assert result["isError"] is True


def test_path_escape_refused(tmp_path, monkeypatch):
    outside = tmp_path / "outside.json"
    outside.write_text((TESTS / "fixtures/terraform/clean.json").read_text())
    work = tmp_path / "work"
    work.mkdir()
    (work / "link.json").symlink_to(outside)
    monkeypatch.chdir(work)
    for p in ("../outside.json", str(outside), "link.json", "-"):
        result = call("analyze_terraform_plan", {"paths": [p]})
        assert result["isError"] is True, p
        assert "findings" not in json.dumps(result.get("structuredContent", {}))
    assert call("analyze_kubernetes", {"base": "../outside.json", "head": "link.json"})["isError"] is True
    assert call("analyze_cloudformation", {"path": "/etc/hosts"})["isError"] is True


def test_allow_any_path_env(tmp_path, monkeypatch):
    outside = tmp_path / "outside.json"
    outside.write_text((TESTS / "fixtures/terraform/clean.json").read_text())
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    monkeypatch.setenv("BLASTRADIUS_MCP_ALLOW_ANY_PATH", "1")
    assert "isError" not in call("analyze_terraform_plan", {"paths": [str(outside)]})


def test_secrets_stay_redacted():
    result = call("analyze_terraform_plan", {"paths": ["fixtures/terraform/sensitive_db.json"], "no_config": True})
    assert "isError" not in result
    blob = json.dumps(result)
    assert "SuperSecretPassw0rd" not in blob and "fixture-old-password-value" not in blob


# ---------------------------------------------------------------- end to end


def test_stdio_end_to_end():
    env = {**os.environ, "PYTHONPATH": str(SRC)}
    env.pop("BLASTRADIUS_MCP_ALLOW_ANY_PATH", None)
    proc = subprocess.Popen([sys.executable, "-m", "blastradius.cli", "mcp"], cwd=TESTS, env=env, text=True,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    messages = [
        rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                              "clientInfo": {"name": "t", "version": "0"}}, id=1),
        rpc("notifications/initialized", id=None),
        rpc("tools/list", id=2),
        rpc("tools/call", {"name": "analyze_terraform_plan",
                           "arguments": {"paths": ["fixtures/terraform/rds_replace.json"], "fail_on": "high"}}, id=3),
    ]
    out, err = proc.communicate("".join(json.dumps(m) + "\n" for m in messages) + "garbage\n", timeout=60)
    assert proc.returncode == 0
    lines = [json.loads(line) for line in out.splitlines()]
    # initialize, tools/list, tools/call, parse error: the notification got no reply
    assert [r["id"] for r in lines] == [1, 2, 3, None]
    assert lines[0]["result"]["serverInfo"]["name"] == "blastradius"
    assert len(lines[1]["result"]["tools"]) == 5
    assert lines[2]["result"]["structuredContent"]["blocked"] is True
    assert lines[3]["error"]["code"] == -32700
    assert "serving on stdio" in err
