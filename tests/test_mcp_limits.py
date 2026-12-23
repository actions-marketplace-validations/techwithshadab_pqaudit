"""What the MCP server refuses to read and refuses to connect to."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import socket

import pytest

from pqaudit import mcpguard
from pqaudit.cli import main
from pqaudit.mcp import (
    MCP_PROTOCOL_VERSION,
    MCP_TOOLS,
    SUPPORTED_MCP_PROTOCOL_VERSIONS,
    handle_mcp_request,
    serve_mcp_stdio,
)
from pqaudit.mcpguard import MCPAccess, blocked_address_kind
from pqaudit.policy import COMPLIANCE_POLICIES


def _call(tool: str, arguments: dict, access: MCPAccess | None) -> tuple[bool, dict]:
    response = handle_mcp_request(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": arguments}},
        access,
    )
    assert response is not None
    result = response["result"]
    return result["isError"], json.loads(result["content"][0]["text"])


@pytest.fixture
def tree(tmp_path, monkeypatch):
    inside, outside = tmp_path / "project", tmp_path / "elsewhere"
    inside.mkdir()
    outside.mkdir()
    (inside / "nginx.conf").write_text("ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519;\n", encoding="utf-8")
    (outside / "nginx.conf").write_text("ssl_ecdh_curve X25519;\n", encoding="utf-8")
    (outside / "bom.json").write_text('{"bomFormat": "CycloneDX", "components": []}', encoding="utf-8")
    monkeypatch.chdir(inside)
    return inside, outside


PATH_TOOLS = [
    ("audit_path", lambda p: {"path": p}),
    ("generate_remediation_patches", lambda p: {"path": p}),
    ("enrich_sbom", lambda p: {"sbom_path": p}),
    ("analyze_pcap", lambda p: {"pcap_path": p}),
    ("aggregate_portfolio", lambda p: {"paths": [p]}),
    ("verify_fix", lambda p: {"path": p}),
    ("evaluate_policy", lambda p: {"policy": "eu-pqc", "path": p}),
]


@pytest.mark.parametrize(("tool", "arguments"), PATH_TOOLS, ids=[t for t, _ in PATH_TOOLS])
def test_every_file_tool_is_kept_inside_the_start_folder(tree, tool, arguments):
    _inside, outside = tree
    access = MCPAccess.for_server()
    for escape in (str(outside / "bom.json"), "../elsewhere/bom.json", "/etc"):
        is_error, body = _call(tool, arguments(escape), access)
        assert is_error and "outside the folders" in body["error"], (tool, escape)


def test_every_tool_that_takes_a_path_is_covered_above():
    takes_path = {
        t["name"] for t in MCP_TOOLS if any("path" in name for name in t["inputSchema"].get("properties", {}))
    }
    assert takes_path == {name for name, _ in PATH_TOOLS}


def test_start_folder_and_root_folders_work(tree):
    _inside, outside = tree
    access = MCPAccess.for_server()
    assert _call("audit_path", {"path": "."}, access)[0] is False
    assert _call("audit_path", {"path": "nginx.conf"}, access)[0] is False
    assert _call("audit_path", {"path": str(outside)}, access)[0] is True
    assert _call("audit_path", {"path": str(outside)}, MCPAccess.for_server([outside]))[0] is False


def test_the_portfolio_baseline_is_checked_too(tree):
    inside, outside = tree
    (inside / "r.json").write_text("{}", encoding="utf-8")
    is_error, body = _call(
        "aggregate_portfolio",
        {"paths": ["r.json"], "baseline_path": str(outside / "bom.json")},
        MCPAccess.for_server(),
    )
    assert is_error and "outside the folders" in body["error"]


def test_the_report_a_fix_is_compared_with_is_checked_too(tree):
    _inside, outside = tree
    arguments = {"path": "nginx.conf", "baseline_path": str(outside / "bom.json")}
    is_error, body = _call("verify_fix", arguments, MCPAccess.for_server())
    assert is_error and "outside the folders" in body["error"]


@pytest.mark.parametrize("target", ["127.0.0.1:1", "ssh://127.0.0.1:1", "ssh://localhost", "169.254.169.254"])
def test_the_new_probing_tools_refuse_private_addresses(monkeypatch, target):
    def no_connections(*_args, **_kwargs):
        raise AssertionError("the probe opened a connection")

    monkeypatch.setattr(socket, "create_connection", no_connections)
    access = MCPAccess.for_server()
    for tool, arguments in (
        ("verify_fix", {"target": target}),
        ("evaluate_policy", {"policy": "eu-pqc", "targets": [target]}),
    ):
        is_error, body = _call(tool, arguments, access)
        assert is_error and "does not probe" in body["error"], tool


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs symlinks")
def test_symlinks_do_not_lead_out(tree):
    inside, outside = tree
    (inside / "link").symlink_to(outside)
    (inside / "reports").mkdir()
    (inside / "reports" / "bom.json").symlink_to(outside / "bom.json")
    access = MCPAccess.for_server()
    assert _call("audit_path", {"path": "link"}, access)[0] is True
    assert _call("aggregate_portfolio", {"paths": ["reports"]}, access)[0] is True


def test_starting_in_the_root_of_the_disk_does_not_open_the_whole_disk(tree, monkeypatch):
    inside, _outside = tree
    monkeypatch.chdir(Path(inside.anchor))
    is_error, body = _call("audit_path", {"path": str(inside)}, MCPAccess.for_server())
    assert is_error and "--root" in body["error"]
    assert _call("audit_path", {"path": str(inside)}, MCPAccess.for_server([inside]))[0] is False


@pytest.mark.parametrize(
    "address",
    ["127.0.0.1", "127.8.8.8", "::1", "10.0.0.5", "172.16.0.1", "192.168.1.1", "100.64.0.1", "169.254.169.254",
     "fe80::1", "fd00:ec2::254", "168.63.129.16", "100.100.100.200", "0.0.0.0", "::", "224.0.0.1", "255.255.255.255",
     "::ffff:127.0.0.1", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "2002:7f00:1::", "::7f00:1"],
)  # fmt: skip
def test_non_public_addresses_are_recognised(address):
    assert blocked_address_kind(address) is not None


@pytest.mark.parametrize("address", ["1.1.1.1", "140.82.112.3", "2606:4700::6810:84e5", "64:ff9b::101:101"])
def test_public_addresses_are_allowed(address):
    assert blocked_address_kind(address) is None


@pytest.mark.parametrize("tool", ["probe_tls", "probe_ssh"])
@pytest.mark.parametrize("target", ["127.0.0.1:1", "localhost:1", "[::1]:1", "2130706433:1", "0x7f.1:1"])
def test_probes_refuse_this_machine_before_connecting(monkeypatch, tool, target):
    def no_connections(*_args, **_kwargs):
        raise AssertionError("the probe opened a connection")

    monkeypatch.setattr(socket, "create_connection", no_connections)
    is_error, body = _call(tool, {"target": target}, MCPAccess.for_server())
    # Resolvers differ on the odd spellings: some refuse them, the rest say loopback.
    # Either way no connection may be opened.
    assert is_error and "opened a connection" not in body["error"]
    if target in ("127.0.0.1:1", "localhost:1"):
        assert "loopback" in body["error"] and "--allow-private" in body["error"]


def _resolves_to(monkeypatch, *answers: str) -> list[str]:
    """Answer DNS lookups in turn, repeating the last answer, and record connections."""
    queue = list(answers)
    connected: list[str] = []

    def getaddrinfo(_host, port, *_args, **_kwargs):
        address = queue.pop(0) if len(queue) > 1 else queue[0]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, port)) for a in address.split(",")]

    def create_connection(address, *_args, **_kwargs):
        connected.append(address[0])
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr(mcpguard.socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(socket, "create_connection", create_connection)
    return connected


@pytest.mark.parametrize("tool", ["probe_tls", "probe_ssh"])
def test_a_public_name_that_points_inside_is_refused(monkeypatch, tool):
    for answer in ("169.254.169.254", "1.1.1.1,10.0.0.5"):
        connected = _resolves_to(monkeypatch, answer)
        is_error, body = _call(tool, {"target": "innocent.example"}, MCPAccess.for_server())
        assert is_error and "innocent.example resolves to" in body["error"]
        assert answer.split(",")[-1] not in body["error"]  # do not hand internal DNS answers to the agent
        assert connected == []


@pytest.mark.parametrize("tool", ["probe_tls", "probe_ssh"])
def test_a_name_that_changes_its_answer_cannot_move_the_connection(monkeypatch, tool):
    connected = _resolves_to(monkeypatch, "1.1.1.1", "127.0.0.1")
    _call(tool, {"target": "rebinding.example"}, MCPAccess.for_server())
    assert connected and set(connected) == {"1.1.1.1"}


def test_allow_private_turns_the_address_check_off(monkeypatch):
    connected = _resolves_to(monkeypatch, "127.0.0.1")
    _call("probe_ssh", {"target": "127.0.0.1"}, MCPAccess.for_server(allow_private=True))
    assert connected == ["127.0.0.1"]


def test_the_stdio_server_always_applies_limits(tree):
    _inside, outside = tree
    request = {
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "audit_path", "arguments": {"path": str(outside)}},
    }  # fmt: skip
    out = io.StringIO()
    serve_mcp_stdio(stdin=io.StringIO(json.dumps(request) + "\n"), stdout=out)
    assert json.loads(out.getvalue())["result"]["isError"] is True
    out = io.StringIO()
    serve_mcp_stdio(stdin=io.StringIO(json.dumps(request) + "\n"), stdout=out, roots=[outside])
    assert json.loads(out.getvalue())["result"]["isError"] is False


def test_a_root_that_does_not_exist_stops_the_server(tree, capsys):
    assert main(["mcp", "--root", "no-such-folder"]) == 2
    assert "not a folder" in capsys.readouterr().err


def test_malformed_requests_get_an_error_and_do_not_stop_the_server():
    lines = [
        {"jsonrpc": "2.0", "id": 1, "method": 5},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": [1]},
        {"jsonrpc": "2.0", "id": 3, "method": "initialize", "params": {"protocolVersion": ["2024-11-05"]}},
        {"jsonrpc": "2.0", "id": 4, "method": "ping"},
    ]
    out = io.StringIO()
    serve_mcp_stdio(stdin=io.StringIO("".join(json.dumps(line) + "\n" for line in lines)), stdout=out)
    replies = {r["id"]: r for r in map(json.loads, out.getvalue().splitlines())}
    assert replies[1]["error"]["code"] == -32600
    assert replies[2]["error"]["code"] == -32602
    assert replies[3]["result"]["protocolVersion"] == MCP_PROTOCOL_VERSION
    assert replies[4]["result"] == {}


def test_unknown_protocol_versions_are_answered_with_the_newest_supported_one():
    assert MCP_PROTOCOL_VERSION == max(SUPPORTED_MCP_PROTOCOL_VERSIONS)


def test_tool_descriptions_name_every_policy_pack():
    # Three descriptions used to list the packs by hand and had missed the two newest.
    by_name = {t["name"]: t for t in MCP_TOOLS}
    texts = [
        by_name["audit_path"]["inputSchema"]["properties"]["policy"]["description"],
        by_name["analyze_pcap"]["inputSchema"]["properties"]["policy"]["description"],
        by_name["list_compliance_policies"]["description"],
    ]
    for policy_id in COMPLIANCE_POLICIES:
        for text in texts:
            assert policy_id in text
