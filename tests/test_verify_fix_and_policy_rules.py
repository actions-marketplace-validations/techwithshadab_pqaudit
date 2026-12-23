"""verify-fix, the one reason a server has no hybrid, and policy results rule by rule."""

import json
from pathlib import Path

import pytest

from pqaudit import AuditReport, scan_environment
from pqaudit.cli import main
from pqaudit.hybridgap import BLOCKED, NO_TLS13, NOT_OFFERED, NOT_PREFERRED, TOO_OLD, UNKNOWN, ssh_gap, tls_gap
from pqaudit.mcp import handle_mcp_request
from pqaudit.policy import COMPLIANCE_POLICIES, evaluate_policy, list_policies
from pqaudit.policyrules import POLICY_RULES
from pqaudit.report import render_markdown, render_text
from pqaudit.risk import build_remediation_plan
from pqaudit.ssh import SSHProbeResult, discoveries_from_ssh_probe
from pqaudit.tls import TLSProbeResult, discoveries_from_tls_probe
from pqaudit import verify
from pqaudit.verify import FIXED, NOT_CHECKED, NOT_FIXED, verify_host, verify_path


def tls_probe(**given) -> TLSProbeResult:
    base = dict(
        host="example.org", port=443, protocol="TLSv1.3", cipher_name="TLS_AES_256_GCM_SHA384", cipher_bits=256,
        cert_subject=None, cert_not_after=None, cert_key_algorithm=None, cert_key_bits=None, cert_sig_hash=None,
        negotiated_group="X25519", pq_status="not_found",
    )  # fmt: skip
    return TLSProbeResult(**{**base, **given})


HYBRID = {"negotiated_group": "X25519MLKEM768", "pq_status": "negotiated", "hybrid_pqc_supported": True}


# -- one root cause ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("given", "code"),
    [
        ({}, NOT_OFFERED),
        ({"pq_status": "supported_not_preferred", "pq_group_supported": "X25519MLKEM768"}, NOT_PREFERRED),
        ({"pq_status": "blocked", "middlebox_intolerance": True}, BLOCKED),
        # A blocked message hides everything behind it, so it goes first.
        ({"pq_status": "blocked", "middlebox_intolerance": True, "server_software": "Apache OpenSSL/1.1.1"}, BLOCKED),
        ({"protocol": "TLSv1.2", "negotiated_group": None}, NO_TLS13),
        ({"server_software": "Apache/2.4.58 (Unix) OpenSSL/3.0.13"}, TOO_OLD),
        ({"server_software": "Apache/2.4.66 (Unix) OpenSSL/3.5.6"}, NOT_OFFERED),
        ({"server_software": "Apache/2.4.70 (Unix) OpenSSL/4.0.1"}, NOT_OFFERED),
        ({"pq_status": "unknown"}, UNKNOWN),
    ],
)
def test_every_tls_server_without_hybrid_gets_one_cause(given, code):
    gap = tls_probe(**given).hybrid_gap
    assert gap is not None and gap.code == code and gap.cause and gap.fix


def test_no_cause_for_a_server_with_hybrid_or_without_an_answer():
    assert tls_probe(**HYBRID).hybrid_gap is None
    assert tls_probe(error="refused").hybrid_gap is None
    assert tls_probe(**HYBRID).to_dict()["hybrid_gap"] is None
    assert tls_probe().to_dict()["hybrid_gap"]["code"] == NOT_OFFERED


@pytest.mark.parametrize(
    ("banner", "algorithms", "code", "says"),
    [
        ("SSH-2.0-OpenSSH_8.4p1", (), TOO_OLD, "upgrade to OpenSSH 9.9 or newer"),
        ("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3", (), TOO_OLD, "sntrup761x25519-sha512@openssh.com"),
        ("SSH-2.0-OpenSSH_9.6p1", ("sntrup761x25519-sha512@openssh.com",), TOO_OLD, "9.9"),
        ("SSH-2.0-OpenSSH_10.2", (), NOT_OFFERED, "KexAlgorithms ^mlkem768x25519-sha256"),
        ("SSH-2.0-OpenSSH_for_Windows_9.5", (), TOO_OLD, "9.9"),
        ("SSH-2.0-dropbear_2022.83", (), NOT_OFFERED, "mlkem768x25519-sha256"),
        (None, (), NOT_OFFERED, "mlkem768x25519-sha256"),
    ],
)
def test_every_ssh_server_without_mlkem_gets_one_cause(banner, algorithms, code, says):
    gap = ssh_gap(banner=banner, mlkem=False, post_quantum=algorithms)
    assert gap is not None and gap.code == code and says in gap.fix


def test_ssh_with_mlkem_has_no_gap():
    assert ssh_gap(banner="SSH-2.0-OpenSSH_10.2", mlkem=True, post_quantum=("mlkem768x25519-sha256",)) is None


def test_advice_fits_the_server():
    def advice(server):
        return tls_gap(protocol="TLSv1.3", hybrid=False, blocked=False, supported_group=None, determined=True, server=server).fix

    assert "pqaudit remediate" in advice("Nginx") and "2.10" in advice("Caddy") and "1.40" in advice("Envoy")
    assert "OpenSSL 3.5" in advice(None) and "OpenSSL 3.5" in advice("made up")


def test_what_a_server_calls_itself_cannot_steer_the_terminal():
    from pqaudit.tls import _detect_server

    class Reply:
        def settimeout(self, _):
            pass

        def sendall(self, _):
            pass

        def recv(self, _):
            return b"HTTP/1.1 200 OK\r\nServer: Apache/2.4 \x1b[2J\x07OpenSSL/3.0.13" + b"x" * 900 + b"\r\n\r\n"

    hint, software = _detect_server(Reply(), "h")
    assert hint == "Apache" and "\x1b" not in software and "OpenSSL/3.0.13" in software and len(software) <= 200


def report_with(tls=(), ssh=(), items=()):
    found = list(items)
    for probe in tls:
        found += discoveries_from_tls_probe(probe)
    for probe in ssh:
        found += discoveries_from_ssh_probe(probe)
    return AuditReport(
        environment=scan_environment(), data_lifetime_years=5.0, quantum_horizon_years=10.0,
        plan=build_remediation_plan(found), tls_probes=tuple(tls), ssh_probes=tuple(ssh),
    )  # fmt: skip


def test_reports_show_the_cause():
    report = report_with([tls_probe()], [SSHProbeResult("h", 22, "SSH-2.0-OpenSSH_8.0")])
    for text in (render_text(report), render_markdown(report)):
        assert "turned down every hybrid group" in text and "runs OpenSSH 8.0" in text


# -- verify-fix --------------------------------------------------------------------------------------

BEFORE = "server {\n  ssl_protocols TLSv1 TLSv1.2;\n  ssl_ecdh_curve X25519;\n}\n"
AFTER = "server {\n  ssl_protocols TLSv1.3 TLSv1.2;\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n}\n"


def test_a_file_before_and_after(tmp_path):
    path = tmp_path / "nginx.conf"
    path.write_text(BEFORE, encoding="utf-8")
    check = verify_path(path)
    assert check.status == NOT_FIXED and {f.primitive for f in check.open} == {"SHA-1", "X25519"}
    path.write_text(AFTER, encoding="utf-8")
    assert verify_path(path).status == FIXED


def test_one_algorithm_at_a_time(tmp_path):
    path = tmp_path / "app.py"
    path.write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    assert verify_path(path, primitive="sha1").status == FIXED
    assert verify_path(path, primitive="MD5").status == NOT_FIXED


@pytest.mark.parametrize(("name", "size", "says"), [("notes.odt", 10, "this kind of file"), ("big.py", 2_000_000, "larger")])
def test_a_file_that_is_not_read_is_never_called_fixed(tmp_path, name, size, says):
    path = tmp_path / name
    path.write_text("#" * size, encoding="utf-8")
    check = verify_path(path)
    assert check.status == NOT_CHECKED and says in check.summary


def test_a_test_file_is_read_when_it_is_named(tmp_path):
    path = tmp_path / "tests" / "test_a.py"
    path.parent.mkdir()
    path.write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    assert verify_path(path).status == NOT_FIXED


def audit_json(folder: Path, target: Path) -> dict:
    assert main(["audit", "--no-env", "--path", str(folder), "--format", "json", "--output", str(target)]) == 0
    return json.loads(target.read_text(encoding="utf-8"))


def test_against_an_earlier_report(tmp_path, capsys):
    project = tmp_path / "project"
    (project / "infra").mkdir(parents=True)
    conf = project / "infra" / "nginx.conf"
    conf.write_text(BEFORE, encoding="utf-8")
    (project / "app.py").write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    before = audit_json(project, tmp_path / "before.json")
    conf.write_text("# moved down\n" + AFTER, encoding="utf-8")
    check = verify_path(conf, before=before)
    assert check.status == FIXED and {f.primitive for f in check.gone} == {"SHA-1", "X25519"}
    whole = verify_path(project, before=before)
    assert whole.status == NOT_FIXED and [f.primitive for f in whole.open] == ["MD5"] and len(whole.gone) == 2
    other = project / "other.conf"
    other.write_text(AFTER, encoding="utf-8")
    assert verify_path(other, before=before).status == NOT_CHECKED, "the report says nothing about this file"
    capsys.readouterr()
    assert main(["verify-fix", "--path", str(conf), "--baseline", str(tmp_path / "before.json"), "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["checks"][0]["status"] == "fixed"


def test_a_report_cannot_make_it_look_outside_the_folder(tmp_path):
    entry = {"priority": "P0", "discovery": {"source": "config", "location": "/etc/hostname", "detail": "x", "finding": {"primitive": "MD5"}}}
    for location in ("/etc/hostname", "../../../../etc/hostname", ""):
        entry["discovery"]["location"] = location
        assert verify_path(tmp_path, before={"remediation_plan": [entry, 1, {"discovery": 2}]}).gone == ()


def test_servers(monkeypatch):
    answers = {"probe": tls_probe()}
    monkeypatch.setattr(
        verify, "discover_tls_endpoint",
        lambda target, **_: (answers["probe"], discoveries_from_tls_probe(answers["probe"])),
    )  # fmt: skip
    check = verify_host("example.org")
    assert check.status == NOT_FIXED and check.hybrid_gap.code == NOT_OFFERED and check.target == "example.org:443"
    answers["probe"] = tls_probe(**HYBRID)
    assert verify_host("example.org").status == FIXED
    answers["probe"] = tls_probe(**HYBRID, cert_key_algorithm="rsa", cert_expired=True, cert_days_remaining=-3)
    assert verify_host("example.org").status == NOT_FIXED, "an expired certificate cannot wait"
    answers["probe"] = tls_probe(error="timed out")
    check = verify_host("example.org")
    assert check.status == NOT_CHECKED and "timed out" in check.summary


def test_exit_codes(tmp_path, capsys):
    good, bad = tmp_path / "a.conf", tmp_path / "b.conf"
    good.write_text(AFTER, encoding="utf-8")
    bad.write_text(BEFORE, encoding="utf-8")
    assert main(["verify-fix", "--path", str(good)]) == 0
    assert main(["verify-fix", "--path", str(good), "--path", str(bad)]) == 1
    assert main(["verify-fix", "--path", str(good), "--host", "127.0.0.1:1"]) == 2
    assert main(["verify-fix"]) == 2 and main(["verify-fix", "--path", str(tmp_path / "none")]) == 2
    assert "not fixed" in capsys.readouterr().out


# -- what a fixed config looks like to the audit --------------------------------------------------------


def test_the_audit_does_not_ask_for_what_is_already_done(tmp_path):
    """A list with hybrid first used to be P0 or P1, with the advice to turn hybrid on."""
    (tmp_path / "nginx.conf").write_text(AFTER + "ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;\n", encoding="utf-8")
    from pqaudit import scan_path

    plan = {e.item.finding.primitive: e for e in build_remediation_plan(scan_path(tmp_path), data_lifetime_years=15)}
    assert plan["X25519"].priority.value == plan["ECDH"].priority.value == "P3"
    assert "Nothing to do now" in plan["X25519"].next_step and not plan["X25519"].hndl_at_risk
    assert plan["RSA"].priority.value == "P2" and "follows the server's certificate" in plan["RSA"].next_step
    (tmp_path / "nginx.conf").write_text("ssl_ecdh_curve X25519:X25519MLKEM768;\n", encoding="utf-8")
    plan = {e.item.finding.primitive: e for e in build_remediation_plan(scan_path(tmp_path), data_lifetime_years=15)}
    assert plan["X25519"].priority.value == "P0", "classical first means classical is used"


def test_rsa_key_exchange_is_not_mistaken_for_authentication(tmp_path):
    """TLS_RSA_WITH_... sends the key under RSA, so what was recorded can be decrypted later."""
    from pqaudit import scan_path

    (tmp_path / "Caddyfile").write_text("a {\n  tls {\n    ciphers TLS_RSA_WITH_AES_256_GCM_SHA384\n  }\n}\n", encoding="utf-8")
    plan = {e.item.finding.primitive: e for e in build_remediation_plan(scan_path(tmp_path), data_lifetime_years=15)}
    assert plan["RSA"].priority.value == "P0" and plan["RSA"].hndl_at_risk


# -- policies ----------------------------------------------------------------------------------------


def test_every_rule_has_a_source_and_every_result_has_a_rule():
    assert set(POLICY_RULES) == set(COMPLIANCE_POLICIES)
    for rules in POLICY_RULES.values():
        assert len({r.rule for r in rules}) == len(rules)
        for rule in rules:
            assert rule.asks and rule.source and rule.url.startswith("https://") and rule.basis in ("policy", "pqaudit")
    for listed in list_policies():
        assert len(listed["rules"]) == len(POLICY_RULES[listed["policy_id"]])


@pytest.mark.parametrize("policy", sorted(COMPLIANCE_POLICIES))
def test_every_violation_belongs_to_a_described_rule(tmp_path, policy):
    from pqaudit import scan_path

    (tmp_path / "a.py").write_text(
        "import hashlib\nfrom cryptography.hazmat.primitives.asymmetric import rsa, ec, x25519\n"
        "hashlib.md5(b'x')\nrsa.generate_private_key(65537, 1024)\nec.generate_private_key(ec.SECP256R1())\n"
        "x25519.X25519PrivateKey.generate()\n",
        encoding="utf-8",
    )
    (tmp_path / "nginx.conf").write_text("ssl_ecdh_curve X25519;\nssl_ciphers AES128-SHA256;\n", encoding="utf-8")
    report = report_with([tls_probe(cert_key_algorithm="rsa", cert_expired=True)], [SSHProbeResult("h", 22, None)], scan_path(tmp_path))
    result = evaluate_policy(report, policy)
    known = {r.rule for r in POLICY_RULES[policy]}
    assert {v.rule for v in (*result.violations, *result.warnings)} <= known
    assert sum(r.count for r in result.rules if r.result == "fail") == len(result.violations)
    assert result.passed is not any(r.result == "fail" for r in result.rules)
    shown = render_text(report.__class__(**{**report.__dict__, "policy_evaluation": result}))
    assert "Policy Rules" in shown and result.rules[0].rule.source in shown


def test_a_rule_without_a_probe_is_not_called_passed():
    rules = {r.rule.rule: r.result for r in evaluate_policy(report_with(), "eo-14412").rules}
    assert rules["EO-14412_TLS_HYBRID_REQUIRED"] == rules["EO-14412_SSH_PQ_KEX_REQUIRED"] == "not_checked"
    rules = {r.rule.rule: r.result for r in evaluate_policy(report_with([tls_probe(error="x")]), "eo-14412").rules}
    assert rules["EO-14412_TLS_HYBRID_REQUIRED"] == "not_checked"
    rules = {r.rule.rule: r.result for r in evaluate_policy(report_with([tls_probe(**HYBRID)]), "eo-14412").rules}
    assert rules["EO-14412_TLS_HYBRID_REQUIRED"] == "pass"


# -- the same through MCP ------------------------------------------------------------------------------


def call(name, arguments):
    reply = handle_mcp_request(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}}
    )
    return reply["result"]["isError"], json.loads(reply["result"]["content"][0]["text"])


def test_mcp_tools(tmp_path):
    path = tmp_path / "nginx.conf"
    path.write_text(BEFORE, encoding="utf-8")
    failed, body = call("verify_fix", {"path": str(path)})
    assert not failed and body["status"] == "not_fixed"
    assert call("verify_fix", {})[0] and call("verify_fix", {"path": "x", "target": "y"})[0]
    failed, body = call("evaluate_policy", {"policy": "cnsa", "path": str(path)})
    assert not failed and body["passed"] is False and body["policy_id"] == "cnsa-2.0"
    assert {"rule", "result", "asks", "basis", "source", "url", "count"} == set(body["rules"][0])
    failed, body = call("evaluate_policy", {"policy": "eu", "targets": ["127.0.0.1:1"]})
    assert not failed and body["unreachable"][0]["target"] == "127.0.0.1:1"
    for wrong in ({"policy": "none", "path": "."}, {"policy": "eu"}, {"policy": "eu", "targets": ["a"] * 11}, {"policy": "eu", "targets": "a"}):
        assert call("evaluate_policy", wrong)[0], wrong
    failed, body = call("generate_remediation_patches", {"path": str(path)})
    assert body["patches"][0]["needs"] and body["manual_steps"] == []
    assert path.read_text(encoding="utf-8") == BEFORE, "nothing is changed through MCP"
