"""What the patches write: as little as they can, and nothing that locks a client or a server out."""

import json
import re

import pytest

from pqaudit.iacfix import manual_steps, read_elb_policy
from pqaudit.remediate import detect_config_type, generate_config_patch, generate_remediation_patches, recipes_for


GROUPS = "X25519MLKEM768:X25519:prime256v1:secp384r1"


def patched(name: str, text: str, recipe: int = 0) -> str:
    kind = detect_config_type(name, text)
    patch = generate_config_patch(text, name, recipe=recipes_for(kind)[recipe])
    if patch is None:
        return text
    again = generate_config_patch(patch.patched_text, name, recipe=recipes_for(kind)[recipe])
    assert again is None, f"a second run changes the file again: {again.changes}"
    return patch.patched_text


# -- nginx -------------------------------------------------------------------------------------


def test_nginx_server_block_on_one_line():
    text = patched("site.conf", "server { listen 443 ssl; ssl_protocols TLSv1.1; }\n")
    assert text == f"server {{ listen 443 ssl; ssl_protocols TLSv1.3 TLSv1.2; ssl_ecdh_curve {GROUPS}; }}\n"


def test_nginx_new_line_gets_the_indent_and_the_comment_stays():
    text = patched("nginx.conf", "http {\n\tssl_protocols TLSv1.3 TLSv1; # old clients\n\tgzip on;\n}\n")
    assert text == f"http {{\n\tssl_protocols TLSv1.3 TLSv1.2; # old clients\n\tssl_ecdh_curve {GROUPS};\n\tgzip on;\n}}\n"


def test_nginx_keeps_the_groups_clients_already_use():
    assert "ssl_ecdh_curve X25519MLKEM768:prime256v1;" in patched("nginx.conf", "ssl_ecdh_curve prime256v1;\n")
    assert f"ssl_ecdh_curve {GROUPS};" in patched("nginx.conf", "ssl_ecdh_curve auto;\n")


def test_nginx_ignores_comments_and_strings():
    text = 'server {\n  # ssl_protocols TLSv1;\n  add_header X "a; ssl_protocols TLSv1; }";\n  ssl_protocols TLSv1.2 TLSv1.3;\n}\n'
    result = patched("nginx.conf", text)
    assert "# ssl_protocols TLSv1;" in result and '"a; ssl_protocols TLSv1; }"' in result
    assert result.count("ssl_ecdh_curve") == 1


def test_nginx_each_block_gets_groups_once():
    text = (
        "http {\n  server {\n    ssl_protocols TLSv1.2 TLSv1.3;\n  }\n"
        "  server {\n    ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_ecdh_curve X25519;\n  }\n}\n"
    )
    result = patched("nginx.conf", text)
    assert re.findall(r"ssl_ecdh_curve ([^;]+);", result) == [GROUPS, "X25519MLKEM768:X25519"]
    outer = "http {\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n  server {\n    ssl_protocols TLSv1.2 TLSv1.3;\n  }\n}\n"
    assert patched("nginx.conf", outer) == outer


def test_nginx_outer_groups_hold_for_the_blocks_inside():
    text = "http {\n  server {\n    ssl_protocols TLSv1.3;\n  }\n  ssl_protocols TLSv1.3;\n}\n"
    assert patched("nginx.conf", text).endswith(f"  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve {GROUPS};\n}}\n")
    assert patched("nginx.conf", text).count("ssl_ecdh_curve") == 1


def test_strong_cipher_lists_are_left_alone():
    """`-SHA384` used to count as SHA-1, so every list was called weak and replaced."""
    for ciphers in ("ECDHE-RSA-AES256-GCM-SHA384", "HIGH:!aNULL:!MD5", "ECDHE+AESGCM:ECDHE+CHACHA20"):
        text = f"ssl_ciphers {ciphers};\n"
        assert patched("nginx.conf", text) == text
    assert "RC4" not in patched("nginx.conf", "ssl_ciphers RC4-SHA:HIGH;\n")


def test_nginx_variables_are_not_split():
    text = "server { server_name ${HOST}; ssl_certificate /c/${HOST}.pem; ssl_protocols ${PROTOCOLS}; }\n"
    assert "${PROTOCOLS}" not in patched("site.conf", text) or patched("site.conf", text) == text


# -- Apache, Caddy, HAProxy, PostgreSQL ----------------------------------------------------------


def test_apache_reads_the_protocol_list_as_apache_does():
    fine = f"SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\nSSLOpenSSLConfCmd Groups {GROUPS}\n"
    assert patched("ssl.conf", fine) == fine
    fine = f"SSLProtocol -all +TLSv1.2 +TLSv1.3\nSSLOpenSSLConfCmd Groups {GROUPS}\n"
    assert patched("ssl.conf", fine) == fine
    assert "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\n" in patched("ssl.conf", "SSLProtocol all -SSLv3\n")


def test_apache_every_virtual_host_gets_groups():
    host = "<VirtualHost *:443>\n  SSLProtocol TLSv1.2 TLSv1.3\n</VirtualHost>\n"
    assert patched("ssl.conf", host * 2).count("SSLOpenSSLConfCmd Groups") == 2
    everywhere = f"SSLOpenSSLConfCmd Groups {GROUPS}\n{host}"
    assert patched("ssl.conf", everywhere) == everywhere


def test_apache_tls13_suites_are_not_replaced():
    text = f"SSLOpenSSLConfCmd Groups {GROUPS}\nSSLCipherSuite TLSv1.3 TLS_AES_128_GCM_SHA256\n"
    assert patched("ssl.conf", text) == text


def test_caddy_corrects_a_line_and_never_adds_one():
    """Caddy offers hybrid by default from 2.10, and an older one refuses the name."""
    assert patched("Caddyfile", "a.example {\n  tls {\n    protocols tls1.2 tls1.3\n  }\n}\n").count("curves") == 0
    assert "curves x25519mlkem768 x25519 secp256r1\n" in patched("Caddyfile", "tls {\n  curves x25519 secp256r1\n}\n")


def test_haproxy_uses_global_when_no_default_names_tls():
    text = patched("haproxy.cfg", "global\n  daemon\nfrontend f\n  bind :443 ssl crt /c.pem\n")
    assert text.startswith(f"global\n  ssl-default-bind-curves {GROUPS}\n  daemon\n")
    plain = "global\n  daemon\nfrontend f\n  bind :80\n"
    assert patched("haproxy.cfg", plain) == plain
    assert "ssl-min-ver TLSv1.2 no-tls" in patched("haproxy.cfg", "ssl-default-bind-options ssl-min-ver TLSv1.1 no-tls-tickets")


def test_postgresql_groups_only_where_the_version_knows_them():
    sample = "ssl = on\n#ssl_groups = 'X25519:prime256v1'\n"
    assert patched("postgresql.conf", sample) == f"{sample}ssl_groups = '{GROUPS}'\n"
    older = "ssl = on\nssl_ecdh_curve = 'prime256v1'\n"
    assert patched("postgresql.conf", older) == older
    assert [s.title for s in manual_steps("postgresql.conf", older, "postgresql.conf")] == [
        "Turn on hybrid key exchange, which takes PostgreSQL 18 or newer"
    ]
    off = "#ssl = off\n#ssl_groups = 'X25519:prime256v1'\n"
    assert patched("postgresql.conf", off) == off and not manual_steps("postgresql.conf", off, "")


# -- OpenSSH -------------------------------------------------------------------------------------


def test_ssh_line_goes_before_the_first_match_block():
    """sshd refuses KexAlgorithms inside a Match block, and then does not start."""
    text = patched("sshd_config", "Port 22\nMatch User bob\n  X11Forwarding no\n")
    lines = text.splitlines()
    assert lines.index("Match User bob") == 2 and lines[1].startswith("KexAlgorithms ^mlkem768x25519-sha256,")


def test_ssh_added_line_keeps_the_defaults():
    """`^` puts names first and keeps the rest, so older clients still connect."""
    assert "KexAlgorithms ^" in patched("sshd_config", "Port 22\n")


def test_ssh_keeps_strong_names_and_drops_broken_ones():
    text = patched(
        "sshd_config",
        "KexAlgorithms diffie-hellman-group14-sha1,ecdh-sha2-nistp256\nMACs umac-128-etm@openssh.com,hmac-sha1\n",
    )
    kex, macs = text.splitlines()
    assert kex.split()[1].split(",") == [
        "mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "ecdh-sha2-nistp256"
    ]
    assert "umac-128-etm@openssh.com" in macs and "hmac-sha1" not in macs


def test_ssh_lines_that_only_remove_are_left_alone():
    text = "KexAlgorithms -diffie-hellman-group1-sha1\nCiphers -3des-cbc\n"
    assert patched("sshd_config", text) == text


def test_ssh_recipes_for_older_versions():
    older = patched("sshd_config", "Port 22\n", recipe=1)
    assert "mlkem" not in older and "^sntrup761x25519-sha512@openssh.com" in older
    assert patched("sshd_config", "Port 22\n", recipe=2) == "Port 22\n"
    assert patched("sshd_config", "KexAlgorithms diffie-hellman-group1-sha1\n", recipe=2) == "KexAlgorithms curve25519-sha256\n"


# -- infrastructure as code ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "better"),
    [
        ("ELBSecurityPolicy-2016-08", "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"),
        ("ELBSecurityPolicy-FS-1-2-Res-2020-10", "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"),
        ("ELBSecurityPolicy-TLS13-1-2-2021-06", "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"),
        ("ELBSecurityPolicy-TLS13-1-2-Ext1-2021-06", "ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09"),
        ("ELBSecurityPolicy-TLS13-1-3-FIPS-2023-04", "ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09"),
        ("ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-2023-04", "ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-PQ-2025-09"),
        ("ELBSecurityPolicy-TLS13-1-0-FIPS-2023-04", "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09"),
        ("ELBSecurityPolicy-TLS13-1-0-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"),
        ("ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09", None),
        ("ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07", None),
        ("ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP4-FIPS-2023-07", None),
    ],
)
def test_aws_policies_map_to_policies_aws_has(name, better):
    policy = read_elb_policy(name)
    assert policy.better == better
    # The list on AWS's page about security policies, read on 16 December 2026.
    known = {
        f"ELBSecurityPolicy-TLS13-1-{v}-PQ-2025-09"
        for v in ("3", "2", "2-Res", "2-Ext2", "2-Ext1", "0", "3-FIPS", "2-FIPS", "2-Res-FIPS", "2-Ext2-FIPS",
                  "2-Ext1-FIPS", "2-Ext0-FIPS", "0-FIPS")
    }
    assert better is None or better in known


TERRAFORM = '''resource "aws_lb_listener" "a" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-2016-08"
}
resource "aws_lb_listener" "b" {
  protocol = "TLS"
}
resource "aws_lb_listener" "c" {
  protocol   = "HTTPS"
  ssl_policy = var.policy
}
resource "aws_lb_listener" "d" {
  protocol = "HTTP"
}
resource "google_compute_ssl_policy" "g" {
  min_tls_version           = "TLS_1_1"
  post_quantum_key_exchange = "DEFERRED"
}
resource "aws_kms_key" "sign" {
  customer_master_key_spec = "RSA_3072"
  key_usage                = "SIGN_VERIFY"
}
'''


def test_terraform_changes_only_what_updates_in_place():
    text = patched("main.tf", TERRAFORM)
    assert text.count("ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09") == 2
    assert "ssl_policy = var.policy" in text and 'protocol = "HTTP"\n}' in text
    assert '"ENABLED"' in text and '"TLS_1_2"' in text
    assert '"RSA_3072"' in text, "a key is never replaced by a patch"
    (step,) = manual_steps("main.tf", TERRAFORM, "main.tf")
    assert "destroy" in step.why_manual and "ML_DSA_65" in step.snippet and step.source.startswith("https://docs.aws")
    assert step.location == "main.tf:19 (aws_kms_key.sign)"


def test_cloudformation_json_stays_json():
    text = '{"Resources": {"L": {"Type": "AWS::ElasticLoadBalancingV2::Listener", "Properties": {"SslPolicy": "ELBSecurityPolicy-2016-08"}}}}'
    listener = json.loads(patched("stack.json", text))["Resources"]["L"]["Properties"]
    assert listener == {"SslPolicy": "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"}


ENVOY = '''"@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
common_tls_context:
  # keys
  tls_certificates:
  - certificate_chain: {filename: c.pem}
'''


def test_envoy_context_without_settings():
    lines = patched("envoy.yaml", ENVOY).splitlines()
    assert lines[2:4] == ["  tls_params:", "    ecdh_curves: [X25519MLKEM768, X25519, P-256, P-384]"]


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("    ecdh_curves: [X25519, P-256]\n", "    ecdh_curves: [X25519MLKEM768, X25519, P-256]\n"),
        ("    ecdh_curves:\n    - P-256\n", "    ecdh_curves:\n    - X25519MLKEM768\n    - P-256\n"),
        ("    ecdh_curves:\n      - P-256\n", "    ecdh_curves:\n      - X25519MLKEM768\n      - P-256\n"),
        (
            "    tls_minimum_protocol_version: TLSv1_1\n    tls_maximum_protocol_version: TLSv1_2\n",
            "    ecdh_curves: [X25519MLKEM768, X25519, P-256, P-384]\n"
            "    tls_minimum_protocol_version: TLSv1_2\n    tls_maximum_protocol_version: TLSv1_3\n",
        ),
        ("    compliance_policies: [FIPS_202205]\n", "    compliance_policies: [FIPS_202205]\n"),
        ("    ecdh_curves: [X25519MLKEM768, X25519]\n", "    ecdh_curves: [X25519MLKEM768, X25519]\n"),
    ],
)
def test_envoy_settings(before, after):
    head = "# envoy.extensions.transport_sockets.tls.v3\ncommon_tls_context:\n  tls_params:\n"
    assert patched("envoy.yaml", head + before) == head + after


def test_cert_manager_is_a_step_and_not_a_patch():
    text = (
        "apiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  name: web\nspec:\n  privateKey:\n"
        "    algorithm: RSA\n---\napiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  name: pq\nspec:\n"
        "  privateKey:\n    algorithm: MLDSA\n    size: 65\n"
    )
    assert detect_config_type("cert.yaml", text) is None
    (step,) = manual_steps("cert.yaml", text, "cert.yaml")
    assert step.location == "cert.yaml:7 (Certificate/web)" and "MLDSAPrivateKeys" in step.why_manual
    assert "name: web-mldsa" in step.snippet


@pytest.mark.parametrize("name", ["test_nginx.py", "nginx.md", "haproxy.json", "apache_notes.html", "deploy-nginx.sh"])
def test_a_server_name_in_a_file_name_does_not_make_it_a_config(name):
    assert detect_config_type(name, "ssl_protocols TLSv1;\nCiphers aes128-cbc\n") is None


def test_patches_say_what_they_need(tmp_path):
    (tmp_path / "nginx.conf").write_text("ssl_protocols TLSv1.2;\n", encoding="utf-8")
    (patch,) = generate_remediation_patches(tmp_path)
    assert patch.needs == "nginx built with OpenSSL 3.5 or newer" and patch.to_dict()["needs"] == patch.needs
    assert not patch.unified_diff.startswith("--- a//")
    done = generate_config_patch("ssl_protocols TLSv1;\nssl_ecdh_curve X25519MLKEM768;\n", "nginx.conf")
    assert done is not None and done.needs is None


@pytest.mark.parametrize(
    ("name", "piece"),
    [
        ("nginx.conf", "ssl_protocols TLSv1;"), ("nginx.conf", "{"), ("nginx.conf", '"'), ("nginx.conf", "a ' \" {"),
        ("nginx.conf", "${"), ("envoy.yaml", " common_tls_context:\n"), ("envoy.yaml", " tls_params:\n \n"),
        ("envoy.yaml", " ecdh_curves:\n"), ("main.tf", 'resource "aws_lb_listener" "a" {'), ("sshd_config", "Ciphers "),
        ("cert.yaml", "kind: Certificate\n---\n"), ("haproxy.cfg", "bind ssl "), ("ssl.conf", "SSLProtocol "),
        ("nginx.conf", "a {b c;"), ("nginx.conf", "{ssl_protocols TLSv1;"), ("nginx.conf", "/deep/"),
        ("postgresql.conf", "ssl_groups = '"), ("main.tf", '{"'), ("nginx.conf", " \t"), ("nginx.conf", "\\"),
    ],
)
def test_hostile_files_take_no_longer_than_their_size(name, piece):
    """Time must grow with the file and not with its square."""
    import time

    head = {"envoy.yaml": "# transport_sockets.tls.v3\n", "cert.yaml": "apiVersion: cert-manager.io/v1\n",
            "main.tf": 'resource "aws_lb_listener" "x" {}\n'}.get(name, "")  # fmt: skip
    text = head + piece * (400_000 // len(piece))
    if piece == "/deep/":
        text = "{" * 20_000 + "ssl_protocols TLSv1;}" * 20_000
    start = time.perf_counter()
    generate_config_patch(text, name)
    manual_steps(name, text, name)
    assert time.perf_counter() - start < 6
