"""Fix the config of every real server on this machine, start the server, and look at the wire.

    python scripts/real_servers.py [nginx apache haproxy caddy envoy postgresql openssh]

Each server gets a config with an old setting in it, in a temporary folder. `pqaudit remediate
--apply --test` fixes it, the server starts on what is left there, and pqaudit probes it. Three
promises are checked, on software of any age:

1. The old setting is fixed. No server here has a reason to be left alone.
2. After the fix, whatever its result, the server still starts and answers.
3. When pqaudit says `confirmed`, the server really offers a hybrid key exchange.

Servers that are not installed are left out. CI runs this on Linux and on macOS.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
import getpass
import glob
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time

from pqaudit.remediate import generate_remediation_patches
from pqaudit.safeapply import CONFIRMED, PARTIAL, FixResult, apply_safely
from pqaudit.servertest import find_program, software_version
from pqaudit.verify import NOT_CHECKED, verify_host


@dataclass
class Server:
    """How to write a config for one server, start it, and reach it."""

    kind: str
    program: str
    file: Path
    text: str
    start: list[str]
    target: str


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def run(*command: str, check: bool = True) -> str:
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    if check and done.returncode:
        raise RuntimeError(f"{' '.join(command)}: {done.stderr or done.stdout}")
    return done.stdout + done.stderr


def certificate(folder: Path) -> tuple[Path, Path]:
    cert, key = folder / "cert.pem", folder / "key.pem"
    run(
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(cert),
        "-days", "2", "-subj", "/CN=localhost",
    )  # fmt: skip
    key.chmod(0o600)
    return cert, key


def nginx(folder: Path, port: int) -> Server:
    program = find_program(("nginx",)) or ""
    cert, key = certificate(folder)
    text = f"""\
pid {folder}/nginx.pid;
error_log {folder}/error.log;
events {{}}
http {{
    access_log off;
    client_body_temp_path {folder}/body;
    proxy_temp_path {folder}/proxy;
    fastcgi_temp_path {folder}/fastcgi;
    uwsgi_temp_path {folder}/uwsgi;
    scgi_temp_path {folder}/scgi;
    server {{
        listen 127.0.0.1:{port} ssl;
        ssl_certificate {cert};
        ssl_certificate_key {key};
        ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
        ssl_ecdh_curve prime256v1;
    }}
}}
"""
    file = folder / "nginx.conf"
    return Server("nginx", program, file, text, [program, "-g", "daemon off;", "-c", str(file)], f"127.0.0.1:{port}")


def apache(folder: Path, port: int) -> Server:
    # `httpd` or `apache2` itself, since apachectl reads the installed config.
    program = find_program(("httpd", "apache2")) or ""
    cert, key = certificate(folder)
    root = run(program, "-V", check=False).partition('HTTPD_ROOT="')[2].partition('"')[0] or "/usr"
    places = [f"{root}/modules", f"{root}/lib/httpd/modules", "/usr/lib/apache2/modules", "/usr/libexec/apache2"]
    modules = next(place for place in places if os.path.exists(f"{place}/mod_ssl.so"))
    wanted = ("mpm_event", "mpm_prefork", "unixd", "authz_core", "ssl")
    loads = [name for name in wanted if os.path.exists(f"{modules}/mod_{name}.so")]
    if "mpm_event" in loads:
        loads.remove("mpm_prefork") if "mpm_prefork" in loads else None
    lines = "\n".join(f"LoadModule {name}_module {modules}/mod_{name}.so" for name in loads)
    text = f"""\
{lines}
ServerRoot "{folder}"
ServerName localhost
PidFile {folder}/httpd.pid
ErrorLog {folder}/error.log
DefaultRuntimeDir {folder}
Listen 127.0.0.1:{port}
SSLProtocol all -SSLv3
<VirtualHost *:{port}>
    SSLEngine on
    SSLCertificateFile {cert}
    SSLCertificateKeyFile {key}
</VirtualHost>
"""
    file = folder / "httpd.conf"
    return Server("apache", program, file, text, [program, "-DFOREGROUND", "-f", str(file)], f"127.0.0.1:{port}")


def haproxy(folder: Path, port: int) -> Server:
    program = find_program(("haproxy",)) or ""
    cert, key = certificate(folder)
    both = folder / "both.pem"
    both.write_text(cert.read_text() + key.read_text())
    text = f"""\
global
    ssl-default-bind-options ssl-min-ver TLSv1.0
    ssl-default-bind-curves X25519:P-256
defaults
    mode http
    timeout client 5s
    timeout server 5s
    timeout connect 5s
frontend web
    bind 127.0.0.1:{port} ssl crt {both}
    http-request return status 200
"""
    file = folder / "haproxy.cfg"
    return Server("haproxy", program, file, text, [program, "-db", "-f", str(file)], f"127.0.0.1:{port}")


def caddy(folder: Path, port: int) -> Server:
    program = find_program(("caddy",)) or ""
    cert, key = certificate(folder)
    text = f"""\
{{
    admin off
    auto_https off
}}
https://localhost:{port} {{
    tls {cert} {key} {{
        protocols tls1.2 tls1.2
        curves x25519 secp256r1
    }}
    respond "ok"
}}
"""
    file = folder / "Caddyfile"
    start = [program, "run", "--config", str(file), "--adapter", "caddyfile"]
    return Server("caddy", program, file, text, start, f"localhost:{port}")


def envoy(folder: Path, port: int) -> Server:
    program = find_program(("envoy",)) or ""
    cert, key = certificate(folder)
    text = f"""\
static_resources:
  listeners:
  - address:
      socket_address: {{ address: 127.0.0.1, port_value: {port} }}
    filter_chains:
    - transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
          common_tls_context:
            tls_params: {{ tls_minimum_protocol_version: TLSv1_1, "ecdh_curves": [P-256] }}
            tls_certificates:
            - certificate_chain: {{ filename: {cert} }}
              private_key: {{ filename: {key} }}
      filters:
      - name: envoy.filters.network.echo
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.echo.v3.Echo
"""
    file = folder / "envoy.yaml"
    start = [program, "-c", str(file), "--base-id", str(port), "-l", "error"]
    return Server("envoy", program, file, text, start, f"127.0.0.1:{port}")


def postgresql(folder: Path, port: int) -> Server:
    # PostgreSQL does not run as root, and its tools sit beside it.
    programs = [
        find_program(("postgres",)) or "",
        *sorted(glob.glob("/usr/lib/postgresql/*/bin/postgres"), reverse=True),
        *sorted(glob.glob("/opt/homebrew/opt/postgresql@*/bin/postgres"), reverse=True),
    ]
    program = next(p for p in programs if p)
    data = folder / "data"
    run(str(Path(program).with_name("initdb")), "-D", str(data), "-A", "trust")
    cert, key = certificate(folder)
    text = (data / "postgresql.conf").read_text().replace("#ssl = off", "ssl = on")
    text += f"\nssl_cert_file = '{cert}'\nssl_key_file = '{key}'\nssl_min_protocol_version = 'TLSv1.1'\n"
    start = [program, "-D", str(data), "-p", str(port), "-k", str(folder), "-h", "127.0.0.1"]
    target = f"postgres://127.0.0.1:{port}"
    return Server("postgresql", program, data / "postgresql.conf", text, start, target)


def openssh(folder: Path, port: int) -> Server:
    program = find_program(("sshd",)) or ""
    key = folder / "hostkey"
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key))
    text = f"""\
Port {port}
ListenAddress 127.0.0.1
HostKey {key}
PidFile {folder}/sshd.pid
KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1
MACs hmac-sha1,hmac-sha2-256
Match User nobody
    PasswordAuthentication no
"""
    file = folder / "sshd_config"
    return Server("openssh", program, file, text, [program, "-D", "-e", "-f", str(file)], f"ssh://127.0.0.1:{port}")


SERVERS: dict[str, tuple[tuple[str, ...], Callable[[Path, int], Server]]] = {
    "nginx": (("nginx",), nginx),
    "apache": (("httpd", "apache2"), apache),
    "haproxy": (("haproxy",), haproxy),
    "caddy": (("caddy",), caddy),
    "envoy": (("envoy",), envoy),
    "postgresql": (("postgres", "psql"), postgresql),
    "openssh": (("sshd",), openssh),
}


@contextmanager
def running(server: Server) -> Iterator[subprocess.Popen[bytes]]:
    log = server.file.with_name("output.log")
    home = str(server.file.parent)
    env = {**os.environ, "HOME": home, "XDG_CONFIG_HOME": home, "XDG_DATA_HOME": home}
    with log.open("wb") as output:
        process = subprocess.Popen(server.start, stdout=output, stderr=output, cwd=server.file.parent, env=env)
        try:
            host, port = server.target.rpartition("/")[2].split(":")
            for _ in range(100):
                if process.poll() is not None:
                    raise RuntimeError(f"{server.kind} did not start: {log.read_text(errors='replace')[-800:]}")
                with socket.socket() as sock:
                    if sock.connect_ex((socket.gethostbyname(host), int(port))) == 0:
                        break
                time.sleep(0.1)
            else:
                raise RuntimeError(f"{server.kind} never listened: {log.read_text(errors='replace')[-800:]}")
            yield process
        finally:
            process.terminate()
            try:
                process.wait(10)
            except subprocess.TimeoutExpired:
                process.kill()


def fix(server: Server) -> FixResult:
    server.file.write_text(server.text)
    patches = [p for p in generate_remediation_patches(server.file.parent) if Path(p.path) == server.file]
    if len(patches) != 1:
        raise RuntimeError(f"{len(patches)} patches for {server.file.name}, not 1")
    return apply_safely(patches, root=server.file.parent, any_folder=True)[0]


def check(name: str) -> tuple[bool, list[str]]:
    """Return whether the promises hold, and the row to print."""
    with tempfile.TemporaryDirectory(prefix=f"pq-{name[:3]}-", dir="/tmp") as made:
        folder = Path(made).resolve()
        try:
            server = SERVERS[name][1](folder, free_port())
            version = software_version(server.kind, server.program) or server.program
            result = fix(server)
            with running(server):
                time.sleep(0.5)
                seen = verify_host(server.target)
            # sntrup761 is hybrid too, and the best an OpenSSH before 9.9 has.
            hybrid = seen.hybrid_gap is None or "sntrup761" in seen.summary
            fixed = result.status in (CONFIRMED, PARTIAL)
            holds = fixed and seen.status != NOT_CHECKED and (hybrid or result.status != CONFIRMED)
            return holds, [name, version, result.status, seen.summary, result.detail]
        except (RuntimeError, OSError, StopIteration) as exc:
            return False, [name, "", "error", str(exc)[-1200:], ""]


def main(names: list[str]) -> int:
    if os.geteuid() == 0 and "postgresql" in (names or SERVERS):
        print(f"PostgreSQL does not start as {getpass.getuser()}. Run this as an ordinary user.", file=sys.stderr)
    chosen = names or [name for name, (programs, _) in SERVERS.items() if any(map(shutil.which, programs)) or find_program(programs)]
    failed = 0
    table = ["| | Server | Fix | On the wire | What pqaudit said |", "|---|---|---|---|---|"]
    for name in chosen:
        holds, row = check(name)
        failed += not holds
        print("ok  " if holds else "FAIL", " | ".join(row), flush=True)
        table.append(f"| {'✅' if holds else '❌'} | {row[1] or row[0]} | {row[2]} | " + " | ".join(r.replace("\n", " ").replace("|", "\\|") for r in row[3:]) + " |")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as out:
            out.write("\n".join(table) + "\n")
    return 1 if failed or not chosen else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
