"""Ask the server installed on this computer whether it accepts a config file.

Every server has a test for that, such as `nginx -t` or `sshd -t`. A test reads the file the
way the server does, and some servers load code that a config names while reading it. So a file
is only tested on its own when it sits in that server's own config folder. Anything else, such
as a checkout of somebody's repository, needs a person to say so.

Programs are found on the PATH and in the usual system folders, never in the folder that is
being fixed, and always run by their full path with a time limit.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from .remediate import HYBRID_GROUP


_TIMEOUT_SECONDS = 30
_SYSTEM_BIN = ("/usr/sbin", "/usr/local/sbin", "/sbin", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin", "/opt/homebrew/sbin")
_PROGRAMS = {
    "nginx": ("nginx", "openresty"),
    "apache": ("apachectl", "apache2ctl", "httpd"),
    "haproxy": ("haproxy",),
    "caddy": ("caddy",),
    "openssh": ("sshd",),
    "postgresql": ("postgres",),
    "envoy": ("envoy",),
}
_CONFIG_FOLDERS = {
    "nginx": ("/etc/nginx", "/usr/local/etc/nginx", "/opt/homebrew/etc/nginx", "/usr/local/nginx/conf", "/usr/local/openresty/nginx/conf"),
    "apache": ("/etc/apache2", "/etc/httpd", "/usr/local/etc/httpd", "/opt/homebrew/etc/httpd", "/usr/local/apache2/conf"),
    "haproxy": ("/etc/haproxy", "/usr/local/etc/haproxy", "/opt/homebrew/etc/haproxy"),
    "caddy": ("/etc/caddy", "/usr/local/etc/caddy", "/opt/homebrew/etc"),
    "openssh": ("/etc/ssh", "/usr/local/etc/ssh", "/opt/homebrew/etc/ssh"),
    "postgresql": ("/etc/postgresql", "/var/lib/pgsql", "/var/lib/postgresql", "/usr/local/var", "/opt/homebrew/var"),
    "envoy": ("/etc/envoy",),
}
_NAMES = {
    "nginx": "nginx",
    "apache": "Apache",
    "haproxy": "HAProxy",
    "caddy": "Caddy",
    "openssh": "OpenSSH",
    "postgresql": "PostgreSQL",
    "envoy": "Envoy",
    "terraform": "Terraform",
    "cloudformation": "CloudFormation",
}


@dataclass(frozen=True)
class TestRun:
    """What the server said about a config file."""

    __test__ = False  # The name starts with Test, and this is not one for pytest.

    passed: bool
    command: str
    message: str
    why: str = ""  # Set when pqaudit found the problem and the server's own test did not.


@dataclass(frozen=True)
class ConfigTest:
    """A test that is ready to run on one file, or the reason there is none."""

    run: Callable[[], TestRun] | None
    reason: str = ""


def server_name(config_type: str) -> str:
    return _NAMES.get(config_type, config_type)


def _inside(path: Path, folder: Path) -> bool:
    return path == folder or folder in path.parents


def find_program(names: Sequence[str], avoid: Path | None = None) -> str | None:
    """Find a program by name, never in the folder being fixed or by a relative PATH entry."""
    folders = [f for f in os.environ.get("PATH", "").split(os.pathsep) if os.path.isabs(f)]
    for name in names:
        for folder in (*folders, *_SYSTEM_BIN):
            found = shutil.which(name, path=folder)
            if not found or not os.path.isabs(found):
                continue
            if avoid is not None and _inside(Path(found).resolve(), avoid):
                continue
            return found
    return None


def _clean(output: str, limit: int = 600) -> str:
    """Keep the end of what a program printed, without control characters that could steer a terminal."""
    text = "".join(c if c == "\n" or c.isprintable() else " " for c in output)
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    short = "\n".join(lines)
    return short if len(short) <= limit else "..." + short[-limit:]


def _run(command: Sequence[str], env: dict[str, str] | None = None) -> tuple[int | None, str]:
    """Run a program by its full path. Returns no exit code when it could not run or took too long."""
    try:
        done = subprocess.run(
            list(command),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=_TIMEOUT_SECONDS,
            cwd=os.path.abspath(os.sep),
            env={**os.environ, "LC_ALL": "C", **(env or {})},
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, f"no answer after {_TIMEOUT_SECONDS} seconds"
    except OSError as exc:
        return None, str(exc)
    return done.returncode, done.stdout.decode("utf-8", "replace")


def _tested(command: Sequence[str], shown: str | None = None) -> TestRun:
    code, output = _run(command)
    return TestRun(code == 0, shown or " ".join(command), _clean(output))


def software_version(config_type: str, program: str) -> str:
    """Name the server and the TLS library it runs with, such as `nginx 1.24.0, OpenSSL 3.0.13`."""
    asks = {
        "nginx": ["-V"], "apache": ["-v"], "haproxy": ["-vv"], "caddy": ["version"],
        "openssh": ["-V"], "postgresql": ["--version"], "envoy": ["--version"],
    }
    patterns = {
        "nginx": r"nginx/([\d.]+)|openresty/([\d.]+)", "apache": r"Apache/([\d.]+)",
        "haproxy": r"HAProxy version ([\d.]+)", "caddy": r"v?(\d+\.\d+\.\d+)",
        "openssh": r"OpenSSH_([\w.]+)", "postgresql": r"PostgreSQL\) ([\d.]+)", "envoy": r"/(\d+\.\d+\.\d+)/",
    }
    if config_type not in asks:
        return ""
    if config_type == "openssh":
        # `sshd -V` is new, and an older sshd prints its usage. `ssh -V` works everywhere.
        beside = Path(program).with_name("ssh")
        program = str(beside) if beside.exists() else find_program(("ssh",)) or program
    _, output = _run([program, *asks[config_type]])
    found = re.search(patterns[config_type], output)
    if not found:
        return ""
    version = next(group for group in found.groups() if group)
    library = re.search(r"(?:built with|running with|Running on|Built with|,)[^\n]{0,40}?(OpenSSL|LibreSSL|BoringSSL|AWS-LC) ([\w.]+)", output)
    if config_type == "haproxy":
        library = re.search(r"Running on \w+ version : (OpenSSL|LibreSSL|BoringSSL|AWS-LC) ([\w.]+)", output) or library
    if config_type == "openssh":
        library = None  # The key exchange is in OpenSSH itself.
    return f"{server_name(config_type)} {version}" + (f", {library[1]} {library[2]}" if library else "")


# Asks the libssl a server uses whether it knows a group, as the server does when it starts.
_GROUP_QUESTION = """
import ctypes, sys
lib = ctypes.CDLL(sys.argv[1])
lib.TLS_method.restype = lib.SSL_CTX_new.restype = ctypes.c_void_p
lib.SSL_CTX_new.argtypes = [ctypes.c_void_p]
lib.SSL_CTX_ctrl.restype = ctypes.c_long
lib.SSL_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_long, ctypes.c_char_p]
context = lib.SSL_CTX_new(lib.TLS_method())
print("yes" if lib.SSL_CTX_ctrl(context, 92, 0, sys.argv[2].encode()) == 1 else "no")
"""


def library_knows_group(linked: str, group: str = HYBRID_GROUP) -> bool | None:
    """Say whether the OpenSSL that a program or module is linked to knows a group. None if unknown."""
    ldd = find_program(("ldd",))
    if ldd is None or not sys.executable:
        return None
    _, output = _run([ldd, linked])
    found = re.search(r"libssl\.so\S*\s+=>\s+(/\S+)", output)
    if not found:
        return None
    code, answer = _run([sys.executable, "-I", "-c", _GROUP_QUESTION, found[1], group])
    return {"yes": True, "no": False}.get(answer.strip()) if code == 0 else None


def _asks_library(
    test: Callable[[], TestRun], path: Path, linked: str | None, server: str, *, certain: bool
) -> Callable[[], TestRun]:
    """Add the check that a server leaves out of its own test.

    Apache and PostgreSQL say a file is fine and then refuse to start, because they hand the
    group list to OpenSSL only when they start. nginx and HAProxy do check it, but only for a
    list that some TLS listener uses. `certain` says whether the server's own test is enough
    when its OpenSSL cannot be asked.
    """

    def run() -> TestRun:
        first = test()
        text = path.read_text(encoding="utf-8", errors="replace")
        named = re.search(rf"(?im)^[^#\n]*\b(?:Groups|Curves|ssl_groups|ssl_ecdh_curve)\b[^#\n]*{HYBRID_GROUP}", text)
        if not first.passed or not named:
            return first
        knows = library_knows_group(linked) if linked else None
        if knows or (knows is None and certain):
            return first
        why = (
            f"the OpenSSL that {server} uses does not know {HYBRID_GROUP}. {server}'s own test does not say so, "
            "but it would fail as soon as it used the list"
            if knows is False
            else f"{server}'s own test does not check group names, and pqaudit could not ask the OpenSSL it uses"
        )
        return TestRun(False, first.command, "", why)

    return run


def _nginx_test(program: str, path: Path, text: str, live: bool) -> ConfigTest:
    def asks(test: Callable[[], TestRun]) -> ConfigTest:
        return ConfigTest(_asks_library(test, path, program, "nginx", certain=True))

    if re.search(r"(?m)^[^\S\n]*(?:http|events|stream|mail)\b[^\S\n]*\{", text):
        return asks(lambda: _tested([program, "-t", "-c", str(path)]))
    if live:
        # `-T` prints every file nginx loads, so a file that is not among them would pass untested.
        _, output = _run([program, "-T"])
        loaded = re.findall(r"(?m)^# configuration file (.+):$", output)
        if path not in {Path(name).resolve() for name in loaded}:
            return ConfigTest(None, "the installed nginx does not load this file")
        return asks(lambda: _tested([program, "-t"]))

    def wrapped() -> TestRun:
        with tempfile.TemporaryDirectory(prefix="pqaudit-") as folder:
            main = Path(folder) / "nginx.conf"
            quoted = str(path).replace("\\", "\\\\").replace('"', '\\"')
            main.write_text(
                f'pid "{folder}/nginx.pid";\nerror_log stderr;\nevents {{}}\nhttp {{ include "{quoted}"; }}\n',
                encoding="utf-8",
            )
            return _tested([program, "-t", "-c", str(main)], f"{program} -t (with this file included)")

    return asks(wrapped)


def _effective(run: TestRun, path: Path, command: Sequence[str]) -> TestRun:
    """Check that the key exchange a file asks for is the one that is used.

    OpenSSH takes the first value it meets, so a file that is included earlier wins over the
    line in this one without any error.
    """
    if not run.passed:
        return run
    asked = re.search(r"(?im)^[^\S\n]*KexAlgorithms[\s=]+\^?((?:mlkem|sntrup)[^,\s#]+)", path.read_text("utf-8", "replace"))
    if not asked:
        return run
    code, output = _run(command)
    used = re.search(r"(?im)^kexalgorithms (.+)$", output)
    if code != 0 or not used or asked[1].lower() in used[1].lower().split(","):
        return run
    return TestRun(
        False, run.command, _clean(used[0]),
        "another file or an earlier line sets KexAlgorithms first, and OpenSSH uses the first one it reads",
    )


def _sshd_test(program: str, path: Path, avoid: Path | None) -> ConfigTest:
    if "sshd" not in path.name.lower() and "sshd_config.d" not in path.parts:
        client = find_program(("ssh",), avoid)
        if client is None:
            return ConfigTest(None, "ssh is not installed here")
        command = [client, "-G", "-F", str(path), "pqaudit.invalid"]

        def client_run() -> TestRun:
            code, output = _run(command)
            # `ssh -G` prints every setting, which says nothing when it works.
            run = TestRun(code == 0, " ".join(command[:-1]), "" if code == 0 else _clean(output))
            return _effective(run, path, command)

        return ConfigTest(client_run)

    def run() -> TestRun:
        check = [program, "-t", "-f", str(path)]
        print_all = [program, "-T", "-f", str(path)]
        keygen = find_program(("ssh-keygen",), avoid)
        if keygen is None or not hasattr(os, "geteuid") or os.geteuid() == 0:
            return _effective(_tested(check), path, print_all)
        # Only root can read the host keys, and sshd stops without one. A throwaway key stands in.
        with tempfile.TemporaryDirectory(prefix="pqaudit-") as folder:
            key = str(Path(folder) / "hostkey")
            _run([keygen, "-q", "-t", "ed25519", "-N", "", "-f", key])
            return _effective(_tested([*check, "-h", key], " ".join(check)), path, [*print_all, "-h", key])

    return ConfigTest(run)


def _apache_test(program: str, path: Path, live: bool) -> ConfigTest:
    if live:
        _, output = _run([program, "-t", "-D", "DUMP_INCLUDES"])
        loaded = re.findall(r"(?m)^\s*\([^)]*\)\s+(/.+)$", output)
        if loaded and path not in {Path(name).resolve() for name in loaded}:
            return ConfigTest(None, "the installed Apache does not load this file")
        command = [program, "-t"]
    else:
        command = [program, "-t", "-f", str(path)]
    folders = ("/usr/lib/apache2/modules", "/usr/lib64/httpd/modules", "/usr/lib/httpd/modules", "/usr/local/apache2/modules")
    module = next((str(m) for m in (Path(f) / "mod_ssl.so" for f in folders) if m.exists()), None)
    return ConfigTest(_asks_library(lambda: _tested(command), path, module, "Apache", certain=False))


def _haproxy_test(program: str, path: Path, text: str, live: bool) -> ConfigTest:
    main = path.parent / "haproxy.cfg" if (path.parent / "haproxy.cfg").exists() else path.parent.parent / "haproxy.cfg"
    alone = path.name == "haproxy.cfg" or not live or not main.exists() or re.search(r"(?m)^\s*global\b", text)
    files = [path] if alone else [main, path]
    command = [program, "-c", *(part for f in files for part in ("-f", str(f)))]
    return ConfigTest(_asks_library(lambda: _tested(command), path, program, "HAProxy", certain=True))


def _postgres_programs(path: Path) -> Iterator[Path]:
    """List the `postgres` programs of Debian and Red Hat packages, the one for this file first."""
    version = next((part for part in path.parts if re.fullmatch(r"\d\d?", part)), None)
    folders = [*Path("/usr/lib/postgresql").glob("*/bin"), *Path("/").glob("usr/pgsql-*/bin")]
    for folder in sorted(folders, key=lambda f: (version is None or version not in str(f), str(f))):
        if (folder / "postgres").exists():
            yield folder / "postgres"


def _postgres_test(program: str, path: Path, text: str) -> ConfigTest:
    command = [program, "-C", "ssl_min_protocol_version", "-c", f"config_file={path}"]
    if not re.search(r"(?m)^\s*data_directory\s*=", text):
        command += ["-D", str(path.parent)]
    return ConfigTest(_asks_library(lambda: _tested(command), path, program, "PostgreSQL", certain=False))


def _own_folders(config_type: str, program: str) -> list[Path]:
    """The folders a server reads its own configuration from, and the one it was built with."""
    folders = [Path(f) for f in _CONFIG_FOLDERS.get(config_type, ())]
    if config_type == "nginx":
        _, output = _run([program, "-V"])
        for found in re.findall(r"--(conf-path|prefix)=(/\S+)", output):
            folders.append(Path(found[1]).parent if found[0] == "conf-path" else Path(found[1]) / "conf")
    return [f.resolve() for f in folders if f.is_dir()]


def program_for(config_type: str, path: Path, avoid: Path | None = None) -> str | None:
    """Find the server that reads this file. Packaged PostgreSQL versions sit in folders of their own."""
    if config_type == "postgresql":
        packaged = next(_postgres_programs(path), None)
        if packaged is not None:
            return str(packaged)
    return find_program(_PROGRAMS.get(config_type, ()), avoid)


def config_test(
    config_type: str, path: Path, text: str, *, any_folder: bool = False, avoid: Path | None = None
) -> ConfigTest:
    """Prepare the server's own test for one file, or say why it cannot be tested here.

    Args:
        config_type: What kind of config the file is, from `detect_config_type`.
        path: The file, with symlinks resolved.
        text: What the file holds now.
        any_folder: Test a file outside the server's own config folder too.
        avoid: The folder being fixed. No program is run from inside it.
    """
    if config_type not in _PROGRAMS:
        return ConfigTest(None, f"{server_name(config_type)} has no test that runs without an account")
    name = server_name(config_type)
    program = program_for(config_type, path, avoid)
    if program is None:
        return ConfigTest(None, f"{name} is not installed here")
    live = any(_inside(path, folder) for folder in _own_folders(config_type, program))
    if not live and not any_folder:
        return ConfigTest(
            None,
            f"the file is not in {name}'s own config folder. Add --test to run {name}'s test on it, "
            "which is safe only for files you trust, because a config can load code",
        )
    if config_type == "nginx":
        return _nginx_test(program, path, text, live)
    if config_type == "openssh":
        return _sshd_test(program, path, avoid)
    if config_type == "apache":
        return _apache_test(program, path, live)
    if config_type == "haproxy":
        return _haproxy_test(program, path, text, live)
    if config_type == "postgresql":
        return _postgres_test(program, path, text)
    if config_type == "caddy":
        return ConfigTest(lambda: _tested([program, "validate", "--config", str(path), "--adapter", "caddyfile"]))
    return ConfigTest(lambda: _tested([program, "--mode", "validate", "-c", str(path)]))
