"""Ask the server installed on this computer whether it accepts a config file.

Every server has a test for that, such as `nginx -t` or `sshd -t`. A test reads the file the
way the server does, and some servers load code that a config names while reading it. So a file
is only tested on its own when it sits in that server's own config folder. Anything else, such
as a checkout of somebody's repository, needs a person to say so.

Programs are found on the PATH and in the usual system folders, never in the folder that is
being fixed, and always run by their full path with a time limit.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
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
_MAX_PROGRAM_BYTES = 64 * 1024 * 1024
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
    answered: bool = True  # False when the test itself could not run, which says nothing about the file.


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
    return TestRun(code == 0, shown or " ".join(command), _clean(output), answered=code is not None)


# What Apache prints about a file. A wrapper script that gives up has none of it.
_APACHE_SPEAKS = re.compile(r"(?m)^(?:httpd|apache2): |\bSyntax (?:OK|error)\b|\bAH\d{5}\b|^Server version: ")
# Debian's wrapper sets these. Without it, a file that uses them fails for a reason of its own.
_APACHE_VARIABLE = re.compile(r"Config variable \$\{\w+\} is not defined")


def _ask_apache(program: str, arguments: Sequence[str]) -> tuple[int | None, str, str, bool]:
    """Run `apachectl`, or Apache itself when that script stops before it gets to Apache.

    Debian's script first makes folders that only root may make, unless Apache runs already. Red
    Hat's takes a single argument. Both then stop with an error that says nothing about the file.

    Returns:
        The exit code, the output, the program that gave them, and whether Apache answered.
    """
    code, output = _run([program, *arguments])
    if code == 0 or _APACHE_SPEAKS.search(output):
        return code, output, program, True
    # Only the one beside it: another Apache on the PATH has modules and folders of its own.
    beside = os.path.dirname(program)
    own = shutil.which("apache2", path=beside) or shutil.which("httpd", path=beside)
    if own is None or own == program:
        return code, output, program, False
    own_code, own_output = _run([own, *arguments])
    if own_code == 0 or (_APACHE_SPEAKS.search(own_output) and not _APACHE_VARIABLE.search(own_output)):
        return own_code, own_output, own, True
    return code, output, program, False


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
    if config_type == "apache":
        output = _ask_apache(program, asks[config_type])[1]
    else:
        output = _run([program, *asks[config_type]])[1]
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
# libcrypto is loaded first: a libssl of its own, say in /opt/openssl, would otherwise get the system's.
_GROUP_QUESTION = """
import ctypes, sys
for crypto in sys.argv[3:]:
    ctypes.CDLL(crypto, mode=ctypes.RTLD_GLOBAL)
lib = ctypes.CDLL(sys.argv[1])
lib.TLS_method.restype = lib.SSL_CTX_new.restype = ctypes.c_void_p
lib.SSL_CTX_new.argtypes = [ctypes.c_void_p]
lib.SSL_CTX_ctrl.restype = ctypes.c_long
lib.SSL_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_long, ctypes.c_char_p]
context = lib.SSL_CTX_new(lib.TLS_method())
print("yes" if lib.SSL_CTX_ctrl(context, 92, 0, sys.argv[2].encode()) == 1 else "no")
"""


_LOADS_DYLIB = frozenset({0xC, 0x80000018, 0x8000001F})  # LC_LOAD_DYLIB, weak, re-exported


def macho_libraries(data: bytes) -> list[str]:
    """List the libraries a macOS program loads. `otool` does this too, but only where Xcode's tools are."""
    if data[:4] == b"\xca\xfe\xba\xbe" and len(data) >= 28:  # several builds in one file: read the first
        start = int.from_bytes(data[16:20], "big")
        data = data[start:]
    if data[:4] != b"\xcf\xfa\xed\xfe":
        return []
    found: list[str] = []
    at = 32
    for _ in range(min(int.from_bytes(data[16:20], "little"), 1000)):
        command, size = int.from_bytes(data[at : at + 4], "little"), int.from_bytes(data[at + 4 : at + 8], "little")
        if size < 8 or at + size > len(data):
            break
        if command in _LOADS_DYLIB:
            name = data[at + int.from_bytes(data[at + 8 : at + 12], "little") : at + size]
            found.append(name.split(b"\0")[0].decode("utf-8", "replace"))
        at += size
    return found


def _linked_libraries(program: str) -> list[str]:
    """The full paths of the libraries a program or module loads."""
    if sys.platform == "darwin":
        try:
            with open(os.path.realpath(program), "rb") as file:
                names = macho_libraries(file.read(_MAX_PROGRAM_BYTES))
        except OSError:
            return []
        folder = os.path.dirname(os.path.realpath(program))
        return [os.path.normpath(name.replace("@loader_path", folder)) for name in names]
    ldd = find_program(("ldd",))
    return re.findall(r"=>\s+(/\S+)", _run([ldd, program])[1]) if ldd else []


def library_knows_group(linked: str, group: str = HYBRID_GROUP) -> bool | None:
    """Say whether the OpenSSL that a program or module is linked to knows a group. None if unknown."""
    libraries = _linked_libraries(linked) if sys.executable else []
    ssl = next((name for name in libraries if re.match(r"libssl[.\d]*\.(?:so|dylib)", os.path.basename(name))), None)
    if ssl is None:
        return None
    crypto = [name for name in libraries if re.match(r"libcrypto[.\d]*\.(?:so|dylib)", os.path.basename(name))]
    code, answer = _run([sys.executable, "-I", "-c", _GROUP_QUESTION, ssl, group, *crypto])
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


def _apache_folders(program: str) -> tuple[Path | None, list[Path]]:
    """Where this Apache keeps its configuration, and where its modules can be."""
    output = _ask_apache(program, ["-V"])[1]
    root = re.search(r'-D HTTPD_ROOT="(/[^"]*)"', output)
    main = re.search(r'-D SERVER_CONFIG_FILE="([^"]+)"', output)
    places = [*([Path(root[1])] if root else []), Path("/usr"), Path("/usr/local/apache2")]
    names = ("modules", "lib/httpd/modules", "lib/apache2/modules", "lib64/httpd/modules", "libexec/apache2")
    config = (places[0] / main[1]).parent if root and main else None
    return config, [place / name for place in places for name in names]


def _apache_test(program: str, path: Path, live: bool) -> ConfigTest:
    if live:
        output = _ask_apache(program, ["-t", "-D", "DUMP_INCLUDES"])[1]
        loaded = re.findall(r"(?m)^\s*\([^)]*\)\s+(/.+)$", output)
        if loaded and path not in {Path(name).resolve() for name in loaded}:
            return ConfigTest(None, "the installed Apache does not load this file")
    arguments = ["-t"] if live else ["-t", "-f", str(path)]

    def run() -> TestRun:
        code, output, used, answered = _ask_apache(program, arguments)
        return TestRun(code == 0, " ".join([used, *arguments]), _clean(output), answered=answered)

    module = next((str(m) for m in (f / "mod_ssl.so" for f in _apache_folders(program)[1]) if m.exists()), None)
    return ConfigTest(_asks_library(run, path, module, "Apache", certain=False))


def _haproxy_test(program: str, path: Path, text: str, live: bool) -> ConfigTest:
    main = path.parent / "haproxy.cfg" if (path.parent / "haproxy.cfg").exists() else path.parent.parent / "haproxy.cfg"
    alone = path.name == "haproxy.cfg" or not live or not main.exists() or re.search(r"(?m)^\s*global\b", text)
    files = [path] if alone else [main, path]
    command = [program, "-c", *(part for f in files for part in ("-f", str(f)))]
    return ConfigTest(_asks_library(lambda: _tested(command), path, program, "HAProxy", certain=True))


_POSTGRES_FOLDERS = (
    "usr/lib/postgresql/*/bin", "usr/pgsql-*/bin", "usr/lib/postgresql*/bin",
    "opt/homebrew/opt/postgresql@*/bin", "usr/local/opt/postgresql@*/bin",
    "Applications/Postgres.app/Contents/Versions/*/bin", "Library/PostgreSQL/*/bin",
)  # fmt: skip


def _postgres_wanted(path: Path) -> str | None:
    """The PostgreSQL version a config belongs to: from the data folder, or from Debian's path."""
    try:
        said = (path.parent / "PG_VERSION").read_text(encoding="ascii", errors="replace").strip()
    except OSError:
        said = ""
    if re.fullmatch(r"\d\d?", said):
        return said
    return next((part for part in path.parts if re.fullmatch(r"\d\d?", part)), None)


def _postgres_for(path: Path, avoid: Path | None) -> str | None:
    """Find the `postgres` that reads this file. Several versions are often installed side by side.

    An older one refuses settings it does not know, so its answer says nothing about the file.
    """
    wanted = _postgres_wanted(path)
    on_path = find_program(("postgres",), avoid)
    folders = sorted((f for pattern in _POSTGRES_FOLDERS for f in Path("/").glob(pattern)), reverse=True)
    programs = [p for p in (on_path, *(str(f / "postgres") for f in folders if (f / "postgres").exists())) if p]
    if avoid is not None:
        programs = [p for p in programs if not _inside(Path(p).resolve(), avoid)]
    if wanted is None:
        return programs[0] if programs else None
    for program in programs:
        found = re.search(r"PostgreSQL\) (\d+)", _run([program, "--version"])[1])
        if found and found[1] == wanted:
            return program
    return None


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
    elif config_type == "apache":
        built_with = _apache_folders(program)[0]
        folders += [built_with] if built_with else []
    return [f.resolve() for f in folders if f.is_dir()]


def program_for(config_type: str, path: Path, avoid: Path | None = None) -> str | None:
    """Find the server that reads this file. Packaged PostgreSQL versions sit in folders of their own."""
    if config_type == "postgresql":
        return _postgres_for(path, avoid)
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
        wanted = _postgres_wanted(path) if config_type == "postgresql" else None
        return ConfigTest(None, f"{name}{f' {wanted}' if wanted else ''} is not installed here")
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
