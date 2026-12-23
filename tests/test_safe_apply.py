"""`remediate --apply`: a fix the server refuses is taken back, and one it takes is confirmed.

Most tests use small scripts in place of the servers, so that they run the same everywhere. The
last ones use the real nginx and sshd where those are installed.
"""

import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys

import pytest

from pqaudit import safeapply, servertest
from pqaudit.cli import main
from pqaudit.remediate import generate_remediation_patches
from pqaudit.safeapply import CONFIRMED, LEFT_ALONE, PARTIAL, ROLLED_BACK, UNTESTED, apply_safely


pytestmark = pytest.mark.skipif(os.name == "nt", reason="uses shell scripts as servers")

OLD = "events {}\nhttp {\n  ssl_protocols TLSv1 TLSv1.2;\n}\n"


@pytest.fixture
def box(tmp_path, monkeypatch):
    """A folder for servers, and one that counts as their own config folder."""
    programs, live = tmp_path / "bin", tmp_path / "etc"
    programs.mkdir()
    live.mkdir()
    monkeypatch.setenv("PATH", str(programs))
    monkeypatch.setattr(servertest, "_SYSTEM_BIN", ())
    monkeypatch.setattr(servertest, "_CONFIG_FOLDERS", {kind: (str(live),) for kind in servertest._PROGRAMS})
    monkeypatch.setattr(servertest, "library_knows_group", lambda linked, group="": True)
    monkeypatch.setattr(servertest, "_POSTGRES_FOLDERS", ())
    return tmp_path


def server(box: Path, name: str, body: str) -> Path:
    """Install a script as a server. Every call is written to a log."""
    path = box / "bin" / name
    path.write_text(f'#!/bin/sh\necho "$0 $@" >> "{box}/calls"\n{body}\n', encoding="utf-8")
    path.chmod(0o755)
    return path


def calls(box: Path) -> str:
    log = box / "calls"
    return log.read_text(encoding="utf-8") if log.exists() else ""


def refuses(word: str, version: str) -> str:
    """A server that prints its version, and refuses a config that holds a word."""
    return (
        f'case "$1" in -V) echo "{version}"; exit 0;; esac\n'
        f'for last; do :; done\nif /bin/grep -q {word} "$last"; then echo "unknown group {word}"; exit 1; fi\nexit 0'
    )


def apply(path: Path, **options):
    return apply_safely(generate_remediation_patches(path), root=path, **options)


def config(box: Path, name: str = "nginx.conf", text: str = OLD, folder: str = "etc") -> Path:
    path = box / folder / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


# -- the gate: a broken patch rolls back by itself, a good one is confirmed --------------------------


def test_a_good_patch_is_tested_confirmed_and_backed_up(box):
    server(box, "nginx", "exit 0")
    path = config(box)
    (result,) = apply(path)
    assert result.status == CONFIRMED and result.done
    assert "X25519MLKEM768" in path.read_text(encoding="utf-8")
    assert Path(result.backup).read_text(encoding="utf-8") == OLD
    assert [f.split(":")[0] for f in result.fixed] == ["SHA-1"]
    assert result.test_command.endswith(f"nginx -t -c {path}")


def test_a_broken_patch_rolls_back(box):
    server(box, "nginx", refuses("TLSv1.3", "nginx version: nginx/1.10.0\nbuilt with OpenSSL 1.0.2"))
    path = config(box)
    (result,) = apply(path)
    assert result.status == ROLLED_BACK and not result.done and result.backup is None
    assert path.read_text(encoding="utf-8") == OLD
    assert os.listdir(path.parent) == ["nginx.conf"], "nothing is left behind"
    assert "nginx 1.10.0, OpenSSL 1.0.2" in result.detail and "unknown group" in result.server_message


def test_old_software_gets_the_rest_of_the_patch(box):
    server(box, "nginx", refuses("MLKEM", "nginx version: nginx/1.24.0\nbuilt with OpenSSL 3.0.13"))
    path = config(box)
    (result,) = apply(path)
    assert result.status == PARTIAL and not result.done
    assert path.read_text(encoding="utf-8") == OLD.replace("TLSv1 TLSv1.2", "TLSv1.3 TLSv1.2")
    assert "nginx 1.24.0, OpenSSL 3.0.13 refuses it" in result.detail and "OpenSSL 3.5" in result.detail


def test_old_openssh_gets_the_key_exchange_it_has(box):
    server(box, "sshd", refuses("mlkem", ""))
    server(box, "ssh", 'echo "OpenSSH_9.6p1 Ubuntu, OpenSSL 3.0.13"')
    path = config(box, "sshd_config", "Port 22\n")
    (result,) = apply(path)
    assert result.status == CONFIRMED and "OpenSSH 9.6p1 does not know ML-KEM" in result.detail
    assert path.read_text(encoding="utf-8") == "Port 22\nKexAlgorithms ^sntrup761x25519-sha512@openssh.com\n"


def test_a_setting_that_another_file_wins_is_not_confirmed(box):
    """sshd uses the first KexAlgorithms it reads and says nothing about the others."""
    server(box, "sshd", 'if [ "$1" = -T ]; then echo "kexalgorithms curve25519-sha256"; fi; exit 0')
    path = config(box, "sshd_config", "Include x.d/*.conf\n")
    (result,) = apply(path)
    assert result.status == ROLLED_BACK and "sets KexAlgorithms first" in result.detail
    assert path.read_text(encoding="utf-8") == "Include x.d/*.conf\n"


@pytest.mark.parametrize("knows", [False, None])
def test_a_server_whose_own_test_misses_unknown_groups(box, monkeypatch, knows):
    """`apachectl -t` says "Syntax OK" to a group list that stops Apache from starting."""
    monkeypatch.setattr(servertest, "library_knows_group", lambda linked, group="": knows)
    server(box, "apachectl", 'if [ "$3" = DUMP_INCLUDES ]; then exit 0; fi; echo "Syntax OK"')
    path = config(box, "ssl.conf", "SSLProtocol all -SSLv3\n")
    (result,) = apply(path)
    assert result.status == PARTIAL and "MLKEM" not in path.read_text(encoding="utf-8")
    assert "does not check group names" in result.detail or "does not say so" in result.detail


APACHE_ITSELF = '''case "$1" in
-v) echo "Server version: Apache/2.4.66 (Ubuntu)"; exit 0;;
-V) echo " -D HTTPD_ROOT=\\"${0%/bin/*}\\""; exit 0;;
esac
for last; do :; done
if /bin/grep -q BROKEN "$last"; then echo "AH00526: Syntax error on line 1 of $last"; exit 1; fi
echo "Syntax OK"'''
# Debian's script makes folders before it starts Apache, and Red Hat's takes one argument.
WRAPPERS = [
    'echo "mkdir: Permission denied"; exit 1',
    'if [ -n "$2" ]; then echo "Passing arguments to httpd using apachectl is no longer supported."; exit 1; fi\n' + APACHE_ITSELF,
]


@pytest.mark.parametrize("wrapper", WRAPPERS)
@pytest.mark.parametrize("own", ["apache2", "httpd"])
def test_apache_is_asked_itself_when_its_script_gives_up(box, monkeypatch, wrapper, own):
    server(box, "apachectl", wrapper)
    server(box, own, APACHE_ITSELF)
    asked: list[str] = []
    monkeypatch.setattr(servertest, "library_knows_group", lambda linked, group="": not asked.append(linked))
    (box / "modules").mkdir()
    (box / "modules" / "mod_ssl.so").touch()
    path = config(box, "ssl.conf", "SSLProtocol all -SSLv3\n", folder="checkout")
    (result,) = apply(path, any_folder=True)
    assert result.status == CONFIRMED and "MLKEM" in path.read_text(encoding="utf-8")
    assert result.test_command == f"{box}/bin/{own} -t -f {path}" and result.software == "Apache 2.4.66"
    assert asked == [f"{box}/modules/mod_ssl.so"]
    bad = config(box, "bad.conf", "SSLProtocol all -SSLv3\n# BROKEN\n", folder="checkout")
    (result,) = apply(bad, any_folder=True)
    assert result.status == LEFT_ALONE and "as it is now" in result.detail and "Syntax error" in result.server_message


@pytest.mark.parametrize(
    "own", [None, 'echo "AH00111: Config variable ${APACHE_RUN_DIR} is not defined"; echo "apache2: Syntax error"; exit 1']
)
def test_a_test_that_could_not_run_does_not_blame_the_file(box, own):
    """Without Debian's script, Apache misses the variables that the script sets."""
    server(box, "apachectl", WRAPPERS[0])
    if own:
        server(box, "apache2", own.replace("$", "\\$"))
    path = config(box, "ssl.conf", "SSLProtocol all -SSLv3\n")
    (result,) = apply(path)
    assert result.status == LEFT_ALONE and "says nothing about this file" in result.detail
    assert "mkdir: Permission denied" in result.server_message and "as it is now" not in result.detail
    assert path.read_text(encoding="utf-8") == "SSLProtocol all -SSLv3\n"


def test_only_the_apache_beside_the_script_is_asked(box, monkeypatch):
    server(box, "apachectl", WRAPPERS[0])
    other = box / "other"
    other.mkdir()
    server(box, "httpd", APACHE_ITSELF).rename(other / "httpd")
    monkeypatch.setenv("PATH", f"{box}/bin:{other}")
    path = config(box, "ssl.conf", "SSLProtocol all -SSLv3\n")
    assert apply(path)[0].status == LEFT_ALONE and str(other) not in calls(box)


def test_a_server_that_does_not_answer_does_not_blame_the_file(box, monkeypatch):
    server(box, "nginx", "exec /bin/sleep 5")
    monkeypatch.setattr(servertest, "_TIMEOUT_SECONDS", 0.2)
    path = config(box)
    (result,) = apply(path)
    assert result.status == LEFT_ALONE and "could not run here" in result.detail and "no answer after" in result.server_message


def test_a_config_that_was_broken_before_is_left_alone(box):
    server(box, "nginx", 'echo "no such certificate"; exit 1')
    path = config(box)
    (result,) = apply(path)
    assert result.status == LEFT_ALONE and "as it is now" in result.detail and "no such certificate" in result.server_message
    assert path.read_text(encoding="utf-8") == OLD and os.listdir(path.parent) == ["nginx.conf"]


def test_a_patch_that_the_new_scan_does_not_confirm_rolls_back(box, monkeypatch):
    server(box, "nginx", "exit 0")
    monkeypatch.setattr(safeapply, "_broken", lambda items, seen=[]: seen.append(1) or ({"MD5: new"} if len(seen) > 1 else set()))
    path = config(box)
    (result,) = apply(path)
    assert result.status == ROLLED_BACK and "did not report before: MD5: new" in result.detail
    assert path.read_text(encoding="utf-8") == OLD


def test_every_file_stands_on_its_own(box):
    server(box, "nginx", refuses("BROKEN", "nginx/1.29.0"))
    good, bad = config(box, "a-nginx.conf"), config(box, "b-nginx.conf", OLD + "# BROKEN\n")
    results = {Path(r.path).name: r.status for r in apply(box / "etc")}
    assert results == {"a-nginx.conf": CONFIRMED, "b-nginx.conf": LEFT_ALONE}
    assert "MLKEM" in good.read_text(encoding="utf-8") and "MLKEM" not in bad.read_text(encoding="utf-8")


# -- what is run, and on what --------------------------------------------------------------------


def test_a_file_outside_the_servers_folder_is_not_given_to_the_server(box):
    """A config can load code, so a checkout of somebody's repository is never tested unasked."""
    server(box, "nginx", "exit 0")
    path = config(box, folder="checkout")
    (result,) = apply(path)
    assert result.status == UNTESTED and "--test" in result.detail and "load code" in result.detail
    assert str(path) not in calls(box)
    path.write_text(OLD, encoding="utf-8")
    (result,) = apply(path, any_folder=True)
    assert result.status == CONFIRMED and str(path) in calls(box)


def test_a_program_in_the_folder_being_fixed_is_never_run(box, monkeypatch):
    path = config(box, folder="checkout")
    planted = box / "checkout" / "nginx"
    planted.write_text(f'#!/bin/sh\ntouch "{box}/ran"\n', encoding="utf-8")
    planted.chmod(0o755)
    monkeypatch.setenv("PATH", os.pathsep.join([str(box / "checkout"), ".", "", str(box / "bin")]))
    monkeypatch.chdir(box / "checkout")
    (result,) = apply(box / "checkout", any_folder=True)
    assert result.status == UNTESTED and "not installed" in result.detail and not (box / "ran").exists()
    assert "MLKEM" in path.read_text(encoding="utf-8")


def test_a_file_nginx_does_not_load_is_not_called_tested(box):
    server(box, "nginx", 'if [ "$1" = -T ]; then echo "# configuration file /etc/nginx/nginx.conf:"; fi; exit 0')
    path = config(box, "site.conf", "server { ssl_protocols TLSv1; }\n")
    (result,) = apply(path)
    assert result.status == UNTESTED and "does not load this file" in result.detail
    server(box, "nginx", f'if [ "$1" = -T ]; then echo "# configuration file {path}:"; fi; exit 0')
    path.write_text("server { ssl_protocols TLSv1; }\n", encoding="utf-8")
    (result,) = apply(path)
    assert result.status == CONFIRMED


def test_options(box):
    server(box, "nginx", "exit 1")
    path = config(box)
    assert apply(path, test=False)[0].status == UNTESTED and calls(box) == ""
    path.write_text(OLD, encoding="utf-8")
    outside = config(box, folder="checkout")
    assert apply(outside, require_test=True)[0].status == LEFT_ALONE
    assert outside.read_text(encoding="utf-8") == OLD


def test_server_output_cannot_steer_the_terminal(box):
    server(box, "nginx", "printf 'bad \\033[2J\\033]0;x\\007 file'; exit 1")
    message = apply(config(box))[0].server_message
    assert "\x1b" not in message and "\x07" not in message and "bad" in message


def test_a_server_that_hangs_counts_as_a_refusal(box, monkeypatch):
    monkeypatch.setattr(servertest, "_TIMEOUT_SECONDS", 0.3)
    server(box, "nginx", "exec /bin/sleep 5")
    (result,) = apply(config(box))
    assert result.status == LEFT_ALONE and "no answer" in result.server_message


# -- the files themselves --------------------------------------------------------------------------


@pytest.mark.parametrize("raw", [OLD.replace("\n", "\r\n").encode(), OLD.encode() + b"# caf\xe9\n"])
def test_a_rollback_restores_every_byte(box, raw):
    server(box, "nginx", refuses("TLSv1.3", "nginx/1.10.0"))
    path = config(box)
    path.write_bytes(raw)
    path.chmod(0o640)
    assert apply(path)[0].status == ROLLED_BACK
    assert path.read_bytes() == raw and stat.S_IMODE(path.stat().st_mode) == 0o640


def test_an_earlier_backup_is_never_covered(box):
    server(box, "nginx", "exit 0")
    path = config(box)
    path.chmod(0o640)
    (path.parent / "nginx.conf.bak").write_text("the original", encoding="utf-8")
    (result,) = apply(path)
    assert result.backup.endswith("nginx.conf.1.bak")
    assert stat.S_IMODE(Path(result.backup).stat().st_mode) == 0o640, "the copy is as private as the file"
    assert (path.parent / "nginx.conf.bak").read_text(encoding="utf-8") == "the original"
    assert generate_remediation_patches(path.parent) == (), "a numbered backup is not a config"


def test_a_rollback_keeps_a_backup_from_an_earlier_run(box):
    server(box, "nginx", refuses("TLSv1.3", "nginx/1.10.0"))
    path = config(box)
    earlier = path.parent / "nginx.conf.bak"
    earlier.write_text(OLD, encoding="utf-8")
    assert apply(path)[0].status == ROLLED_BACK and earlier.exists()


def test_a_backup_in_sites_enabled_is_not_loaded_as_a_site(box):
    """Debian's nginx includes `sites-enabled/*`, which would load `site.bak` as a second server."""
    path = config(box, "sites-enabled/nginx-site")
    assert Path(apply(path)[0].backup).name == ".nginx-site.bak"


def test_the_old_file_comes_back_when_the_run_is_interrupted(box, monkeypatch):
    path = config(box)
    monkeypatch.setattr(safeapply, "_scan_objection", lambda *a: (_ for _ in ()).throw(KeyboardInterrupt))
    with pytest.raises(KeyboardInterrupt):
        apply(path)
    assert path.read_text(encoding="utf-8") == OLD


def test_a_file_that_changed_meanwhile_is_left_alone(box):
    path = config(box)
    patches = generate_remediation_patches(path)
    path.write_text(OLD + "# edited\n", encoding="utf-8")
    (result,) = apply_safely(patches, root=path)
    assert result.status == LEFT_ALONE and path.read_text(encoding="utf-8") == OLD + "# edited\n"


def test_nothing_is_written_through_a_symlink_or_outside_the_root(box):
    path = config(box)
    patches = generate_remediation_patches(path)
    with pytest.raises(ValueError, match="outside"):
        apply_safely(patches, root=box / "bin")
    moved = path.rename(box / "moved.conf")
    path.symlink_to(moved)
    with pytest.raises(ValueError, match="symlink"):
        apply_safely(patches, root=path.parent)
    assert moved.read_text(encoding="utf-8") == OLD


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root may write anything")
def test_a_file_that_may_not_be_changed(box):
    path = config(box)
    path.chmod(0o444)
    assert apply(path)[0].status == LEFT_ALONE


# -- the command -----------------------------------------------------------------------------------


def test_command_line(box, capsys):
    server(box, "nginx", refuses("MLKEM", "nginx/1.24.0\nbuilt with OpenSSL 3.0.13"))
    path = config(box)
    assert main(["remediate", str(path)]) == 0
    assert path.read_text(encoding="utf-8") == OLD and calls(box) == "", "a dry run changes and runs nothing"
    capsys.readouterr()
    assert main(["remediate", str(path), "--apply", "--format", "json"]) == 1
    out, err = capsys.readouterr()
    data = json.loads(out)
    assert data["results"][0]["status"] == PARTIAL and data["applied_files"] == [str(path)]
    assert "partly applied" in err and "No server was reloaded" in err
    path.write_text(OLD, encoding="utf-8")
    server(box, "nginx", "exit 0")
    assert main(["remediate", str(path), "--apply"]) == 0
    with pytest.raises(SystemExit):
        main(["remediate", str(path), "--apply", "--test", "--no-test"])


def test_the_command_says_what_was_taken_back(box, capsys):
    server(box, "nginx", refuses("TLSv1.3", "nginx/1.10.0"))
    assert main(["remediate", str(config(box)), "--apply", "--format", "text"]) == 1
    err = capsys.readouterr().err
    assert "rolled back" in err and "tried, then taken back:" in err and "Changed" not in err


def test_manual_steps_are_shown_and_keep_a_diff_clean(tmp_path, capsys):
    (tmp_path / "main.tf").write_text(
        'resource "aws_kms_key" "k" {\n  customer_master_key_spec = "RSA_2048"\n  key_usage = "SIGN_VERIFY"\n}\n',
        encoding="utf-8",
    )
    assert main(["remediate", str(tmp_path)]) == 0
    out, err = capsys.readouterr()
    assert "KMS" not in out and "1 more fix" in err
    main(["remediate", str(tmp_path), "--format", "text"])
    assert "Needs a decision from you" in capsys.readouterr().out


# -- real servers ------------------------------------------------------------------------------------


def _real(name: str) -> str | None:
    return next((p for d in servertest._SYSTEM_BIN if (p := shutil.which(name, path=d))), None)


@pytest.mark.skipif(_real("nginx") is None, reason="nginx is not installed")
def test_whatever_happens_the_real_nginx_still_takes_the_file(tmp_path):
    path = tmp_path / "nginx.conf"
    path.write_text(f"pid {tmp_path}/pid;\nerror_log stderr;\n{OLD}", encoding="utf-8")
    test = [_real("nginx"), "-t", "-c", str(path)]
    if subprocess.run(test, capture_output=True, check=False).returncode:
        pytest.skip("this nginx cannot test a config here")
    (result,) = apply(path, any_folder=True)
    assert result.status in (CONFIRMED, PARTIAL)
    assert subprocess.run(test, capture_output=True, check=False).returncode == 0
    knows = servertest.library_knows_group(test[0])
    if knows is not None:
        assert (result.status == CONFIRMED) is knows
        assert ("MLKEM" in path.read_text(encoding="utf-8")) is knows


@pytest.mark.skipif(_real("sshd") is None or _real("ssh-keygen") is None, reason="sshd is not installed")
def test_whatever_happens_the_real_sshd_still_takes_the_file(tmp_path):
    path, key = tmp_path / "sshd_config", tmp_path / "key"
    path.write_text(f"HostKey {key}\nMACs hmac-sha1,hmac-sha2-256\nMatch User x\n  X11Forwarding no\n", encoding="utf-8")
    subprocess.run([_real("ssh-keygen"), "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    test = [_real("sshd"), "-t", "-f", str(path)]
    if subprocess.run(test, capture_output=True, check=False).returncode:
        pytest.skip("this sshd cannot test a config here")
    (result,) = apply(path, any_folder=True)
    assert result.status in (CONFIRMED, PARTIAL) and "hmac-sha1," not in path.read_text(encoding="utf-8")
    assert subprocess.run(test, capture_output=True, check=False).returncode == 0


@pytest.mark.skipif(not sys.platform.startswith("linux") or _real("nginx") is None, reason="needs ldd and nginx")
def test_the_library_question_tells_known_groups_from_unknown_ones():
    nginx = _real("nginx")
    if servertest.library_knows_group(nginx, "X25519") is None:
        pytest.skip("this nginx has OpenSSL built in")
    assert servertest.library_knows_group(nginx, "X25519") is True
    assert servertest.library_knows_group(nginx, "NOSUCHGROUP") is False
