"""Regressions for the v1.0.3 audit pass.

Each test pins a defect found by auditing the implementation rather than the
behaviour anyone had reported.
"""

from __future__ import annotations

import importlib.util
import struct
import sys
from pathlib import Path

import pytest

from pqaudit.pcap import MAX_PCAP_BYTES, PcapSSHFlow, scan_pcap_file
from pqaudit.report import fails_pq_kex_policy
from pqaudit.ssh import SSHProbeResult

ROOT = Path(__file__).resolve().parents[1]


def _ssh(*kex: str) -> SSHProbeResult:
    from pqaudit.ssh import is_mlkem_ssh_kex, ssh_kex_pq_family

    pq = tuple(k for k in kex if ssh_kex_pq_family(k))
    return SSHProbeResult(
        host="example.test",
        port=22,
        banner="SSH-2.0-OpenSSH_9.6",
        kex_algorithms=kex,
        pq_kex_supported=bool(pq),
        pq_kex_algorithms=pq,
        mlkem_kex_algorithms=tuple(k for k in kex if is_mlkem_ssh_kex(k)),
    )


SNTRUP = "sntrup761x25519-sha512@openssh.com"
MLKEM = "mlkem768x25519-sha256"


class TestRequireMlkemGate:
    """--require-pq-kex accepted sntrup761, which no NIST or CNSA 2.0 policy does."""

    def test_sntrup_passes_the_lenient_gate(self) -> None:
        assert fails_pq_kex_policy(ssh_probes=(_ssh(SNTRUP),)) is False

    def test_sntrup_fails_the_strict_gate(self) -> None:
        assert fails_pq_kex_policy(ssh_probes=(_ssh(SNTRUP),), require_mlkem=True) is True

    def test_mlkem_passes_both_gates(self) -> None:
        probe = _ssh(MLKEM)
        assert fails_pq_kex_policy(ssh_probes=(probe,)) is False
        assert fails_pq_kex_policy(ssh_probes=(probe,), require_mlkem=True) is False

    def test_classical_fails_both_gates(self) -> None:
        probe = _ssh("curve25519-sha256")
        assert fails_pq_kex_policy(ssh_probes=(probe,)) is True
        assert fails_pq_kex_policy(ssh_probes=(probe,), require_mlkem=True) is True

    def test_strict_gate_is_accepted_by_each_subcommand(self, tmp_path: Path) -> None:
        """argparse exits 2 on an unknown flag, so a clean return proves it is wired up."""
        from pqaudit.cli import main

        for sub in ("scan", "audit"):
            assert main([sub, "--require-mlkem", "--path", str(tmp_path)]) in (0, 2)

        capture = tmp_path / "tiny.pcap"
        capture.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        assert main(["pcap", "--require-mlkem", str(capture)]) in (0, 2)


class TestPcapSizeGuard:
    """A capture was read whole with no cap, unlike every other file reader."""

    def test_limit_is_declared_and_bounded(self) -> None:
        assert 0 < MAX_PCAP_BYTES <= 1_000_000_000

    def test_oversized_capture_is_refused_with_guidance(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pqaudit import pcap as pcap_module

        big = tmp_path / "huge.pcap"
        big.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        monkeypatch.setattr(pcap_module, "MAX_PCAP_BYTES", 8)

        with pytest.raises(ValueError) as excinfo:
            scan_pcap_file(big)
        message = str(excinfo.value)
        assert "limit" in message
        assert "editcap" in message, "the error should say how to slice the capture"

    def test_normal_capture_is_not_refused(self, tmp_path: Path) -> None:
        small = tmp_path / "small.pcap"
        small.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        scan_pcap_file(small)  # must not raise


class TestPcapFlowFamilies:
    """Captured SSH flows conflated the families the live prober separates."""

    def test_sntrup_flow_is_not_reported_as_mlkem(self) -> None:
        flow = PcapSSHFlow(endpoint="a:22", peer="b:5", pq_kex_supported=True, pq_kex_algorithms=(SNTRUP,))
        assert flow.mlkem_kex_supported is False
        assert flow.to_dict()["mlkem_kex_supported"] is False

    def test_mlkem_flow_is_reported_as_mlkem(self) -> None:
        flow = PcapSSHFlow(
            endpoint="a:22",
            peer="b:5",
            pq_kex_supported=True,
            pq_kex_algorithms=(MLKEM,),
            mlkem_kex_algorithms=(MLKEM,),
        )
        assert flow.mlkem_kex_supported is True


class TestLeaderboardFamilyDerivation:
    """Rows captured before the field existed must not be mislabelled non-NIST."""

    @staticmethod
    def _module():
        path = ROOT / "scripts" / "update_leaderboard.py"
        spec = importlib.util.spec_from_file_location("_leaderboard", path)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        sys.modules["_leaderboard"] = mod
        spec.loader.exec_module(mod)
        return mod

    def test_legacy_row_without_the_field_is_classified_from_algorithms(self) -> None:
        mod = self._module()
        legacy = {"pq_kex_algorithms": [MLKEM, SNTRUP]}  # no mlkem_kex_supported key
        assert mod._row_mlkem(legacy) is True
        assert mod._row_pq_family(legacy) == "ml-kem"

    def test_legacy_sntrup_only_row_is_not_mlkem(self) -> None:
        mod = self._module()
        legacy = {"pq_kex_algorithms": [SNTRUP]}
        assert mod._row_mlkem(legacy) is False
        assert mod._row_pq_family(legacy) == "sntrup"

    def test_explicit_field_wins_when_present(self) -> None:
        mod = self._module()
        assert mod._row_mlkem({"mlkem_kex_supported": False, "pq_kex_algorithms": []}) is False


class TestRemediateSymlinkContainment:
    """`remediate --apply` followed symlinks, writing outside the scanned tree."""

    @staticmethod
    def _tree(tmp_path: Path) -> tuple[Path, Path, Path]:
        repo = tmp_path / "repo"
        outside = tmp_path / "outside"
        repo.mkdir()
        outside.mkdir()
        victim = outside / "sshd_config"
        victim.write_text("KexAlgorithms curve25519-sha256\nCiphers aes128-cbc\n", encoding="utf-8")
        (repo / "sshd_config").symlink_to(victim)
        legit = repo / "real_sshd_config"
        legit.write_text("KexAlgorithms curve25519-sha256\nCiphers aes128-cbc\n", encoding="utf-8")
        return repo, victim, legit

    def test_symlinked_config_is_not_offered_as_a_patch(self, tmp_path: Path) -> None:
        from pqaudit.remediate import generate_remediation_patches

        repo, victim, _ = self._tree(tmp_path)
        targets = {Path(p.path).name for p in generate_remediation_patches(repo)}
        assert "sshd_config" not in targets, "a symlink must not be a remediation target"
        assert "real_sshd_config" in targets, "real files in the tree must still be patched"

    def test_apply_leaves_the_file_outside_the_tree_untouched(self, tmp_path: Path) -> None:
        from pqaudit.remediate import apply_remediation_patches, generate_remediation_patches

        repo, victim, legit = self._tree(tmp_path)
        before = victim.read_text(encoding="utf-8")
        apply_remediation_patches(generate_remediation_patches(repo), backup=False, root=repo)
        assert victim.read_text(encoding="utf-8") == before
        assert "mlkem768x25519-sha256" in legit.read_text(encoding="utf-8")

    def test_apply_refuses_a_patch_aimed_outside_the_root(self, tmp_path: Path) -> None:
        from pqaudit.remediate import apply_remediation_patches, generate_config_patch

        repo, victim, _ = self._tree(tmp_path)
        rogue = generate_config_patch(victim.read_text(encoding="utf-8"), str(victim))
        assert rogue is not None
        with pytest.raises(ValueError, match="outside"):
            apply_remediation_patches([rogue], backup=False, root=repo)
        assert "mlkem" not in victim.read_text(encoding="utf-8")

    def test_apply_without_a_root_keeps_the_old_behaviour(self, tmp_path: Path) -> None:
        """Library callers that pass no root are not silently restricted."""
        from pqaudit.remediate import apply_remediation_patches, generate_config_patch

        plain = tmp_path / "sshd_config"
        plain.write_text("Ciphers aes128-cbc\n", encoding="utf-8")
        patch = generate_config_patch(plain.read_text(encoding="utf-8"), str(plain))
        assert patch is not None
        assert apply_remediation_patches([patch], backup=False) == (str(plain),)


class TestConfigDetectionDoesNotMatchSourceFiles:
    """`--apply` rewrote any file whose text contained a config directive.

    Content sniffing ran on every file, so a Python module mentioning `Ciphers`
    was treated as an sshd_config and had a KexAlgorithms line appended to it,
    leaving a SyntaxError. Source, docs and data files must never be rewritten.
    """

    SSH_TEXT = "KexAlgorithms curve25519-sha256\nCiphers aes128-cbc\n"
    NGINX_TEXT = "server {\n  ssl_protocols TLSv1.1 TLSv1.2;\n  ssl_ciphers DES-CBC3-SHA;\n}\n"

    @pytest.mark.parametrize(
        "filename",
        ["ssh.py", "module.pyi", "notes.md", "guide.rst", "app.js", "main.go", "data.json"],
    )
    def test_source_and_doc_files_are_never_configs(self, filename: str) -> None:
        from pqaudit.remediate import detect_config_type, generate_config_patch

        assert detect_config_type(filename, self.SSH_TEXT) is None
        assert detect_config_type(filename, self.NGINX_TEXT) is None
        assert generate_config_patch(self.SSH_TEXT, filename) is None

    @pytest.mark.parametrize(
        "filename",
        ["sshd_config", "ssh_config", "nginx.conf", "custom.conf", "openssl.cnf", "server.cfg"],
    )
    def test_real_config_files_are_still_detected(self, filename: str) -> None:
        from pqaudit.remediate import detect_config_type

        assert detect_config_type(filename, self.SSH_TEXT) is not None

    def test_apply_leaves_a_python_module_parseable(self, tmp_path: Path) -> None:
        import ast

        from pqaudit.remediate import apply_remediation_patches, generate_remediation_patches

        module = tmp_path / "ssh.py"
        module.write_text('CIPHERS = """\nCiphers aes128-cbc\n"""\n', encoding="utf-8")
        real = tmp_path / "sshd_config"
        real.write_text(self.SSH_TEXT, encoding="utf-8")

        apply_remediation_patches(
            generate_remediation_patches(tmp_path), backup=False, root=tmp_path
        )
        ast.parse(module.read_text(encoding="utf-8"))  # must not raise
        assert "mlkem768x25519-sha256" in real.read_text(encoding="utf-8")


class TestRemediateRepeatedRunsAndFileFidelity:
    """Defects found by running `--apply` more than once and on real-world files."""

    WEAK = "Port 22\nKexAlgorithms curve25519-sha256\nCiphers aes128-cbc\n"

    @staticmethod
    def _apply(tree: Path) -> None:
        from pqaudit.remediate import apply_remediation_patches, generate_remediation_patches

        apply_remediation_patches(generate_remediation_patches(tree), root=tree)

    def test_backup_is_not_itself_patched_on_a_later_run(self, tmp_path: Path) -> None:
        """`.bak` matched the sshd_config name check, so re-runs patched the backup."""
        cfg = tmp_path / "sshd_config"
        cfg.write_text(self.WEAK, encoding="utf-8")

        for _ in range(3):
            self._apply(tmp_path)

        backups = sorted(p.name for p in tmp_path.iterdir() if ".bak" in p.name)
        assert backups == ["sshd_config.bak"], f"backups compounded: {backups}"
        assert (tmp_path / "sshd_config.bak").read_text(encoding="utf-8") == self.WEAK
        assert "mlkem768x25519-sha256" in cfg.read_text(encoding="utf-8")

    def test_backup_suffixes_are_never_config_targets(self) -> None:
        from pqaudit.remediate import detect_config_type

        for name in ("sshd_config.bak", "nginx.conf.orig", "nginx.conf.rej", "sshd_config.swp"):
            assert detect_config_type(name, self.WEAK) is None, name

    def test_patching_is_idempotent(self, tmp_path: Path) -> None:
        cfg = tmp_path / "sshd_config"
        cfg.write_text(self.WEAK, encoding="utf-8")
        self._apply(tmp_path)
        once = cfg.read_text(encoding="utf-8")
        self._apply(tmp_path)
        assert cfg.read_text(encoding="utf-8") == once
        assert once.count("KexAlgorithms") == 1
        assert once.count("Ciphers") == 1

    def test_backup_does_not_widen_permissions(self, tmp_path: Path) -> None:
        """A 0600 config must not get a world-readable backup."""
        import stat as stat_module

        cfg = tmp_path / "sshd_config"
        cfg.write_text(self.WEAK, encoding="utf-8")
        cfg.chmod(0o600)
        self._apply(tmp_path)
        mode = stat_module.S_IMODE((tmp_path / "sshd_config.bak").stat().st_mode)
        assert mode == 0o600, f"backup mode widened to {oct(mode)}"

    def test_crlf_line_endings_survive(self, tmp_path: Path) -> None:
        cfg = tmp_path / "sshd_config"
        cfg.write_bytes(self.WEAK.replace("\n", "\r\n").encode())
        self._apply(tmp_path)
        raw = cfg.read_bytes()
        assert b"\r\n" in raw
        assert b"\n" not in raw.replace(b"\r\n", b""), "mixed endings introduced"
        assert b"\r\n" in (tmp_path / "sshd_config.bak").read_bytes()

    def test_lf_line_endings_are_not_converted(self, tmp_path: Path) -> None:
        cfg = tmp_path / "sshd_config"
        cfg.write_bytes(self.WEAK.encode())
        self._apply(tmp_path)
        assert b"\r\n" not in cfg.read_bytes()


class TestRemediateEncodingAndPortability:
    """Encoding and case-handling defects found by probing non-UTF-8 and Windows-style names."""

    LATIN1 = "# Maintained by Jos\xe9\nPort 22\nCiphers aes128-cbc\n"

    def test_non_utf8_config_is_patched_not_silently_skipped(self, tmp_path: Path) -> None:
        """`audit` reported these files as P0 while `remediate` silently skipped them."""
        from pqaudit.remediate import apply_remediation_patches, generate_remediation_patches

        cfg = tmp_path / "sshd_config"
        cfg.write_bytes(self.LATIN1.encode("latin-1"))

        patches = generate_remediation_patches(tmp_path)
        assert patches, "a latin-1 config must still be a remediation target"
        apply_remediation_patches(patches, root=tmp_path)
        assert "mlkem768x25519-sha256" in cfg.read_text(encoding="latin-1")

    def test_non_utf8_bytes_survive_the_round_trip(self, tmp_path: Path) -> None:
        """latin-1 round-trips every byte; errors='ignore' would drop them."""
        from pqaudit.remediate import apply_remediation_patches, generate_remediation_patches

        cfg = tmp_path / "sshd_config"
        cfg.write_bytes(self.LATIN1.encode("latin-1"))
        apply_remediation_patches(generate_remediation_patches(tmp_path), root=tmp_path)

        assert b"Jos\xe9" in cfg.read_bytes(), "the original byte was mangled or dropped"
        assert b"Jos\xe9" in (tmp_path / "sshd_config.bak").read_bytes()

    def test_utf8_bom_is_preserved(self, tmp_path: Path) -> None:
        from pqaudit.remediate import apply_remediation_patches, generate_remediation_patches

        cfg = tmp_path / "sshd_config"
        cfg.write_bytes(b"\xef\xbb\xbfPort 22\nCiphers aes128-cbc\n")
        apply_remediation_patches(generate_remediation_patches(tmp_path), root=tmp_path)

        raw = cfg.read_bytes()
        assert raw.startswith(b"\xef\xbb\xbf"), "BOM lost"
        assert b"chacha20-poly1305" in raw

    @pytest.mark.parametrize(
        "filename,expected",
        [
            ("SSHD_CONFIG", "openssh"),
            ("Sshd_Config", "openssh"),
            ("NGINX.CONF", "nginx"),
            ("CADDYFILE", "caddy"),
        ],
    )
    def test_uppercase_names_are_detected(self, filename: str, expected: str) -> None:
        """Windows filesystems are case-insensitive; detection must not be case-bound."""
        from pqaudit.remediate import detect_config_type

        assert detect_config_type(filename, "Ciphers aes128-cbc\n") == expected

    @pytest.mark.parametrize("filename", ["sshd_config.BAK", "sshd_config.Bak", "nginx.conf.ORIG"])
    def test_uppercase_backup_suffixes_are_still_excluded(self, filename: str) -> None:
        from pqaudit.remediate import detect_config_type

        assert detect_config_type(filename, "Ciphers aes128-cbc\n") is None

    def test_containment_rejects_dotdot_and_siblings(self, tmp_path: Path) -> None:
        """Windows junctions evade is_symlink(), so resolve()-based containment is the net."""
        from pqaudit.remediate import _within

        root = (tmp_path / "root").resolve()
        (root / "sub").mkdir(parents=True)
        assert _within(root / "sub" / "f.conf", root) is True
        assert _within(root, root) is True
        assert _within(root.parent, root) is False
        assert _within(root / "sub" / ".." / "..", root) is False
