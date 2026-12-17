import contextlib
import io
import platform
from unittest import mock

from pqcheck.cli import main
from pqcheck.scan import InstalledPackage, ScanResult, is_tls_package, scan_environment


def test_is_tls_package_known_and_token_matches():
    assert is_tls_package("cryptography")
    assert is_tls_package("pyOpenSSL")
    assert is_tls_package("certifi")
    assert is_tls_package("urllib3")
    assert is_tls_package("my_tls_helper")
    assert is_tls_package("custom-ssl-wrapper")
    assert not is_tls_package("numpy")
    assert not is_tls_package("concert")


def test_scan_environment_filters_and_deduplicates():
    packages = [
        ("requests", "2.32.5"),
        ("numpy", "2.0.0"),
        ("pyOpenSSL", "24.2.1"),
        ("pyopenssl", "24.2.1"),
        ("certifi", "2025.11.12"),
    ]
    result = scan_environment(packages=packages)
    assert result.python_version == platform.python_version()
    assert result.tls_packages == (
        InstalledPackage("certifi", "2025.11.12"),
        InstalledPackage("pyOpenSSL", "24.2.1"),
        InstalledPackage("requests", "2.32.5"),
    )


def test_cli_scan_reports_python_and_tls_packages():
    fake_result = ScanResult(
        python_version="3.12.8",
        openssl_version="OpenSSL 3.0.15",
        tls_packages=(
            InstalledPackage("certifi", "2025.11.12"),
            InstalledPackage("cryptography", "46.0.3"),
        ),
    )
    buf = io.StringIO()
    with mock.patch("pqcheck.cli.scan_environment", return_value=fake_result):
        with contextlib.redirect_stdout(buf):
            code = main(["scan"])
    output = buf.getvalue()
    assert code == 0
    assert "Python: 3.12.8" in output
    assert "SSL library: OpenSSL 3.0.15" in output
    assert "certifi==2025.11.12" in output
    assert "cryptography==46.0.3" in output


def test_cli_scan_handles_no_tls_packages():
    fake_result = ScanResult(
        python_version="3.12.8",
        openssl_version=None,
        tls_packages=(),
    )
    buf = io.StringIO()
    with mock.patch("pqcheck.cli.scan_environment", return_value=fake_result):
        with contextlib.redirect_stdout(buf):
            code = main(["scan"])
    output = buf.getvalue()
    assert code == 0
    assert "Python: 3.12.8" in output
    assert "(none found)" in output
