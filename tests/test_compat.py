import subprocess
import sys

import pqcheck
import qrc


def test_qrc_shim_reexports_pqcheck_public_api():
    assert qrc.__version__ == pqcheck.__version__
    assert qrc.classify("rsa") == pqcheck.classify("rsa")
    assert qrc.QrcConfig is pqcheck.PQCheckConfig
    for symbol in pqcheck.__all__:
        assert hasattr(qrc, symbol)


def test_python_m_pqcheck_and_legacy_python_m_qrc():
    r1 = subprocess.run(
        [sys.executable, "-m", "pqcheck", "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert f"pqcheck {pqcheck.__version__}" in r1.stdout

    r2 = subprocess.run(
        [sys.executable, "-m", "qrc", "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert f"pqcheck {pqcheck.__version__}" in r2.stdout
