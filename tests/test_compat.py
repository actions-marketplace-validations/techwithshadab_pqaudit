import subprocess
import sys

import pqaudit


def test_python_m_pqaudit_version_and_public_api():
    assert pqaudit.classify("rsa").primitive == "RSA"
    for symbol in pqaudit.__all__:
        assert hasattr(pqaudit, symbol)

    res = subprocess.run(
        [sys.executable, "-m", "pqaudit", "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert f"pqaudit {pqaudit.__version__}" in res.stdout
