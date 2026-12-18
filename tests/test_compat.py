import subprocess
import sys

import pqaudit
import pqcheck
import qrc


def test_legacy_shims_reexport_pqaudit_public_api():
    for shim in (pqcheck, qrc):
        assert shim.__version__ == pqaudit.__version__
        assert shim.classify("rsa") == pqaudit.classify("rsa")
        assert shim.PQCheckConfig is pqaudit.PQAuditConfig
        assert shim.QrcConfig is pqaudit.PQAuditConfig
        for symbol in pqaudit.__all__:
            assert hasattr(shim, symbol)


def test_python_m_pqaudit_and_legacy_shims():
    for mod in ("pqaudit", "pqcheck", "qrc"):
        res = subprocess.run(
            [sys.executable, "-m", mod, "--version"],
            capture_output=True,
            text=True,
            check=True,
        )
        assert f"pqaudit {pqaudit.__version__}" in res.stdout
