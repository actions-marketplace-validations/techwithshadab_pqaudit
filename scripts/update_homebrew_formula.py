#!/usr/bin/env python3
"""Refresh HomebrewFormula/pqaudit.rb from the live PyPI JSON metadata for a version.

Homebrew reads this repository as a tap, and looks for formulae in a folder of this name.
"""

from __future__ import annotations

import json
import pathlib
import sys
import urllib.request

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import pqaudit
from pqaudit.tls import _create_ssl_context


def main() -> None:
    version = sys.argv[1] if len(sys.argv) > 1 else pqaudit.__version__
    url = f"https://pypi.org/pypi/pqaudit/{version}/json"
    with urllib.request.urlopen(url, context=_create_ssl_context(), timeout=15) as resp:
        data = json.loads(resp.read().decode("utf-8"))

    sdist = next((u for u in data.get("urls", []) if u.get("packagetype") == "sdist"), None)
    if not sdist:
        raise SystemExit(f"No sdist found on PyPI for pqaudit {version}")

    formula = f"""# frozen_string_literal: true

class Pqaudit < Formula
  include Language::Python::Virtualenv

  desc "Zero-dependency post-quantum cryptography readiness auditor and AI/MCP scanner"
  homepage "https://techwithshadab.github.io/pqaudit/"
  url "{sdist["url"]}"
  sha256 "{sdist["digests"]["sha256"]}"
  license "Apache-2.0"

  depends_on "python@3.12"

  def install
    virtualenv_install_with_resources
  end

  test do
    assert_match "pqaudit", shell_output("#{{bin}}/pqaudit --version")
    assert_match "broken_by_shor", shell_output("#{{bin}}/pqaudit classify rsa-2048")
  end
end
"""
    out = REPO_ROOT / "HomebrewFormula" / "pqaudit.rb"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(formula, encoding="utf-8")
    print(f"Updated {out} for pqaudit {version}")


if __name__ == "__main__":
    main()
