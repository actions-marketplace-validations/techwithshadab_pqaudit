# frozen_string_literal: true

class Pqaudit < Formula
  include Language::Python::Virtualenv

  desc "Zero-dependency post-quantum cryptography readiness auditor and AI/MCP scanner"
  homepage "https://techwithshadab.github.io/pqaudit/"
  url "https://files.pythonhosted.org/packages/58/33/85dbadc08bf90f051c80f208d1143f5b85345e7b1dfa4199e5b981c3b6eb/pqaudit-1.1.0.tar.gz"
  sha256 "6d9e4e20065b4010ba1670728cd2d1e5cdfcb412c15403144e135ce18383f5db"
  license "Apache-2.0"

  depends_on "python@3.12"

  def install
    virtualenv_install_with_resources
  end

  test do
    assert_match "pqaudit", shell_output("#{bin}/pqaudit --version")
    assert_match "broken_by_shor", shell_output("#{bin}/pqaudit classify rsa-2048")
  end
end
