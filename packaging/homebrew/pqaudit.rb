class Pqaudit < Formula
  include Language::Python::Virtualenv

  desc "Zero-dependency post-quantum cryptography readiness auditor and AI/MCP scanner"
  homepage "https://techwithshadab.github.io/pqaudit/"
  url "https://files.pythonhosted.org/packages/95/d1/bacb04a0ed854fd843eaabca2d70d17ca48f2edda2712cf99c9155b068b4/pqaudit-1.0.2.tar.gz"
  sha256 "d9e76fefb2ec6ed3aa1d7537645756f541af467e334a27115ddadedcd7468ce2"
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
