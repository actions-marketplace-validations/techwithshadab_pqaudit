import json
from pathlib import Path
import re

import pqaudit

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_dockerfile_and_ghcr_workflow_integrity():
    dockerfile = REPO_ROOT / "Dockerfile"
    assert dockerfile.is_file()
    text = dockerfile.read_text(encoding="utf-8")
    assert 'ENTRYPOINT ["pqaudit"]' in text
    assert "USER pqaudit" in text
    assert "Apache-2.0" in text

    wf = REPO_ROOT / ".github" / "workflows" / "docker.yml"
    assert wf.is_file()
    wf_text = wf.read_text(encoding="utf-8")
    assert "ghcr.io" in wf_text
    assert "linux/amd64,linux/arm64" in wf_text


def test_homebrew_formula_integrity():
    formula = REPO_ROOT / "packaging" / "homebrew" / "pqaudit.rb"
    assert formula.is_file()
    text = formula.read_text(encoding="utf-8")
    assert "class Pqaudit < Formula" in text
    assert "Language::Python::Virtualenv" in text
    assert 'license "Apache-2.0"' in text
    assert re.search(r'sha256 "[0-9a-f]{64}"', text), "Missing 64-char sha256 in Homebrew formula"
    assert "virtualenv_install_with_resources" in text


def test_mcp_registry_and_smithery_manifests():
    server_json = REPO_ROOT / "server.json"
    assert server_json.is_file()
    data = json.loads(server_json.read_text(encoding="utf-8"))
    assert data["name"] == "io.github.techwithshadab/pqaudit"
    assert data["packages"][0]["registryType"] == "pypi"
    assert data["packages"][0]["identifier"] == "pqaudit"
    assert data["packages"][0]["transport"]["type"] == "stdio"
    assert data["packages"][0]["packageArguments"][0]["value"] == "mcp"
    # The MCP registry checks the declared version against the published PyPI
    # package, so server.json has to track __version__ on every release.
    assert data["version"] == pqaudit.__version__
    assert data["packages"][0]["version"] == pqaudit.__version__
    # The registry rejects a publish with HTTP 422 when the description runs
    # past 100 characters, so keep it inside the limit.
    assert len(data["description"]) <= 100

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert f"<!-- mcp-name: {data['name']} -->" in readme
    assert "https://github.com/marketplace/actions/pqaudit-post-quantum-readiness-audit" in readme

    smithery = REPO_ROOT / "smithery.yaml"
    assert smithery.is_file()
    assert "uvx" in smithery.read_text(encoding="utf-8")

    # Glama re-reads this file on every repository sync and scores the listing
    # on whether the repo declares its maintainers, so keep it in step with the
    # GitHub account that owns the directory entry.
    glama = REPO_ROOT / "glama.json"
    assert glama.is_file()
    glama_data = json.loads(glama.read_text(encoding="utf-8"))
    assert glama_data["$schema"] == "https://glama.ai/mcp/schemas/server.json"
    assert "techwithshadab" in glama_data["maintainers"]


def test_hosted_demos_and_leaderboard_targets():
    demo_dir = REPO_ROOT / "docs" / "demo"
    sample_html = (demo_dir / "sample-report.html").read_text(encoding="utf-8")
    portfolio_html = (demo_dir / "portfolio-dashboard.html").read_text(encoding="utf-8")
    badge_svg = (demo_dir / "pqc-badge.svg").read_text(encoding="utf-8")

    assert "https://github.com/techwithshadab/pqaudit" in sample_html
    assert "https://github.com/techwithshadab/pqaudit" in portfolio_html
    assert "<svg" in badge_svg

    targets = json.loads((REPO_ROOT / "scripts" / "leaderboard_targets.json").read_text(encoding="utf-8"))
    assert len(targets["tls_domains"]) >= 30
    assert len(targets["ssh_hosts"]) >= 5
    assert len(targets["oss_repos"]) >= 15


def test_leaderboard_rows_are_in_stable_identity_order():
    # The probe pool hands results back through as_completed, i.e. in network
    # latency order. Writing that straight to disk reshuffled the committed file
    # on every nightly run: hundreds of changed lines, no changed figures, and a
    # host genuinely flipping to hybrid PQC lost inside the noise.
    data = json.loads(
        (REPO_ROOT / "docs" / "leaderboard" / "data.json").read_text(encoding="utf-8")
    )
    for key, ident in (("tls_domains", "host"), ("ssh_hosts", "host"), ("oss_repos", "repo")):
        rows = [str(row.get(ident, "")) for row in data[key]]
        assert rows == sorted(rows), f"{key} is not ordered by {ident}"
