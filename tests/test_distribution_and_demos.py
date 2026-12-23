import json
from pathlib import Path
import re

import pqaudit

REPO_ROOT = Path(__file__).resolve().parent.parent
RELEASED = re.findall(
    r"(?m)^## \[(\d+\.\d+\.\d+)\]", (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
)[0]
IN_DEVELOPMENT = ".dev" in pqaudit.__version__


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
    # Homebrew looks for formulae in Formula/, HomebrewFormula/ or the root of a tap, and nowhere else.
    formula = REPO_ROOT / "HomebrewFormula" / "pqaudit.rb"
    assert formula.is_file()
    text = formula.read_text(encoding="utf-8")
    assert "class Pqaudit < Formula" in text
    assert "Language::Python::Virtualenv" in text
    assert 'license "Apache-2.0"' in text
    assert re.search(r'sha256 "[0-9a-f]{64}"', text), "Missing 64-char sha256 in Homebrew formula"
    assert "virtualenv_install_with_resources" in text
    guide = (REPO_ROOT / "docs" / "guides" / "getting-started.md").read_text(encoding="utf-8")
    # It refuses a formula given by URL.
    assert "brew install --formula http" not in guide
    assert "brew tap techwithshadab/pqaudit https://github.com/techwithshadab/pqaudit" in guide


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
    # package, so server.json names the newest release and follows on every release.
    assert data["version"] == data["packages"][0]["version"] == RELEASED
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
    data = json.loads((REPO_ROOT / "docs" / "leaderboard" / "data.json").read_text(encoding="utf-8"))
    for key, ident in (("tls_domains", "host"), ("ssh_hosts", "host"), ("oss_repos", "repo")):
        rows = [str(row.get(ident, "")) for row in data[key]]
        assert rows == sorted(rows), f"{key} is not ordered by {ident}"


def test_a_release_is_not_half_prepared():
    """Between releases main describes features that users cannot install yet, and says so.

    To release: drop `.dev0` from the version, date the changelog section, remove the
    notices, and give server.json the new version and the --root argument.
    """
    marker = "This page describes the next release"
    pages = ("README.md", "docs/index.md", "docs/guides/mcp-server.md")
    texts = {page: (REPO_ROOT / page).read_text(encoding="utf-8") for page in pages}
    arguments = json.loads((REPO_ROOT / "server.json").read_text(encoding="utf-8"))["packages"][0][
        "packageArguments"
    ]
    root = next((a for a in arguments if a.get("name") == "--root"), None)
    if IN_DEVELOPMENT:
        upcoming = pqaudit.__version__.split(".dev")[0]
        assert upcoming != RELEASED
        for page, text in texts.items():
            assert f"{marker}, {upcoming}." in text and RELEASED in text, page
        assert root is None, "server.json describes the published package, which has no --root"
    else:
        assert pqaudit.__version__ == RELEASED, "date the changelog section for this version"
        for page, text in texts.items():
            assert marker not in text, page
        assert root and root["type"] == "named" and root["isRepeated"] and not root["isRequired"]


def test_a_tag_that_does_not_match_the_version_is_not_published():
    workflow = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert workflow.index("Check that the tag matches the version") < workflow.index("Build sdist and wheel")


def test_readme_links_work_on_pypi():
    """PyPI shows the same README and resolves no relative link. The release workflow rewrites only the images."""
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    relative = re.findall(r"\]\((?!https?://|#|mailto:|docs/assets/)([^)\s]+)", readme)
    assert not relative
