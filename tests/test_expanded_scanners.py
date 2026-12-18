from pathlib import Path
import tempfile

from pqaudit.classify import Exposure
from pqaudit.configs import parse_haproxy_config, parse_postgresql_config
from pqaudit.filescan import scan_path


def test_expanded_languages_cpp_rust_csharp_solidity_php_ruby_swift():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "wallet.cpp").write_text(
            "secp256k1_context_create(SECP256K1_CONTEXT_SIGN);\n"
            "secp256k1_schnorrsig_sign32(ctx, sig, msg, kp, aux);\n"
            "CRIPEMD160().Write(buf, len);\n",
            encoding="utf-8",
        )
        (root / "crypto.rs").write_text(
            "let _ = Md5::new();\n"
            "let _ = Secp256k1::new();\n"
            "let _ = ed25519_dalek::SigningKey::generate(&mut rng);\n",
            encoding="utf-8",
        )
        (root / "Auth.cs").write_text(
            "using var rsa = RSA.Create(2048);\n"
            "using var md5 = MD5.Create();\n"
            "var proto = SslProtocols.Tls11;\n",
            encoding="utf-8",
        )
        (root / "Vault.sol").write_text(
            "address signer = ecrecover(hash, v, r, s);\n",
            encoding="utf-8",
        )
        (root / "legacy.php").write_text("<?php $k = openssl_pkey_new(); ?>\n", encoding="utf-8")
        (root / "legacy.rb").write_text("Digest::SHA1.hexdigest('x')\n", encoding="utf-8")
        (root / "Legacy.swift").write_text("let h = Insecure.MD5.hash(data: d)\n", encoding="utf-8")
        (root / "pqc_kex.py").write_text(
            "k = mlkem.MLKEM768PrivateKey.generate()\n"
            "s = mldsa.MLDSA65PrivateKey.generate()\n",
            encoding="utf-8",
        )

        items = scan_path(root)
        by_loc = {i.location: i.finding.primitive for i in items}

        assert by_loc["wallet.cpp:1"] == "secp256k1"
        assert by_loc["wallet.cpp:2"] == "Schnorr (classical ECC/DL)"
        assert by_loc["wallet.cpp:3"] == "RIPEMD-160"
        assert by_loc["crypto.rs:1"] == "MD5"
        assert by_loc["crypto.rs:2"] == "secp256k1"
        assert by_loc["crypto.rs:3"] == "Ed25519"
        assert by_loc["Auth.cs:1"] == "RSA"
        assert by_loc["Auth.cs:2"] == "MD5"
        assert by_loc["Auth.cs:3"] == "SHA-1"
        assert by_loc["Vault.sol:1"] == "secp256k1"
        assert by_loc["legacy.php:1"] == "RSA"
        assert by_loc["legacy.rb:1"] == "SHA-1"
        assert by_loc["Legacy.swift:1"] == "MD5"
        assert by_loc["pqc_kex.py:1"] == "ML-KEM-768 (FIPS 203)"
        assert by_loc["pqc_kex.py:2"] == "ML-DSA-65 (FIPS 204)"


def test_expanded_manifests_and_haproxy_postgres_configs():
    ha_items = parse_haproxy_config(
        "ssl-default-bind-options force-tlsv11\n"
        "ssl-default-bind-ciphers ECDHE-RSA-AES256-GCM-SHA384\n"
        "ssl-default-bind-curves X25519MLKEM768:X25519\n",
        "haproxy.cfg",
    )
    ha_prims = {i.finding.primitive for i in ha_items}
    assert {"SHA-1", "ECDH", "RSA", "AES-256", "Hybrid X25519MLKEM768", "X25519"} <= ha_prims

    pg_items = parse_postgresql_config(
        "ssl_min_protocol_version = 'TLSv1.1'\n"
        "ssl_ciphers = 'ECDHE-RSA-AES128-GCM-SHA256'\n",
        "postgresql.conf",
    )
    pg_prims = {i.finding.primitive for i in pg_items}
    assert {"SHA-1", "ECDH", "RSA", "AES-128"} <= pg_prims

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "pom.xml").write_text("<artifactId>bcprov-jdk18on</artifactId>\n", encoding="utf-8")
        (root / "App.csproj").write_text('<PackageReference Include="System.IdentityModel.Tokens.Jwt" Version="8.0.0" />\n', encoding="utf-8")
        (root / "Gemfile").write_text("gem 'jwt'\n", encoding="utf-8")
        (root / "composer.json").write_text('{"require": {"firebase/php-jwt": "^6.0"}}', encoding="utf-8")
        (root / "pyproject.toml").write_text('[project]\ndependencies = ["httpx2>=2.0"]\n', encoding="utf-8")
        (root / "haproxy.cfg").write_text("ssl-default-bind-curves X25519MLKEM768\n", encoding="utf-8")
        (root / "postgresql.conf").write_text("ssl_min_protocol_version = 'TLSv1'\n", encoding="utf-8")

        items = scan_path(root)
        locs = {i.location for i in items}
        assert "pom.xml (bcprov)" in locs
        assert "App.csproj (System.IdentityModel.Tokens.Jwt)" in locs
        assert "Gemfile (jwt)" in locs
        assert "composer.json (firebase/php-jwt)" in locs
        assert "pyproject.toml (httpx2)" in locs
        assert "haproxy.cfg" in locs
        assert "postgresql.conf" in locs

        ha_item = next(i for i in items if i.location == "haproxy.cfg")
        assert ha_item.finding.exposure is Exposure.ACCEPTABLE
