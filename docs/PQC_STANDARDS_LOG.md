# Post-Quantum Cryptography (PQC) Standards & Guidance Log

> Maintained by **PostQuantum Commons**  
> **Last reviewed:** `2026-12-17`  
> **Companion CLI command:** `pqaudit standards` (`--format json` supported)

This living log tracks authoritative post-quantum cryptography (PQC) standards,
deprecation timelines, and migration mandates from trusted government and international
standards bodies (**NIST, NSA CNSA 2.0, IETF, UK NCSC, German BSI, French ANSSI**).
Every classification rule in [`pqaudit/classify.py`](https://github.com/techwithshadab/pqaudit/blob/main/pqaudit/classify.py) must cite an
entry in this log.

---

## 1. Quick Target Matrix (What to Migrate To)

| Use Case | Classical (Retire) | General / Small-Org Target (NIST / IETF) | High-Assurance / NSA CNSA 2.0 Target |
|---|---|---|---|
| **TLS / VPN / SSH Key Exchange** | ECDH, X25519, RSA, DH | **Hybrid `X25519MLKEM768`** (TLS 1.3) / **`mlkem768x25519-sha256`** (OpenSSH 9.9+) | **`ML-KEM-1024`** (FIPS 203 Level 5) |
| **General Key Encapsulation** | RSA-OAEP, ECIES, ElGamal | **`ML-KEM-768`** (FIPS 203 Level 3) | **`ML-KEM-1024`** (FIPS 203 Level 5) |
| **Digital Signatures (TLS / API / Docs)** | RSA, ECDSA, Ed25519, DSA | **`ML-DSA-65`** (FIPS 204 Level 3) or **`SLH-DSA`** (FIPS 205) | **`ML-DSA-87`** (FIPS 204 Level 5) |
| **Software / Firmware Signing** | RSA, ECDSA | **`ML-DSA-65`**, **`SLH-DSA`**, or **`LMS`/`XMSS`** (SP 800-208) | **`LMS`** / **`XMSS`** (SP 800-208) or **`ML-DSA-87`** |
| **Symmetric Encryption (Data at Rest / Transit)** | DES, 3DES, RC4, Blowfish, AES-128 | **`AES-256-GCM`** or **`ChaCha20-Poly1305`** | **`AES-256`** |
| **Cryptographic Hashing & Integrity** | MD2, MD4, MD5, SHA-1, RIPEMD-160, SHA-256 (archival) | **`SHA-384`**, **`SHA-512`**, **`SHA3-384/512`**, **`BLAKE2b`** | **`SHA-384`** or **`SHA-512`** |
| **Password Hashing / KDFs** | MD5/SHA-1 salted hashes | **`Argon2id`** (RFC 9106) / **`HKDF-SHA-384`** | **`HKDF-SHA-384`** / **`SHA-512`** |

---

## 2. Authoritative Transition Timelines

| Authority | Document | Key Dates & Mandates | Official Source |
|---|---|---|---|
| **NIST** | **FIPS 203 / 204 / 205** | Finalised August 13, 2024: `ML-KEM`, `ML-DSA`, `SLH-DSA` ready for immediate implementation. | [csrc.nist.gov/projects/post-quantum-cryptography](https://csrc.nist.gov/projects/post-quantum-cryptography) |
| **NIST** | **NIST IR 8547** | Classical RSA, ECDSA, ECDH, EdDSA, and DH **deprecated after 2030** and **disallowed after 2035**. | [csrc.nist.gov/pubs/ir/8547/ipd](https://csrc.nist.gov/pubs/ir/8547/ipd) |
| **NIST** | **Round 4 KEM Selection** | **HQC** selected (March 2025) as code-based backup KEM to ML-KEM; **FN-DSA (FIPS 206 / FALCON)** in draft standardisation. | [csrc.nist.gov/projects/post-quantum-cryptography](https://csrc.nist.gov/projects/post-quantum-cryptography) |
| **NSA** | **CNSA 2.0** | Software/firmware signing transition **2025-2030** (`LMS`/`XMSS`/`ML-DSA-87`); web/cloud/networking **2025-2033** (`ML-KEM-1024`, `ML-DSA-87`, `AES-256`, `SHA-384/512`). | [NSA CNSA 2.0 Advisory PDF](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF) |
| **UK NCSC** | **PQC Migration Timelines** | Discovery & migration planning by **2028**; high-priority upgrades by **2031**; complete migration by **2035**. | [ncsc.gov.uk/guidance/pqc-migration-timelines](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines) |
| **BSI (DE) & ANSSI (FR)** | **BSI TR-02102-1 / ANSSI PQC** | Recommend **hybrid classical + PQC** during transition; recognize `ML-KEM`, `ML-DSA`, `SLH-DSA`, plus conservative `FrodoKEM` & `Classic McEliece`. | [bsi.bund.de](https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Kryptografie/kryptografie_node.html) |
| **IETF** | **TLS / LAMPS / SSH WGs** | Standardised hybrid `X25519MLKEM768` for TLS 1.3, `mlkem768x25519-sha256` in OpenSSH 9.9+, and X.509 OIDs for ML-DSA/SLH-DSA. | [datatracker.ietf.org](https://datatracker.ietf.org/wg/tls/documents/) |

---

## 3. Standards Review Changelog

| Date | Reviewer | Summary of Updates |
|---|---|---|
| `2026-12-17` | PostQuantum Commons | Initial comprehensive baseline covering NIST FIPS 203/204/205, SP 800-208 (`LMS`/`XMSS`), NIST IR 8547 (2030/2035), March 2025 `HQC` selection, `FIPS 206` (`FN-DSA`) draft, NSA CNSA 2.0 (`ML-KEM-1024`, `ML-DSA-87`, `AES-256`, `SHA-384/512`), IETF hybrid TLS/SSH, UK NCSC (2028/2031/2035), and BSI/ANSSI (`FrodoKEM`, `Classic McEliece`). |

> **Keeping this log current:** A scheduled GitHub Actions workflow ([`.github/workflows/standards-watch.yml`](https://github.com/techwithshadab/pqaudit/blob/main/.github/workflows/standards-watch.yml)) opens/updates a monthly standards-review checklist issue so maintainers verify NIST CSRC, NSA CNSA 2.0, and IETF updates regularly. Community updates can be proposed using the **Crypto Rule / PQC Standard Update** issue template.
