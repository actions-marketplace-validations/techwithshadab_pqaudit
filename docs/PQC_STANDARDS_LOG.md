# Post-Quantum Cryptography (PQC) Standards & Guidance Log

> Maintained by **Shadab Hussain**  
> **Last reviewed:** `2026-12-22`  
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
| **Cryptographic Hashing & Integrity** | MD2, MD4, MD5, SHA-1, SHA-224, SHA3-224, RIPEMD-160 | **`SHA-256`** or longer, **`SHA3-256`** or longer, **`BLAKE2b`** | **`SHA-384`** or **`SHA-512`** |
| **Password Hashing / KDFs** | MD5/SHA-1 salted hashes | **`Argon2id`** (RFC 9106) / **`HKDF-SHA-384`** | **`HKDF-SHA-384`** / **`SHA-512`** |

---

## 2. Authoritative Transition Timelines

| Authority | Document | Key Dates & Mandates | Official Source |
|---|---|---|---|
| **NIST** | **FIPS 203 / 204 / 205** | Finalised August 13, 2024: `ML-KEM`, `ML-DSA`, `SLH-DSA` ready for immediate implementation. | [csrc.nist.gov/projects/post-quantum-cryptography](https://csrc.nist.gov/projects/post-quantum-cryptography) |
| **NIST** | **NIST IR 8547** (final, 27 October 2026) | RSA, ECDSA, ECDH, EdDSA, and DH **deprecated after 2030** and **disallowed after 2035**, at every approved key size. The 2024 draft had spared 128-bit and stronger keys until 2035; the final report does not. | [csrc.nist.gov/pubs/ir/8547/final](https://csrc.nist.gov/pubs/ir/8547/final) |
| **NIST** | **HQC and FN-DSA (FIPS 206)** | Both selected, neither usable as a standard yet: **HQC** was selected in March 2025 as a code-based backup to ML-KEM, and **FN-DSA** (FALCON) is in development. No public draft of either exists as of December 2026. | [csrc.nist.gov/projects/post-quantum-cryptography](https://csrc.nist.gov/projects/post-quantum-cryptography) |
| **NSA** | **CNSA 2.0** (FAQ v2.2, October 2026) | For US National Security Systems: new acquisitions must comply from **1 January 2027**, equipment that cannot support it is phased out by **31 December 2030**, and use is mandated by **31 December 2031**. Algorithms: `ML-KEM-1024`, `ML-DSA-87`, `LMS`/`XMSS`, `AES-256`, `SHA-384/512`. | [NSA CNSA 2.0 FAQ PDF](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF) |
| **UK NCSC** | **PQC Migration Timelines** | Discovery & migration planning by **2028**; high-priority upgrades by **2031**; complete migration by **2035**. | [ncsc.gov.uk/guidance/pqc-migration-timelines](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines) |
| **BSI (DE) & ANSSI (FR)** | **BSI TR-02102-1 / ANSSI PQC** | Recommend **hybrid classical + PQC** during transition; recognize `ML-KEM`, `ML-DSA`, `SLH-DSA`, plus conservative `FrodoKEM`. On **29 September 2026** BSI advised against `Classic McEliece` in new systems after progress in its cryptanalysis ([notice](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/Notes_Classic_McEliece.pdf)); no practical attack on the recommended parameters is known. | [bsi.bund.de](https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Kryptografie/kryptografie_node.html) |
| **IETF** | **RFC 10024** (August 2026) | Proposed Standard for hybrid TLS 1.3 key exchange: `X25519MLKEM768` (the only one marked Recommended), `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`. | [rfc-editor.org/rfc/rfc10024](https://www.rfc-editor.org/rfc/rfc10024) |
| **IETF** | **RFC 9941** (April 2026) | Informational RFC for `sntrup761x25519-sha512` in SSH. Post-quantum, but NTRU Prime is not a NIST standard, so it does not satisfy FIPS, CNSA 2.0 or NIST IR 8547. | [rfc-editor.org/rfc/rfc9941](https://www.rfc-editor.org/rfc/rfc9941) |
| **IETF** | **RFC 10073** (November 2026) | Proposed Standard for composite ML-DSA in X.509: one key made of ML-DSA and RSA, ECDSA or EdDSA, with 18 identifiers. Not a CNSA 2.0 algorithm. | [rfc-editor.org/rfc/rfc10073](https://www.rfc-editor.org/rfc/rfc10073) |
| **IETF** | **LAMPS / SSH WGs** | X.509 identifiers for ML-DSA and SLH-DSA; `mlkem768x25519-sha256` in OpenSSH 9.9+. | [datatracker.ietf.org](https://datatracker.ietf.org/wg/lamps/documents/) |

---

## 3. Standards Review Changelog

| Date | Reviewer | Summary of Updates |
|---|---|---|
| `2026-12-23` | Shadab Hussain | NIST IR 8547 final plans no transition for AES or for hashes of 256 bits and longer (Tables 6 and 8). `SHA-256`, `SHA3-256` and `SHAKE128` moved from weakened to acceptable, and `BLAKE2s` and `SM3` with them because their strength is the same. `SHA-224` and `SHA3-224` cite the 2030 end of 112-bit strength. `HMAC` got its own entries: with SHA-1 or MD5 it is a planned change and not an urgent one, since collisions do not break it. RFC 10073 composites and X-Wing (still an Internet-Draft) added. The default planning horizon follows the 2035 date. |
| `2026-12-22` | Shadab Hussain | NIST IR 8547 final: 2030 date now shown on Ed25519, Ed448, X25519 and X448 as well. CNSA 2.0 dates replaced with those in NSA's October 2026 FAQ. RFC 10024 and RFC 9941 added. FN-DSA and HQC relabelled as unpublished. Kyber, Dilithium and SPHINCS+ relabelled as superseded drafts, and `sntrup761` no longer reported as ML-KEM. Classic McEliece moved from acceptable to "not advised for new systems" after BSI's September notice. ISO/IEC 18033-2 Amendment 2 (June 2026) cited for FrodoKEM and Classic McEliece instead of a draft. **Lattice research, December 2026:** four papers published by Anthropic on module-lattice problems did not change any standard. The UK NCSC said the work is no threat to the standardised, deployed algorithms, and ONCD, NSA and CISA said that recent advances are not an "immediate and widespread threat". NSA's 2 December advisory (PP-26-4956) urges faster migration; [NSA's announcement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) of it sets no deadline and names no algorithm. ML-KEM and ML-DSA stay classified as acceptable. |
| `2026-12-17` | Shadab Hussain | Initial comprehensive baseline covering NIST FIPS 203/204/205, SP 800-208 (`LMS`/`XMSS`), NIST IR 8547 (2030/2035), March 2025 `HQC` selection, `FIPS 206` (`FN-DSA`) draft, NSA CNSA 2.0 (`ML-KEM-1024`, `ML-DSA-87`, `AES-256`, `SHA-384/512`), IETF hybrid TLS/SSH, UK NCSC (2028/2031/2035), and BSI/ANSSI (`FrodoKEM`, `Classic McEliece`). |

> **Keeping this log current:** A scheduled GitHub Actions workflow ([`.github/workflows/standards-watch.yml`](https://github.com/techwithshadab/pqaudit/blob/main/.github/workflows/standards-watch.yml)) opens/updates a monthly standards-review checklist issue so maintainers verify NIST CSRC, NSA CNSA 2.0, and IETF updates regularly. Community updates can be proposed using the **Crypto Rule / PQC Standard Update** issue template.
