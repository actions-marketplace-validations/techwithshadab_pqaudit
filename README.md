# Quantum Ready Commons

An open-source post-quantum readiness and audit toolkit for small organisations.

Most post-quantum migration tooling is built for enterprises with a cryptography
team. Small organisations — clinics, local government, NGOs, small firms — run the
same vulnerable algorithms, hold data with a long confidentiality lifetime, and
have nobody whose job this is. Harvest-now-decrypt-later does not discriminate by
headcount.

Quantum Ready Commons aims to give a small organisation an honest answer to three
questions, without needing a cryptographer:

1. **What cryptography am I actually using?** TLS endpoints, certificates, SSH
   keys, and the crypto libraries pulled in by my dependencies.
2. **How exposed is it?** Classified against the NIST post-quantum standards, and
   weighted by how long the data needs to stay confidential.
3. **What do I do first?** A prioritised, costed remediation list, not a wall of
   findings.

## Status

Early scaffold. Interfaces will change.

## Approach

The classification layer maps discovered primitives against the finalised NIST
standards:

| In use today | Quantum exposure | Replacement |
|---|---|---|
| RSA (any size) | Broken by Shor | ML-KEM (FIPS 203) for key exchange, ML-DSA (FIPS 204) for signatures |
| ECDSA / ECDH | Broken by Shor | ML-DSA (FIPS 204) / ML-KEM (FIPS 203) |
| Finite-field DH | Broken by Shor | ML-KEM (FIPS 203) |
| AES-128 | Weakened by Grover | AES-256 |
| SHA-256 | Weakened by Grover | SHA-384 or better for long-lived signatures |

Hash-based signatures (SLH-DSA, FIPS 205) are recommended where a conservative
security assumption matters more than signature size.

## Licence

MPL-2.0. See LICENSE.
