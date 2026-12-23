"""Solidity: the precompiles, and OpenZeppelin's ECDSA."""

from __future__ import annotations

from .javascript import JS
from .core import assigned, fixed, JAVA_LIKE, Language

SOLIDITY = Language("Solidity", JS.tokens, (assigned(";"),), (JAVA_LIKE,))
SOLIDITY.add("ecrecover", fixed("secp256k1"))
SOLIDITY.add("recover tryRecover", fixed("secp256k1"), after="ECDSA")
SOLIDITY.add("sha256", fixed("sha-256"))
SOLIDITY.add("ripemd160", fixed("ripemd-160"))
