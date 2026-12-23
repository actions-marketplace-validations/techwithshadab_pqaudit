// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

contract Signatures {
    function signer(bytes32 digest, bytes calldata signature) external pure returns (address) {
        return ECDSA.recover(digest, signature); // expect: secp256k1
    }

    function rawSigner(bytes32 digest, uint8 v, bytes32 r, bytes32 s) external pure returns (address) {
        return ecrecover(digest, v, r, s); // expect: secp256k1
    }

    function digests(bytes calldata data) external pure returns (bytes32, bytes20) {
        return (sha256(data), ripemd160(data)); // expect: sha-256, ripemd-160
    }
}
