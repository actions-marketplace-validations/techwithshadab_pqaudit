import { ml_kem768 } from "@noble/post-quantum/ml-kem";
import { ed25519 } from "@noble/curves/ed25519";
import * as jose from "jose";

const params = { name: "AES-CBC", length: 128 };

export async function webcrypto(key: CryptoKey, data: Uint8Array): Promise<void> {
  await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]); // expect: aes-256
  await crypto.subtle.generateKey(params, true, ["encrypt"]); // expect: aes-128
  await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, data); // expect: aes
  await crypto.subtle.digest("SHA-256", data); // expect: sha-256
  await crypto.subtle.digest({ name: "SHA-1" }, data); // expect: sha-1
  await window.crypto.subtle.generateKey( // expect: rsa
    { name: "RSA-OAEP", modulusLength: 4096, publicExponent, hash: "SHA-256" },
    true,
    ["encrypt"],
  );
  await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, data); // expect: ecdsa
  await crypto.subtle.importKey("raw", bytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]); // expect: hmac
  await crypto.subtle.importKey("raw", bytes, "PBKDF2", false, ["deriveKey"]); // expect: pbkdf2
  await crypto.subtle.exportKey("raw", key);
}

export function noble(message: Uint8Array): void {
  const { publicKey, secretKey } = ml_kem768.keygen(); // expect: ml-kem-768
  const signature = ed25519.sign(message, secretKey); // expect: ed25519
}

export async function tokens(claims: jose.JWTPayload): Promise<string> {
  return new jose.SignJWT(claims).setProtectedHeader({ alg: "ES256" }).sign(key); // expect: ecdsa
}

interface Digest {
  sha256: string;
  md5?: string;
}
