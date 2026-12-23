import jwt from "jsonwebtoken";
import md4 from "js-md4";
import { SignJWT } from "jose";
import tls from "node:tls";

const sha256 = require("js-sha256");

export const ntlm = (password: Buffer) => md4(password); // expect: md4
export const digest = (value: string) => sha256(value); // expect: sha-256

export function check(token: string, key: string) {
  return jwt.verify(token, key, { algorithms: ["RS256", "HS256"] }); // expect: rsa, hmac
}

export async function sign(key: CryptoKey, alg = "ES256") {
  return new SignJWT({}).setProtectedHeader({ alg, typ: "JWT" }).sign(key); // expect: ecdsa
}

tls.createServer({ ciphers: "ECDHE-RSA-AES128-GCM-SHA256:!MD5" }); // expect: ecdh, rsa, aes-128
