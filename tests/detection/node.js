const crypto = require("crypto");
const { createHash: makeHash, createCipheriv } = require("node:crypto");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcrypt");
const CryptoJS = require("crypto-js");

const ALGORITHM = "aes-256-gcm";
const settings = { algorithm: "aes-128-cbc", digest: process.env.DIGEST || "sha512" };
// crypto.createHash("md5") in a comment is not a use
const note = "createHash('md5') is banned";

function ciphers(key, iv) {
  crypto.createCipheriv("aes-256-gcm", key, iv); // expect: aes-256
  createCipheriv(ALGORITHM, key, iv); // expect: aes-256
  crypto.createCipheriv(settings.algorithm, key, iv); // expect: aes-128
  crypto.createDecipheriv("des-ede3-cbc", key, iv); // expect: 3des
  crypto.createCipheriv("chacha20-poly1305", key, iv, { authTagLength: 16 }); // expect: chacha20-poly1305
}

function digests(data) {
  crypto.createHash("sha256").update(data).digest("hex"); // expect: sha-256
  makeHash("md5").update(data); // expect: md5
  crypto.createHash(settings.digest); // expect: sha-512
  crypto.createHmac("sha256", key); // expect: hmac
  crypto.createHmac("sha1", key); // expect: hmac-sha-1
  crypto.hash("sha1", data); // expect: sha-1
  crypto.pbkdf2Sync(password, salt, 600000, 32, "sha256"); // expect: pbkdf2
  crypto.scryptSync(password, salt, 32); // expect: scrypt
}

function keys() {
  crypto.generateKeyPairSync("rsa", { modulusLength: 2048 }); // expect: rsa
  crypto.generateKeyPairSync("ec", { namedCurve: "secp256k1" }); // expect: secp256k1
  crypto.generateKeyPairSync("ed25519"); // expect: ed25519
  crypto.generateKeyPairSync("ml-kem-768"); // expect: ml-kem-768
  crypto.createECDH("prime256v1"); // expect: ecdh
  crypto.createDiffieHellman(2048); // expect: dh
  crypto.createSign("RSA-SHA256"); // expect: rsa
  crypto.createSign("RSA-SHA1"); // expect: rsa, sha-1
}

const digestWith = (data, name) => crypto.createHash(name).update(data).digest("hex");

function wrapped(data) {
  digestWith(data, "md5"); // expect: md5
  digestWith(data, "sha384"); // expect: sha-384
  console.log("md5");
}

function packages(payload, key) {
  jwt.sign(payload, key, { algorithm: "RS256" }); // expect: rsa
  jwt.sign(payload, key); // expect: hmac
  bcrypt.hash(password, 12); // expect: bcrypt
  CryptoJS.AES.encrypt("message", "secret"); // expect: aes
  CryptoJS.MD5("message"); // expect: md5
  CryptoJS.HmacSHA256("message", "key"); // expect: hmac
  cache.hash("md5-ish");
  router.sign("RS256");
}

module.exports = { ciphers, digests, keys, wrapped, packages };

const forge = require("node-forge");
const forged = () => forge.pki.rsa.generateKeyPair(1024); // expect: rsa-1024
