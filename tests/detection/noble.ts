import { hmac } from "@noble/hashes/hmac";
import { md5 } from "@noble/hashes/legacy.js";
import { sha256 as digest } from "@noble/hashes/sha2.js";
import { pbkdf2 } from "@noble/hashes/pbkdf2";

export const color = (input: Uint8Array) => md5(input); // expect: md5
export const id = (input: Uint8Array) => digest(input); // expect: sha-256
export const tag = (key: Uint8Array, input: Uint8Array) => hmac(digest, key, input); // expect: hmac
export const stretch = (password: string, salt: string) => pbkdf2(digest, password, salt, { c: 600000 }); // expect: pbkdf2
