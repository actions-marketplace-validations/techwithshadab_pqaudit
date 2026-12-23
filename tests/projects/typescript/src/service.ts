import { createCipheriv, createHash, generateKeyPairSync } from 'crypto';
import { CIPHER, Curves, Digest, RSA_PARAMS } from './constants';
import * as all from './constants';
import { Hasher, Signer, signWith } from './hashing';

export class Service {
  constructor(private hasher: Hasher) {}

  run(key: Buffer, iv: Buffer) {
    createCipheriv(CIPHER, key, iv); // expect: aes-256
    createCipheriv(all.CIPHER, key, iv); // expect: aes-256
    createHash(Digest.Legacy); // expect: md5
    generateKeyPairSync('ec', { namedCurve: Curves.signing }); // expect: ecdsa
    this.hasher.hash('value', 'sha1'); // expect: sha-1
    this.hasher.hash('sha1', 'plain');
    signWith('RSA-SHA256', 'data'); // expect: rsa
    new Signer('RSA-SHA1').sign('data'); // expect: rsa, sha-1
    crypto.subtle.generateKey(RSA_PARAMS, true, ['encrypt']); // expect: rsa
  }
}
