import { CreateKeyCommand, KeySpec, SignCommand, SigningAlgorithmSpec } from '@aws-sdk/client-kms';
import { protos } from '@google-cloud/kms';
import _bcrypt from 'bcrypt';
import { hash as hashPassword, verify } from '@node-rs/argon2';
import jsonwebtoken from 'jsonwebtoken';

const Algorithm = protos.google.cloud.kms.v1.CryptoKeyVersion.CryptoKeyVersionAlgorithm;

export async function keys(client: KMSClient, vault: KeyClient) {
  await client.send(new CreateKeyCommand({ KeySpec: 'ECC_NIST_P256', KeyUsage: 'SIGN_VERIFY' })); // expect: ecdsa
  await client.send(new CreateKeyCommand({ KeySpec: KeySpec.RSA_2048 })); // expect: rsa
  await client.send(new CreateKeyCommand({ KeySpec: 'ML_DSA_65' })); // expect: ml-dsa-65
  await client.send(new SignCommand({ SigningAlgorithm: SigningAlgorithmSpec.ECDSA_SHA_256 })); // expect: ecdsa
  await client.send(new SignCommand({ SigningAlgorithm: 'RSASSA_PSS_SHA_256' })); // expect: rsa
  await vault.createRsaKey('name', { keySize: 2048 }); // expect: rsa
  await vault.createEcKey('name', { curve: 'P-256' }); // expect: ecdsa
}

export const passwords = {
  hash: _bcrypt.hash, // expect: bcrypt
  strong: (value: string) => hashPassword(value), // expect: argon2
};

const accepted = ['RS256', 'ES256']; // expect: rsa, ecdsa
const byName = { RS256: 'rsa', 'ES256': 'ec' };
type Alg = 'RS256' | 'ES256';
const picked = table['RS256'];

export const token = (payload: object, key: string) => jsonwebtoken.sign(payload, key, { algorithm: 'ES384' }); // expect: ecdsa

export function choose(old: boolean, algorithm: string) {
  const kind = old
    ? SigningAlgorithm.RSASSA_PSS_SHA_256 // expect: rsa
    : SigningAlgorithm.ECDSA_SHA_256; // expect: ecdsa
  if (!['HS256', 'HS384'].includes(algorithm)) return kind;
  return ['RS256'].includes(algorithm) ? kind : undefined;
}

export const labels = { [SigningAlgorithm.RSASSA_PSS_SHA_512]: 'RSA-PSS', [KeySpec.ECC_NIST_P256]: 'P-256' };
