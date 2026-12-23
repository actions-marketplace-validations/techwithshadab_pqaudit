import { createHash, createSign } from 'node:crypto';

export abstract class Hasher {
  abstract hash(value: string, algorithm: string): string;
}

export class NodeHasher implements Hasher {
  hash(value: string, algorithm: string): string {
    return createHash(algorithm).update(value).digest('hex');
  }
}

export function signWith(algorithm: string, data: string) {
  return createSign(algorithm).update(data);
}

export class Signer {
  constructor(private readonly algorithm: string) {}

  sign(data: string) {
    return createSign(this.algorithm).update(data);
  }
}

function hidden(algorithm: string) {
  return createHash(algorithm);
}
