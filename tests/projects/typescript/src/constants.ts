export const CIPHER = 'aes-256-gcm';
export const UNUSED = 'des-ede3-cbc';
export enum Digest {
  Legacy = 'md5',
  Modern = 'sha256',
}
export const Curves = { signing: 'prime256v1', other: 'secp521r1' } as const;
export const RSA_PARAMS = { name: 'RSA-OAEP', modulusLength: 2048, hash: 'SHA-256' };
