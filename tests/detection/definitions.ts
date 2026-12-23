import { createHash } from "node:crypto";

export abstract class CryptoService {
  abstract pbkdf2(password: string, salt: Uint8Array): Promise<Uint8Array>;

  async hkdf(key: Uint8Array, info: string): Promise<Uint8Array> {
    return this.expand(key, info);
  }

  scrypt(password: string, salt: string): Uint8Array {
    return this.derive(password, salt);
  }

  tag(value: string): string {
    return `W/"${createHash("sha1").update(value).digest("hex")}"`; // expect: sha-1
  }

  isStrong(name: string): boolean {
    return name === "sha256" || name !== "md5";
  }
}
