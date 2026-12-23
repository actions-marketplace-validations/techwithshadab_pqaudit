import { createHash } from 'node:crypto';
import { compareSync, hash } from 'bcrypt';

export class Passwords {
  hashBcrypt(data: string) {
    return hash(data, 10); // expect: bcrypt
  }

  compare(data: string, encrypted: string) {
    return compareSync(data, encrypted); // expect: bcrypt
  }

  file(stream: Stream) {
    const hash = createHash('sha1'); // expect: sha-1
    stream.on('data', (chunk) => hash.update(chunk));
    return hash.digest();
  }
}
