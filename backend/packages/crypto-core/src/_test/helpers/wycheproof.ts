import {createECDH, createPrivateKey, type KeyObject} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';

export type WycheproofResult = 'valid' | 'invalid' | 'acceptable';

export interface WycheproofFile<T> {
  numberOfTests: number;
  testGroups: {tests: T[]}[];
}

const VECTORS_DIR = new URL(
  '../../../tests/vectors/wycheproof/',
  import.meta.url,
);

export function loadWycheproof<T>(fileName: string): T[] {
  const path = fileURLToPath(new URL(fileName, VECTORS_DIR));
  const file = JSON.parse(readFileSync(path, 'utf8')) as WycheproofFile<T>;
  return file.testGroups.flatMap(group => group.tests);
}

const P256_SCALAR_LENGTH = 32;

export function p256PrivateKeyFromHex(hex: string): KeyObject {
  let scalar = Buffer.from(hex, 'hex');
  while (scalar.length > P256_SCALAR_LENGTH && scalar[0] === 0) {
    scalar = scalar.subarray(1);
  }
  const d = Buffer.alloc(P256_SCALAR_LENGTH);
  scalar.copy(d, P256_SCALAR_LENGTH - scalar.length);

  const ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(d);
  const point = ecdh.getPublicKey();

  return createPrivateKey({
    key: {
      kty: 'EC',
      crv: 'P-256',
      d: d.toString('base64url'),
      x: point.subarray(1, 33).toString('base64url'),
      y: point.subarray(33).toString('base64url'),
    },
    format: 'jwk',
  });
}
