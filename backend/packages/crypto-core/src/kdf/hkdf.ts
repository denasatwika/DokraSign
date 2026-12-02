import {hkdfSync} from 'node:crypto';

export interface HkdfInput {
  ikm: Uint8Array;
  salt: Uint8Array;
  info: Uint8Array;
  length: number;
}

export function hkdfSha256({ikm, salt, info, length}: HkdfInput): Uint8Array {
  return Buffer.from(hkdfSync('sha256', ikm, salt, info, length));
}
