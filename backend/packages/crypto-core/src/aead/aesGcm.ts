import {createCipheriv, createDecipheriv} from 'node:crypto';
import {IntegrityError} from '../errors/IntegrityError';

const ALGORITHM = 'aes-256-gcm';
export const AES_GCM_KEY_LENGTH = 32;
export const AES_GCM_IV_LENGTH = 12;
const TAG_LENGTH = 16;

export interface AesGcmResult {
  ciphertext: Uint8Array;
  tag: Uint8Array;
}

function assertKeyAndIv(key: Uint8Array, iv: Uint8Array): void {
  if (key.length !== AES_GCM_KEY_LENGTH) {
    throw new Error('AES_GCM.INVALID_KEY_LENGTH');
  }
  if (iv.length !== AES_GCM_IV_LENGTH) {
    throw new Error('AES_GCM.INVALID_IV_LENGTH');
  }
}

export function aesGcmEncrypt(
  key: Uint8Array,
  iv: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): AesGcmResult {
  assertKeyAndIv(key, iv);
  const cipher = createCipheriv(ALGORITHM, key, iv, {
    authTagLength: TAG_LENGTH,
  });
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return {ciphertext, tag: cipher.getAuthTag()};
}

export function aesGcmDecrypt(
  key: Uint8Array,
  iv: Uint8Array,
  ciphertext: Uint8Array,
  tag: Uint8Array,
  aad: Uint8Array,
): Uint8Array {
  assertKeyAndIv(key, iv);
  try {
    const decipher = createDecipheriv(ALGORITHM, key, iv, {
      authTagLength: TAG_LENGTH,
    });
    decipher.setAuthTag(tag);
    decipher.setAAD(aad);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new IntegrityError();
  }
}
