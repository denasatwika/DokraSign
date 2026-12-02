import {randomBytes} from 'node:crypto';
import {
  AES_GCM_IV_LENGTH,
  AES_GCM_KEY_LENGTH,
  aesGcmDecrypt,
  aesGcmEncrypt,
} from './aesGcm';

export interface DemPayload {
  dek: Uint8Array;
  iv: Uint8Array;
  ciphertext: Uint8Array;
  tag: Uint8Array;
}

export function demEncrypt(plaintext: Uint8Array, aad: Uint8Array): DemPayload {
  const dek = randomBytes(AES_GCM_KEY_LENGTH);
  const iv = randomBytes(AES_GCM_IV_LENGTH);
  const {ciphertext, tag} = aesGcmEncrypt(dek, iv, plaintext, aad);
  return {dek, iv, ciphertext, tag};
}

export function demDecrypt(payload: DemPayload, aad: Uint8Array): Uint8Array {
  const {dek, iv, ciphertext, tag} = payload;
  return aesGcmDecrypt(dek, iv, ciphertext, tag, aad);
}
