import {createPublicKey, diffieHellman, type KeyObject} from 'node:crypto';

const P256_SPKI_PREFIX = Buffer.from(
  '3059301306072a8648ce3d020106082a8648ce3d030107034200',
  'hex',
);
const P256_POINT_LENGTH = 65;
const UNCOMPRESSED_POINT_TAG = 0x04;

function invalidPublicKey(): Error {
  return new Error('ECDH.INVALID_PUBLIC_KEY');
}

export function importP256Point(point: Uint8Array): KeyObject {
  if (
    point.length !== P256_POINT_LENGTH ||
    point[0] !== UNCOMPRESSED_POINT_TAG
  ) {
    throw invalidPublicKey();
  }
  try {
    return createPublicKey({
      key: Buffer.concat([P256_SPKI_PREFIX, point]),
      format: 'der',
      type: 'spki',
    });
  } catch {
    throw invalidPublicKey();
  }
}

export function importP256PublicKey(spki: Uint8Array): KeyObject {
  const prefix = spki.subarray(0, P256_SPKI_PREFIX.length);
  if (
    spki.length !== P256_SPKI_PREFIX.length + P256_POINT_LENGTH ||
    !P256_SPKI_PREFIX.equals(prefix)
  ) {
    throw invalidPublicKey();
  }
  return importP256Point(spki.subarray(P256_SPKI_PREFIX.length));
}

export function deriveSharedSecret(
  privateKey: KeyObject,
  publicKey: KeyObject,
): Uint8Array {
  return diffieHellman({privateKey, publicKey});
}
