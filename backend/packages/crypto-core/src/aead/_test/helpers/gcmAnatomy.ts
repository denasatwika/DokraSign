/**
 * Helper khusus reference test anatomi GCM.
 *
 * Hanya dipakai di folder _test dan tidak pernah diekspor dari paket.
 * Blok AES memakai node:crypto; yang ditulis manual hanya bagian GCM.
 * Tidak constant-time: jangan pernah dipakai untuk data atau verifikasi nyata.
 */
import {createCipheriv} from 'node:crypto';

const BLOCK_SIZE = 16;
const COUNTER_OFFSET = 12;
const BITS_PER_BYTE = 8n;
const GCM_REDUCTION = 0xe1n << 120n;

export const toBlock = (bytes: Uint8Array): bigint =>
  BigInt(`0x${Buffer.from(bytes).toString('hex')}`);

export const fromBlock = (value: bigint): Buffer =>
  Buffer.from(value.toString(16).padStart(BLOCK_SIZE * 2, '0'), 'hex');

export const xorBlocks = (a: Uint8Array, b: Uint8Array): Buffer =>
  fromBlock(toBlock(a) ^ toBlock(b));

/** Satu blok AES-256 mentah (tanpa mode) dari node:crypto. */
export function aesBlock(key: Uint8Array, block: Uint8Array): Buffer {
  const cipher = createCipheriv('aes-256-ecb', key, null);
  cipher.setAutoPadding(false);
  return Buffer.concat([cipher.update(block), cipher.final()]);
}

/** SP 800-38D §7.1 langkah 2: J0 = IV || 0^31 || 1 untuk IV 96 bit. */
export const buildJ0 = (iv: Uint8Array): Buffer =>
  Buffer.concat([iv, Buffer.from([0, 0, 0, 1])]);

/** SP 800-38D §6.2: menaikkan 32 bit terakhir blok counter (mod 2^32). */
export function inc32(block: Uint8Array): Buffer {
  const next = Buffer.from(block);
  const counter = next.readUInt32BE(COUNTER_OFFSET);
  next.writeUInt32BE((counter + 1) >>> 0, COUNTER_OFFSET);
  return next;
}

/** SP 800-38D §6.5 (GCTR): enkripsi counter, memakai aes-256-ctr native. */
export function gctr(
  key: Uint8Array,
  initialCounter: Uint8Array,
  input: Uint8Array,
): Buffer {
  const cipher = createCipheriv('aes-256-ctr', key, initialCounter);
  return Buffer.concat([cipher.update(input), cipher.final()]);
}

/** SP 800-38D §6.3 Algorithm 1: perkalian dua blok di GF(2^128). */
export function gfMul(x: bigint, y: bigint): bigint {
  let z = 0n;
  let v = y;
  for (let i = 127n; i >= 0n; i--) {
    if ((x >> i) & 1n) {
      z ^= v;
    }
    v = v & 1n ? (v >> 1n) ^ GCM_REDUCTION : v >> 1n;
  }
  return z;
}

const padToBlock = (bytes: Uint8Array): Buffer => {
  const remainder = bytes.length % BLOCK_SIZE;
  const padding = remainder === 0 ? 0 : BLOCK_SIZE - remainder;
  return Buffer.concat([bytes, Buffer.alloc(padding)]);
};

const lengthBlock = (aad: Uint8Array, ciphertext: Uint8Array): Buffer => {
  const block = Buffer.alloc(BLOCK_SIZE);
  block.writeBigUInt64BE(BigInt(aad.length) * BITS_PER_BYTE, 0);
  block.writeBigUInt64BE(BigInt(ciphertext.length) * BITS_PER_BYTE, 8);
  return block;
};

/** SP 800-38D §6.4 Algorithm 2 dan §7.1 langkah 5: GHASH atas A dan C. */
export function ghash(
  h: Uint8Array,
  aad: Uint8Array,
  ciphertext: Uint8Array,
): Buffer {
  const input = Buffer.concat([
    padToBlock(aad),
    padToBlock(ciphertext),
    lengthBlock(aad, ciphertext),
  ]);
  const hashSubkey = toBlock(h);
  let y = 0n;
  for (let offset = 0; offset < input.length; offset += BLOCK_SIZE) {
    const block = toBlock(input.subarray(offset, offset + BLOCK_SIZE));
    y = gfMul(y ^ block, hashSubkey);
  }
  return fromBlock(y);
}
