/**
 * Reference test anatomi AES-256-GCM
 *
 * Menyusun ulang AES-256-GCM tahap demi tahap mengikuti NIST SP 800-38D,
 * memakai blok AES native dan GHASH manual, lalu mencocokkan setiap tahap
 * dengan nilai antara resmi McGrew & Viega Test Case 16 dan dengan
 * aesGcmEncrypt produksi.
 *
 * - H = AES_K(0^128) harus sama dengan hash subkey Test Case 16
 * - ciphertext = GCTR_K(inc32(J0), P) harus sama dengan ciphertext produksi
 * - perkalian GF(2^128) harus memiliki elemen identitas 0x80...00
 * - GHASH_H(A, C) harus sama dengan nilai GHASH Test Case 16
 * - tag = AES_K(J0) XOR GHASH harus sama dengan tag produksi
 */
import {aesGcmEncrypt} from '../aesGcm';
import {
  aesBlock,
  buildJ0,
  gctr,
  gfMul,
  ghash,
  inc32,
  toBlock,
  xorBlocks,
} from './helpers/gcmAnatomy';

const hex = (value: string): Buffer => Buffer.from(value, 'hex');
const toHex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');

const TC16 = {
  key: 'feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308',
  iv: 'cafebabefacedbaddecaf888',
  plaintext: [
    'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72',
    '1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39',
  ].join(''),
  aad: 'feedfacedeadbeeffeedfacedeadbeefabaddad2',
  hashSubkey: 'acbef20579b4b8ebce889bac8732dad7',
  encryptedJ0: 'fd2caa16a5832e76aa132c1453eeda7e',
  ghash: '8bd0c4d8aacd391e67cca447e8c38f65',
};

describe('AES-256-GCM anatomy (NIST SP 800-38D)', () => {
  const key = hex(TC16.key);
  const iv = hex(TC16.iv);
  const plaintext = hex(TC16.plaintext);
  const aad = hex(TC16.aad);
  const production = aesGcmEncrypt(key, iv, plaintext, aad);

  it('should derive hash subkey H = AES_K(0^128)', () => {
    // Action
    const h = aesBlock(key, Buffer.alloc(16));

    // Assert
    expect(toHex(h)).toBe(TC16.hashSubkey);
  });

  it('should produce the production ciphertext with GCTR from inc32(J0)', () => {
    // Arrange
    const j0 = buildJ0(iv);

    // Action
    const ciphertext = gctr(key, inc32(j0), plaintext);

    // Assert
    expect(toHex(ciphertext)).toBe(toHex(production.ciphertext));
  });

  it('should treat 0x80...00 as the multiplicative identity in GF(2^128)', () => {
    // Arrange
    const x = toBlock(hex(TC16.hashSubkey));
    const identity = 1n << 127n;

    // Action
    const product = gfMul(x, identity);

    // Assert
    expect(product).toBe(x);
  });

  it('should compute GHASH_H(A, C) matching Test Case 16', () => {
    // Arrange
    const h = aesBlock(key, Buffer.alloc(16));

    // Action
    const s = ghash(h, aad, production.ciphertext);

    // Assert
    expect(toHex(s)).toBe(TC16.ghash);
  });

  it('should rebuild the production tag as AES_K(J0) XOR GHASH', () => {
    // Arrange
    const h = aesBlock(key, Buffer.alloc(16));
    const encryptedJ0 = aesBlock(key, buildJ0(iv));
    const s = ghash(h, aad, production.ciphertext);

    // Action
    const tag = xorBlocks(encryptedJ0, s);

    // Assert
    expect(toHex(encryptedJ0)).toBe(TC16.encryptedJ0);
    expect(toHex(tag)).toBe(toHex(production.tag));
  });
});
