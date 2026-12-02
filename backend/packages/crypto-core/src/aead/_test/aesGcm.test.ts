/**
 * Skenario pengujian aesGcm
 *
 * - aesGcmEncrypt
 *   - harus menghasilkan ciphertext dan authentication tag yang identik dengan
 *     test vector McGrew & Viega Test Case 16 (AES-256, IV 96-bit, dengan AAD)
 *
 * - aesGcmDecrypt
 *   - harus mengembalikan plaintext asli dari ciphertext dan tag Test Case 16
 *   - harus melempar IntegrityError bila satu bit ciphertext, tag, AAD, atau IV
 *     diubah, bila kunci salah, atau bila tag terpotong
 *
 * - validasi parameter (aesGcmEncrypt dan aesGcmDecrypt)
 *   - harus menolak kunci yang bukan 32 byte dengan AES_GCM.INVALID_KEY_LENGTH
 *   - harus menolak IV yang bukan 12 byte dengan AES_GCM.INVALID_IV_LENGTH
 *   - kesalahan parameter tidak boleh tersamar menjadi IntegrityError
 */
import {aesGcmDecrypt, aesGcmEncrypt} from '../aesGcm';
import {IntegrityError} from '../../errors/IntegrityError';

const hex = (value: string): Buffer => Buffer.from(value, 'hex');
const toHex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');

const flipFirstBit = (bytes: Uint8Array): Buffer => {
  const copy = Buffer.from(bytes);
  copy[0] ^= 0x01;
  return copy;
};

const TC16 = {
  key: 'feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308',
  iv: 'cafebabefacedbaddecaf888',
  plaintext: [
    'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72',
    '1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39',
  ].join(''),
  aad: 'feedfacedeadbeeffeedfacedeadbeefabaddad2',
  ciphertext: [
    '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa',
    '8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662',
  ].join(''),
  tag: '76fc6ece0f4e1768cddf8853bb2d551b',
};

describe('aesGcmEncrypt', () => {
  it('should produce ciphertext and tag matching McGrew & Viega Test Case 16', () => {
    // Arrange
    const key = hex(TC16.key);
    const iv = hex(TC16.iv);
    const plaintext = hex(TC16.plaintext);
    const aad = hex(TC16.aad);

    // Action
    const result = aesGcmEncrypt(key, iv, plaintext, aad);

    // Assert
    expect(toHex(result.ciphertext)).toBe(TC16.ciphertext);
    expect(toHex(result.tag)).toBe(TC16.tag);
  });
});

describe('aesGcmDecrypt', () => {
  it('should recover the original plaintext of McGrew & Viega Test Case 16', () => {
    // Arrange
    const key = hex(TC16.key);
    const iv = hex(TC16.iv);
    const ciphertext = hex(TC16.ciphertext);
    const tag = hex(TC16.tag);
    const aad = hex(TC16.aad);

    // Action
    const plaintext = aesGcmDecrypt(key, iv, ciphertext, tag, aad);

    // Assert
    expect(toHex(plaintext)).toBe(TC16.plaintext);
  });
});

describe('aesGcmDecrypt integrity', () => {
  const valid = {
    key: hex(TC16.key),
    iv: hex(TC16.iv),
    ciphertext: hex(TC16.ciphertext),
    tag: hex(TC16.tag),
    aad: hex(TC16.aad),
  };

  it.each([
    {
      case: 'ciphertext is altered',
      input: {...valid, ciphertext: flipFirstBit(valid.ciphertext)},
    },
    {case: 'tag is altered', input: {...valid, tag: flipFirstBit(valid.tag)}},
    {case: 'AAD is altered', input: {...valid, aad: flipFirstBit(valid.aad)}},
    {case: 'IV is altered', input: {...valid, iv: flipFirstBit(valid.iv)}},
    {case: 'key is wrong', input: {...valid, key: flipFirstBit(valid.key)}},
    {
      case: 'tag is truncated',
      input: {...valid, tag: valid.tag.subarray(0, 12)},
    },
  ])('should throw IntegrityError when $case', ({input}) => {
    // Action
    const decrypt = () =>
      aesGcmDecrypt(
        input.key,
        input.iv,
        input.ciphertext,
        input.tag,
        input.aad,
      );

    // Assert
    expect(decrypt).toThrow(IntegrityError);
  });
});

describe('aesGcm parameter validation', () => {
  const validKey = hex(TC16.key);
  const validIv = hex(TC16.iv);
  const plaintext = hex(TC16.plaintext);
  const ciphertext = hex(TC16.ciphertext);
  const tag = hex(TC16.tag);
  const aad = hex(TC16.aad);

  const invalidParams = [
    {
      case: 'key is 16 bytes',
      key: Buffer.alloc(16),
      iv: validIv,
      expected: 'AES_GCM.INVALID_KEY_LENGTH',
    },
    {
      case: 'IV is 16 bytes',
      key: validKey,
      iv: Buffer.alloc(16),
      expected: 'AES_GCM.INVALID_IV_LENGTH',
    },
    {
      case: 'IV is 8 bytes',
      key: validKey,
      iv: Buffer.alloc(8),
      expected: 'AES_GCM.INVALID_IV_LENGTH',
    },
  ];

  it.each(invalidParams)(
    'should reject encryption when $case',
    ({key, iv, expected}) => {
      // Action
      const encrypt = () => aesGcmEncrypt(key, iv, plaintext, aad);

      // Assert
      expect(encrypt).toThrow(expected);
    },
  );

  it.each(invalidParams)(
    'should reject decryption when $case without masking it as IntegrityError',
    ({key, iv, expected}) => {
      // Action
      const decrypt = () => aesGcmDecrypt(key, iv, ciphertext, tag, aad);

      // Assert
      expect(decrypt).toThrow(expected);
      expect(decrypt).not.toThrow(IntegrityError);
    },
  );
});
