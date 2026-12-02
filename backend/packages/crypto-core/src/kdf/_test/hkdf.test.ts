/**
 * Skenario pengujian hkdfSha256 (RFC 5869)
 *
 * - harus menghasilkan OKM identik dengan RFC 5869 Test Case 1, 2, dan 3
 *   (salt dan info pendek; input panjang; salt dan info kosong)
 * - harus menghasilkan OKM berbeda bila info berbeda (domain separation)
 * - 32 byte pertama OKM 44 byte harus sama dengan OKM 32 byte,
 *   sehingga KEK dan nonce dapat diambil dari satu kali derivasi
 */
import {hkdfSha256} from '../hkdf';

const hex = (value: string): Buffer => Buffer.from(value, 'hex');
const toHex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');
const byteRange = (start: number, end: number): Buffer =>
  Buffer.from(Array.from({length: end - start + 1}, (_, i) => start + i));

const RFC5869 = [
  {
    case: 'Test Case 1',
    ikm: Buffer.alloc(22, 0x0b),
    salt: byteRange(0x00, 0x0c),
    info: byteRange(0xf0, 0xf9),
    length: 42,
    okm: [
      '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf',
      '34007208d5b887185865',
    ].join(''),
  },
  {
    case: 'Test Case 2',
    ikm: byteRange(0x00, 0x4f),
    salt: byteRange(0x60, 0xaf),
    info: byteRange(0xb0, 0xff),
    length: 82,
    okm: [
      'b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c',
      '59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71',
      'cc30c58179ec3e87c14c01d5c1f3434f1d87',
    ].join(''),
  },
  {
    case: 'Test Case 3',
    ikm: Buffer.alloc(22, 0x0b),
    salt: Buffer.alloc(0),
    info: Buffer.alloc(0),
    length: 42,
    okm: [
      '8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d',
      '9d201395faa4b61a96c8',
    ].join(''),
  },
];

describe('hkdfSha256', () => {
  it.each(RFC5869)(
    'should produce OKM matching RFC 5869 $case',
    ({ikm, salt, info, length, okm}) => {
      // Action
      const result = hkdfSha256({ikm, salt, info, length});

      // Assert
      expect(toHex(result)).toBe(okm);
    },
  );

  it('should produce different OKM when info differs', () => {
    // Arrange
    const ikm = Buffer.alloc(32, 0x01);
    const salt = Buffer.alloc(32, 0x02);

    // Action
    const forRecipientA = hkdfSha256({
      ikm,
      salt,
      info: hex('aa'),
      length: 32,
    });
    const forRecipientB = hkdfSha256({
      ikm,
      salt,
      info: hex('bb'),
      length: 32,
    });

    // Assert
    expect(toHex(forRecipientA)).not.toBe(toHex(forRecipientB));
  });

  it('should keep the first 32 bytes of a 44-byte OKM equal to a 32-byte OKM', () => {
    // Arrange
    const input = {
      ikm: Buffer.alloc(32, 0x01),
      salt: Buffer.alloc(32, 0x02),
      info: hex('cc'),
    };

    // Action
    const kekOnly = hkdfSha256({...input, length: 32});
    const kekAndNonce = hkdfSha256({...input, length: 44});

    // Assert
    expect(toHex(kekAndNonce.subarray(0, 32))).toBe(toHex(kekOnly));
  });
});
