/**
 * Skenario pengujian DEM (Data Encapsulation Mechanism)
 *
 * - demEncrypt
 *   - harus membangkitkan DEK 32 byte dan IV 12 byte yang baru
 *   - harus menghasilkan DEK, IV, dan ciphertext berbeda untuk dua enkripsi
 *     plaintext yang sama
 *
 * - demDecrypt
 *   - harus mengembalikan plaintext asli dari keluaran demEncrypt
 *   - harus melempar IntegrityError bila AAD saat dekripsi berbeda
 */
import {IntegrityError} from '../../errors/IntegrityError';
import {demDecrypt, demEncrypt} from '../dem';

const plaintext = Buffer.from('Surat Keputusan Direksi No. 12/2026');
const aad = Buffer.from('TA-DOC-V1|doc-001|v1');

describe('demEncrypt', () => {
  it('should generate a fresh 32-byte DEK and 12-byte IV', () => {
    // Action
    const result = demEncrypt(plaintext, aad);

    // Assert
    expect(result.dek).toHaveLength(32);
    expect(result.iv).toHaveLength(12);
    expect(result.tag).toHaveLength(16);
  });

  it('should never reuse DEK, IV, or ciphertext for the same plaintext', () => {
    // Action
    const first = demEncrypt(plaintext, aad);
    const second = demEncrypt(plaintext, aad);

    // Assert
    expect(Buffer.from(first.dek).equals(second.dek)).toBe(false);
    expect(Buffer.from(first.iv).equals(second.iv)).toBe(false);
    expect(Buffer.from(first.ciphertext).equals(second.ciphertext)).toBe(false);
  });
});

describe('demDecrypt', () => {
  it('should recover the original plaintext from demEncrypt output', () => {
    // Arrange
    const payload = demEncrypt(plaintext, aad);

    // Action
    const recovered = demDecrypt(payload, aad);

    // Assert
    expect(Buffer.from(recovered).equals(plaintext)).toBe(true);
  });

  it('should throw IntegrityError when AAD differs at decryption', () => {
    // Arrange
    const payload = demEncrypt(plaintext, aad);
    const otherAad = Buffer.from('TA-DOC-V1|doc-001|v2');

    // Action
    const decrypt = () => demDecrypt(payload, otherAad);

    // Assert
    expect(decrypt).toThrow(IntegrityError);
  });
});
