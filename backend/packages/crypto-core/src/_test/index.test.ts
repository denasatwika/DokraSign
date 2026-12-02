/**
 * Skenario pengujian API publik @dokrasign/crypto-core
 *
 * - harus mengekspor demEncrypt, demDecrypt, dan IntegrityError
 * - tidak boleh mengekspor fungsi AES-GCM dengan IV tetap
 *   (aesGcmEncrypt dan aesGcmDecrypt hanya untuk penggunaan internal)
 */
import * as cryptoCore from '../index';

describe('@dokrasign/crypto-core public API', () => {
  it('should expose the DEM functions and IntegrityError', () => {
    // Assert
    expect(cryptoCore.demEncrypt).toBeTypeOf('function');
    expect(cryptoCore.demDecrypt).toBeTypeOf('function');
    expect(cryptoCore.IntegrityError).toBeTypeOf('function');
  });

  it('should not expose fixed-IV AES-GCM functions', () => {
    // Assert
    expect(cryptoCore).not.toHaveProperty('aesGcmEncrypt');
    expect(cryptoCore).not.toHaveProperty('aesGcmDecrypt');
  });
});
