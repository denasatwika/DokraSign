/**
 * Skenario pengujian ECDH P-256
 *
 * - deriveSharedSecret harus menghasilkan rahasia yang sama dari kedua sisi
 *   (a·B = b·A)
 * - harus menghasilkan shared secret identik dengan seluruh vektor valid
 *   Wycheproof, baik dari kunci publik SPKI maupun titik mentah 65 byte
 *
 * - harus menolak seluruh vektor invalid dan acceptable Wycheproof dengan
 *   ECDH.INVALID_PUBLIC_KEY (kebijakan ketat: hanya encoding kanonis yang
 *   dihasilkan sistem ini yang diterima)
 */
import {generateKeyPairSync} from 'node:crypto';
import {
  loadWycheproof,
  p256PrivateKeyFromHex,
  type WycheproofResult,
} from '../../_test/helpers/wycheproof';
import {
  deriveSharedSecret,
  importP256Point,
  importP256PublicKey,
} from '../p256';

interface EcdhVector {
  tcId: number;
  comment: string;
  flags: string[];
  public: string;
  private: string;
  shared: string;
  result: WycheproofResult;
}

const toHex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');

const spkiVectors = loadWycheproof<EcdhVector>('ecdh_secp256r1_test.json');
const pointVectors = loadWycheproof<EcdhVector>(
  'ecdh_secp256r1_ecpoint_test.json',
);

const valid = (vectors: EcdhVector[]) =>
  vectors.filter(vector => vector.result === 'valid');
const notValid = (vectors: EcdhVector[]) =>
  vectors.filter(vector => vector.result !== 'valid');

describe('deriveSharedSecret', () => {
  it('should give both parties the same shared secret', () => {
    // Arrange
    const alice = generateKeyPairSync('ec', {namedCurve: 'P-256'});
    const bob = generateKeyPairSync('ec', {namedCurve: 'P-256'});

    // Action
    const secretAlice = deriveSharedSecret(alice.privateKey, bob.publicKey);
    const secretBob = deriveSharedSecret(bob.privateKey, alice.publicKey);

    // Assert
    expect(secretAlice).toHaveLength(32);
    expect(toHex(secretAlice)).toBe(toHex(secretBob));
  });
});

describe('ECDH P-256 Wycheproof valid vectors', () => {
  it.each(valid(spkiVectors))(
    'should match tcId $tcId from SPKI ($comment)',
    vector => {
      // Arrange
      const privateKey = p256PrivateKeyFromHex(vector.private);
      const publicKey = importP256PublicKey(Buffer.from(vector.public, 'hex'));

      // Action
      const secret = deriveSharedSecret(privateKey, publicKey);

      // Assert
      expect(toHex(secret)).toBe(vector.shared);
    },
  );

  it.each(valid(pointVectors))(
    'should match tcId $tcId from raw point ($comment)',
    vector => {
      // Arrange
      const privateKey = p256PrivateKeyFromHex(vector.private);
      const publicKey = importP256Point(Buffer.from(vector.public, 'hex'));

      // Action
      const secret = deriveSharedSecret(privateKey, publicKey);

      // Assert
      expect(toHex(secret)).toBe(vector.shared);
    },
  );
});

describe('ECDH P-256 Wycheproof invalid and acceptable vectors', () => {
  it.each(notValid(spkiVectors))(
    'should reject tcId $tcId from SPKI ($result: $comment)',
    vector => {
      // Action
      const importKey = () =>
        importP256PublicKey(Buffer.from(vector.public, 'hex'));

      // Assert
      expect(importKey).toThrow('ECDH.INVALID_PUBLIC_KEY');
    },
  );

  it.each(notValid(pointVectors))(
    'should reject tcId $tcId from raw point ($result: $comment)',
    vector => {
      // Action
      const importKey = () =>
        importP256Point(Buffer.from(vector.public, 'hex'));

      // Assert
      expect(importKey).toThrow('ECDH.INVALID_PUBLIC_KEY');
    },
  );
});
