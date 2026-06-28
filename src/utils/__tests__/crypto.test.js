'use strict';

const { encrypt, decrypt } = require('../crypto');

// A valid 32-character key (AES-256 requires exactly 256 bits = 32 bytes)
const VALID_KEY = 'a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * Returns true if the string looks like a valid "iv:ciphertext:authTag"
 * triple where every segment is a non-empty hexadecimal string.
 */
function isValidCipherFormat(str) {
  const parts = str.split(':');
  if (parts.length !== 3) return false;
  return parts.every((p) => p.length > 0 && /^[0-9a-f]+$/i.test(p));
}

// ---------------------------------------------------------------------------
// encrypt()
// ---------------------------------------------------------------------------

describe('encrypt()', () => {
  // --- Happy-path -----------------------------------------------------------

  describe('given valid inputs', () => {
    test('returns a string', () => {
      const result = encrypt('hello', VALID_KEY);
      expect(typeof result).toBe('string');
    });

    test('output has the "iv:ciphertext:authTag" format with exactly 3 colon-separated parts', () => {
      const result = encrypt('hello world', VALID_KEY);
      const parts = result.split(':');
      expect(parts).toHaveLength(3);
    });

    test('every part of the output is a non-empty hex string', () => {
      const result = encrypt('test data', VALID_KEY);
      expect(isValidCipherFormat(result)).toBe(true);
    });

    test('IV segment (first part) encodes 12 bytes → 24 hex chars', () => {
      const result = encrypt('test', VALID_KEY);
      const ivHex = result.split(':')[0];
      // 12 bytes × 2 hex chars/byte = 24
      expect(ivHex).toHaveLength(24);
    });

    test('auth-tag segment (third part) encodes 16 bytes → 32 hex chars (GCM default)', () => {
      const result = encrypt('test', VALID_KEY);
      const authTagHex = result.split(':')[2];
      // GCM auth tag is 16 bytes by default → 32 hex chars
      expect(authTagHex).toHaveLength(32);
    });

    test('produces a different ciphertext on each call (random IV)', () => {
      const first = encrypt('same plaintext', VALID_KEY);
      const second = encrypt('same plaintext', VALID_KEY);
      expect(first).not.toBe(second);
    });

    test('encrypts an empty string without throwing', () => {
      expect(() => encrypt('', VALID_KEY)).not.toThrow();
    });

    test('encrypts a very long string', () => {
      const longText = 'x'.repeat(100_000);
      expect(() => encrypt(longText, VALID_KEY)).not.toThrow();
    });

    test('encrypts a string containing special / unicode characters', () => {
      const special = '❤️ "quotes" & <tags> \n\t 日本語';
      const cipherText = encrypt(special, VALID_KEY);
      expect(isValidCipherFormat(cipherText)).toBe(true);
      // Round-trip to confirm correctness
      expect(decrypt(cipherText, VALID_KEY)).toBe(special);
    });
  });

  // --- Key-length validation ------------------------------------------------

  describe('key length validation', () => {
    test('throws when key is shorter than 32 characters', () => {
      expect(() => encrypt('text', 'tooshort')).toThrow(
        'Key must be exactly 32 characters (256 bits).'
      );
    });

    test('throws when key is 31 characters (one under the limit)', () => {
      const key31 = 'a'.repeat(31);
      expect(() => encrypt('text', key31)).toThrow(
        'Key must be exactly 32 characters (256 bits).'
      );
    });

    test('throws when key is 33 characters (one over the limit)', () => {
      const key33 = 'a'.repeat(33);
      expect(() => encrypt('text', key33)).toThrow(
        'Key must be exactly 32 characters (256 bits).'
      );
    });

    test('throws when key is longer than 32 characters', () => {
      const longKey = 'a'.repeat(64);
      expect(() => encrypt('text', longKey)).toThrow(
        'Key must be exactly 32 characters (256 bits).'
      );
    });

    test('throws when key is an empty string', () => {
      expect(() => encrypt('text', '')).toThrow(
        'Key must be exactly 32 characters (256 bits).'
      );
    });

    test('throws when key is null', () => {
      expect(() => encrypt('text', null)).toThrow(
        'Key must be exactly 32 characters (256 bits).'
      );
    });

    test('throws when key is undefined', () => {
      expect(() => encrypt('text', undefined)).toThrow(
        'Key must be exactly 32 characters (256 bits).'
      );
    });

    test('does NOT throw for a key that is exactly 32 characters', () => {
      expect(() => encrypt('text', VALID_KEY)).not.toThrow();
    });
  });
});

// ---------------------------------------------------------------------------
// decrypt()
// ---------------------------------------------------------------------------

describe('decrypt()', () => {
  // --- Happy-path -----------------------------------------------------------

  describe('given valid inputs', () => {
    test('round-trip: decrypted text matches original plaintext', () => {
      const plaintext = 'Hello, World!';
      const cipherText = encrypt(plaintext, VALID_KEY);
      expect(decrypt(cipherText, VALID_KEY)).toBe(plaintext);
    });

    test('round-trip with an empty string', () => {
      const cipherText = encrypt('', VALID_KEY);
      expect(decrypt(cipherText, VALID_KEY)).toBe('');
    });

    test('round-trip with a numeric string', () => {
      const plaintext = '1234567890';
      expect(decrypt(encrypt(plaintext, VALID_KEY), VALID_KEY)).toBe(plaintext);
    });

    test('round-trip with a JSON payload', () => {
      const payload = JSON.stringify({ id: 1, token: 'abc', active: true });
      expect(decrypt(encrypt(payload, VALID_KEY), VALID_KEY)).toBe(payload);
    });

    test('round-trip with a very long string', () => {
      const longText = 'y'.repeat(100_000);
      expect(decrypt(encrypt(longText, VALID_KEY), VALID_KEY)).toBe(longText);
    });

    test('round-trip preserves unicode / special characters', () => {
      const special = '❤️ "quotes" & <tags> \n\t 日本語';
      expect(decrypt(encrypt(special, VALID_KEY), VALID_KEY)).toBe(special);
    });

    test('returns a string', () => {
      const cipherText = encrypt('data', VALID_KEY);
      expect(typeof decrypt(cipherText, VALID_KEY)).toBe('string');
    });
  });

  // --- Key-length validation ------------------------------------------------

  describe('key length validation', () => {
    test('throws when key is shorter than 32 characters', () => {
      const cipherText = encrypt('text', VALID_KEY);
      expect(() => decrypt(cipherText, 'short')).toThrow(
        'Key must be exactly 32 characters (256 bits).'
      );
    });

    test('throws when key is 31 characters (one under the limit)', () => {
      const cipherText = encrypt('text', VALID_KEY);
      expect(() => decrypt(cipherText, 'a'.repeat(31))).toThrow(
        'Key must be exactly 32 characters (256 bits).'
      );
    });

    test('throws when key is 33 characters (one over the limit)', () => {
      const cipherText = encrypt('text', VALID_KEY);
      expect(() => decrypt(cipherText, 'a'.repeat(33))).toThrow(
        'Key must be exactly 32 characters (256 bits).'
      );
    });

    test('throws when key is longer than 32 characters', () => {
      const cipherText = encrypt('text', VALID_KEY);
      expect(() => decrypt(cipherText, 'a'.repeat(64))).toThrow(
        'Key must be exactly 32 characters (256 bits).'
      );
    });

    test('throws when key is an empty string', () => {
      const cipherText = encrypt('text', VALID_KEY);
      expect(() => decrypt(cipherText, '')).toThrow(
        'Key must be exactly 32 characters (256 bits).'
      );
    });

    test('throws when key is null', () => {
      const cipherText = encrypt('text', VALID_KEY);
      expect(() => decrypt(cipherText, null)).toThrow(
        'Key must be exactly 32 characters (256 bits).'
      );
    });

    test('throws when key is undefined', () => {
      const cipherText = encrypt('text', VALID_KEY);
      expect(() => decrypt(cipherText, undefined)).toThrow(
        'Key must be exactly 32 characters (256 bits).'
      );
    });
  });

  // --- Cipher-text format validation ----------------------------------------

  describe('cipher text format validation', () => {
    test('throws "Invalid cipher text format." when there are only 2 parts (missing one segment)', () => {
      expect(() => decrypt('aabbcc:ddeeff', VALID_KEY)).toThrow(
        'Invalid cipher text format.'
      );
    });

    test('throws "Invalid cipher text format." when there is only 1 part (no colons)', () => {
      expect(() => decrypt('justaplainstring', VALID_KEY)).toThrow(
        'Invalid cipher text format.'
      );
    });

    test('throws "Invalid cipher text format." when there are 4 parts (extra colon)', () => {
      expect(() => decrypt('aa:bb:cc:dd', VALID_KEY)).toThrow(
        'Invalid cipher text format.'
      );
    });

    test('throws "Invalid cipher text format." when cipherText is an empty string', () => {
      expect(() => decrypt('', VALID_KEY)).toThrow(
        'Invalid cipher text format.'
      );
    });

    test('throws when cipherText has a leading colon (empty IV segment)', () => {
      // ":aabbcc:ddeeff" splits into 3 parts but the IV segment is empty,
      // so Node's crypto layer rejects it with an "Invalid initialization vector" error.
      expect(() => decrypt(':aabbcc:ddeeff', VALID_KEY)).toThrow();
    });
  });

  // --- Authentication-tag / tampered data checks ----------------------------

  describe('GCM authentication tag enforcement', () => {
    test('throws when decrypting with a different (wrong) 32-char key', () => {
      const cipherText = encrypt('sensitive data', VALID_KEY);
      const wrongKey = 'z9y8x7w6v5u4t3s2r1q0p9o8n7m6l5k4';
      expect(() => decrypt(cipherText, wrongKey)).toThrow();
    });

    test('throws when the auth tag is tampered (last segment replaced)', () => {
      const cipherText = encrypt('sensitive data', VALID_KEY);
      const parts = cipherText.split(':');
      // Replace the auth tag with 16 bytes of zeros
      const tamperedAuthTag = '0'.repeat(32);
      const tampered = `${parts[0]}:${parts[1]}:${tamperedAuthTag}`;
      expect(() => decrypt(tampered, VALID_KEY)).toThrow();
    });

    test('throws when the ciphertext body is tampered (middle segment flipped)', () => {
      const cipherText = encrypt('sensitive data', VALID_KEY);
      const parts = cipherText.split(':');
      // Flip the first hex character of the ciphertext body
      const firstChar = parts[1][0];
      const flipped = firstChar === 'f' ? '0' : 'f';
      // Only tamper if there is a non-empty ciphertext segment
      if (parts[1].length > 0) {
        const tampered = `${parts[0]}:${flipped}${parts[1].slice(1)}:${parts[2]}`;
        expect(() => decrypt(tampered, VALID_KEY)).toThrow();
      }
    });

    test('throws when the IV is tampered (first segment replaced)', () => {
      const cipherText = encrypt('sensitive data', VALID_KEY);
      const parts = cipherText.split(':');
      // Replace IV with 12 bytes of zeros
      const tamperedIv = '0'.repeat(24);
      const tampered = `${tamperedIv}:${parts[1]}:${parts[2]}`;
      expect(() => decrypt(tampered, VALID_KEY)).toThrow();
    });
  });
});

// ---------------------------------------------------------------------------
// encrypt() + decrypt() integration
// ---------------------------------------------------------------------------

describe('encrypt() and decrypt() integration', () => {
  test('multiple independent round-trips do not interfere with each other', () => {
    const pairs = [
      ['alpha', VALID_KEY],
      ['beta', VALID_KEY],
      ['gamma', VALID_KEY],
    ];
    const ciphertexts = pairs.map(([text, key]) => encrypt(text, key));
    // Every decrypted value must equal its original plaintext
    pairs.forEach(([text, key], i) => {
      expect(decrypt(ciphertexts[i], key)).toBe(text);
    });
  });

  test('different keys produce different ciphertexts for the same plaintext', () => {
    const key1 = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'; // 32 'a's
    const key2 = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'; // 32 'b's
    const ct1 = encrypt('same text', key1);
    const ct2 = encrypt('same text', key2);
    expect(ct1).not.toBe(ct2);
  });

  test('ciphertext encrypted with key1 cannot be decrypted with key2', () => {
    const key1 = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    const key2 = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
    const cipherText = encrypt('secret', key1);
    expect(() => decrypt(cipherText, key2)).toThrow();
  });
});
