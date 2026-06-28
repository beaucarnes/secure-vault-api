const { encrypt, decrypt } = require('../crypto');

const VALID_KEY = 'a'.repeat(32); // 32-character string key

// ---------------------------------------------------------------------------
// encrypt()
// ---------------------------------------------------------------------------
describe('encrypt()', () => {
  describe('secretKey type validation', () => {
    test.each([
      ['a number', 12345678901234567890123456789012],
      ['an object', { key: 'a'.repeat(32) }],
      ['an array', ['a'.repeat(32)]],
      ['null', null],
      ['undefined', undefined],
      ['a boolean', true],
    ])('throws TypeError when secretKey is %s', (_label, key) => {
      expect(() => encrypt('hello', key)).toThrow(TypeError);
      expect(() => encrypt('hello', key)).toThrow('Secret key must be a string.');
    });
  });

  describe('secretKey length validation', () => {
    test('throws Error when secretKey is an empty string', () => {
      expect(() => encrypt('hello', '')).toThrow(Error);
      expect(() => encrypt('hello', '')).toThrow('Key must be exactly 32 characters (256 bits).');
    });

    test('throws Error when secretKey is shorter than 32 characters', () => {
      expect(() => encrypt('hello', 'short')).toThrow(Error);
      expect(() => encrypt('hello', 'short')).toThrow('Key must be exactly 32 characters (256 bits).');
    });

    test('throws Error when secretKey is longer than 32 characters', () => {
      expect(() => encrypt('hello', 'a'.repeat(33))).toThrow(Error);
      expect(() => encrypt('hello', 'a'.repeat(33))).toThrow('Key must be exactly 32 characters (256 bits).');
    });
  });

  describe('successful encryption', () => {
    test('returns a string in "iv:encryptedText:authTag" format', () => {
      const result = encrypt('hello world', VALID_KEY);
      expect(typeof result).toBe('string');
      const parts = result.split(':');
      expect(parts).toHaveLength(3);
    });

    test('returns different ciphertext on each call (random IV)', () => {
      const first = encrypt('hello world', VALID_KEY);
      const second = encrypt('hello world', VALID_KEY);
      expect(first).not.toBe(second);
    });

    test('encrypts an empty string without throwing', () => {
      expect(() => encrypt('', VALID_KEY)).not.toThrow();
    });

    test('encrypts a unicode / multi-byte string', () => {
      const result = encrypt('こんにちは 🔐', VALID_KEY);
      const parts = result.split(':');
      expect(parts).toHaveLength(3);
    });
  });
});

// ---------------------------------------------------------------------------
// decrypt()
// ---------------------------------------------------------------------------
describe('decrypt()', () => {
  describe('secretKey type validation', () => {
    test.each([
      ['a number', 12345678901234567890123456789012],
      ['an object', { key: 'a'.repeat(32) }],
      ['an array', ['a'.repeat(32)]],
      ['null', null],
      ['undefined', undefined],
      ['a boolean', false],
    ])('throws TypeError when secretKey is %s', (_label, key) => {
      const cipherText = encrypt('hello', VALID_KEY);
      expect(() => decrypt(cipherText, key)).toThrow(TypeError);
      expect(() => decrypt(cipherText, key)).toThrow('Secret key must be a string.');
    });
  });

  describe('secretKey length validation', () => {
    test('throws Error when secretKey is an empty string', () => {
      const cipherText = encrypt('hello', VALID_KEY);
      expect(() => decrypt(cipherText, '')).toThrow(Error);
      expect(() => decrypt(cipherText, '')).toThrow('Key must be exactly 32 characters (256 bits).');
    });

    test('throws Error when secretKey is shorter than 32 characters', () => {
      const cipherText = encrypt('hello', VALID_KEY);
      expect(() => decrypt(cipherText, 'short')).toThrow(Error);
      expect(() => decrypt(cipherText, 'short')).toThrow('Key must be exactly 32 characters (256 bits).');
    });

    test('throws Error when secretKey is longer than 32 characters', () => {
      const cipherText = encrypt('hello', VALID_KEY);
      expect(() => decrypt(cipherText, 'a'.repeat(33))).toThrow(Error);
      expect(() => decrypt(cipherText, 'a'.repeat(33))).toThrow('Key must be exactly 32 characters (256 bits).');
    });
  });

  describe('cipherText format validation', () => {
    test('throws Error when cipherText has fewer than 3 colon-separated parts', () => {
      expect(() => decrypt('onlytwoparts:here', VALID_KEY)).toThrow(Error);
      expect(() => decrypt('onlytwoparts:here', VALID_KEY)).toThrow('Invalid cipher text format.');
    });

    test('throws Error when cipherText has more than 3 colon-separated parts', () => {
      expect(() => decrypt('a:b:c:d', VALID_KEY)).toThrow(Error);
      expect(() => decrypt('a:b:c:d', VALID_KEY)).toThrow('Invalid cipher text format.');
    });

    test('throws Error when cipherText is an empty string', () => {
      expect(() => decrypt('', VALID_KEY)).toThrow(Error);
      expect(() => decrypt('', VALID_KEY)).toThrow('Invalid cipher text format.');
    });
  });

  describe('successful decryption', () => {
    test('decrypts back to the original plaintext', () => {
      const plaintext = 'hello world';
      const cipherText = encrypt(plaintext, VALID_KEY);
      expect(decrypt(cipherText, VALID_KEY)).toBe(plaintext);
    });

    test('decrypts an empty-string plaintext', () => {
      const cipherText = encrypt('', VALID_KEY);
      expect(decrypt(cipherText, VALID_KEY)).toBe('');
    });

    test('decrypts unicode / multi-byte content correctly', () => {
      const plaintext = 'こんにちは 🔐';
      const cipherText = encrypt(plaintext, VALID_KEY);
      expect(decrypt(cipherText, VALID_KEY)).toBe(plaintext);
    });

    test('fails when a different valid key is used for decryption', () => {
      const cipherText = encrypt('secret', VALID_KEY);
      const wrongKey = 'b'.repeat(32);
      expect(() => decrypt(cipherText, wrongKey)).toThrow();
    });
  });
});
