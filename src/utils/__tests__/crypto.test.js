'use strict';

const {
  encrypt,
  decrypt,
  KEY_LENGTH,
  IV_HEX_LENGTH,
  AUTH_TAG_LENGTH,
  AUTH_TAG_HEX_LENGTH,
} = require('../crypto');

// ── Helpers ──────────────────────────────────────────────────────────────────

/** A valid 32-character key used across all happy-path tests. */
const VALID_KEY = 'a'.repeat(KEY_LENGTH); // 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'

/** A known valid cipher token produced by encrypt() – generated once per run. */
function makeValidToken(plainText = 'hello world') {
  return encrypt(plainText, VALID_KEY);
}

// ── encrypt() ────────────────────────────────────────────────────────────────

describe('encrypt()', () => {
  // ── Happy path ─────────────────────────────────────────────────────────────
  describe('happy path', () => {
    test('returns a colon-delimited token with three segments', () => {
      const token = encrypt('test', VALID_KEY);
      expect(token.split(':')).toHaveLength(3);
    });

    test(`IV segment is exactly ${IV_HEX_LENGTH} hex characters`, () => {
      const [iv] = encrypt('test', VALID_KEY).split(':');
      expect(iv).toHaveLength(IV_HEX_LENGTH);
      expect(iv).toMatch(/^[0-9a-f]+$/);
    });

    test(`auth-tag segment is exactly ${AUTH_TAG_HEX_LENGTH} hex characters`, () => {
      const [, , authTag] = encrypt('test', VALID_KEY).split(':');
      expect(authTag).toHaveLength(AUTH_TAG_HEX_LENGTH);
      expect(authTag).toMatch(/^[0-9a-f]+$/);
    });

    test('encrypted-text segment is a non-empty, even-length hex string', () => {
      const [, encHex] = encrypt('test', VALID_KEY).split(':');
      expect(encHex.length).toBeGreaterThan(0);
      expect(encHex.length % 2).toBe(0);
      expect(encHex).toMatch(/^[0-9a-f]+$/);
    });

    test('produces a different token on each call (random IV)', () => {
      const t1 = encrypt('same text', VALID_KEY);
      const t2 = encrypt('same text', VALID_KEY);
      expect(t1).not.toBe(t2);
    });

    test('encrypts an empty string without throwing', () => {
      expect(() => encrypt('', VALID_KEY)).not.toThrow();
    });

    test('round-trip: decrypt(encrypt(x)) === x', () => {
      const plain = 'The quick brown fox';
      expect(decrypt(encrypt(plain, VALID_KEY), VALID_KEY)).toBe(plain);
    });

    test('round-trip works for unicode / multi-byte characters', () => {
      const plain = '日本語テスト 🎉';
      expect(decrypt(encrypt(plain, VALID_KEY), VALID_KEY)).toBe(plain);
    });
  });

  // ── secretKey validation ───────────────────────────────────────────────────
  describe('secretKey validation', () => {
    test('throws TypeError when secretKey is a number', () => {
      expect(() => encrypt('text', 12345678901234567890123456789012))
        .toThrow(TypeError);
    });

    test('throws TypeError when secretKey is null', () => {
      expect(() => encrypt('text', null)).toThrow(TypeError);
    });

    test('throws TypeError when secretKey is undefined', () => {
      expect(() => encrypt('text', undefined)).toThrow(TypeError);
    });

    test('throws TypeError when secretKey is an empty string', () => {
      expect(() => encrypt('text', '')).toThrow(TypeError);
    });

    test('throws RangeError when secretKey is shorter than 32 chars', () => {
      expect(() => encrypt('text', 'short')).toThrow(RangeError);
    });

    test('throws RangeError when secretKey is longer than 32 chars', () => {
      expect(() => encrypt('text', 'a'.repeat(33))).toThrow(RangeError);
    });

    test('error message mentions 32 characters', () => {
      expect(() => encrypt('text', 'tooshort'))
        .toThrow(/32/);
    });

    test('error message includes the actual length received', () => {
      expect(() => encrypt('text', 'abc'))
        .toThrow(/3 character/);
    });
  });

  // ── plain-text validation ──────────────────────────────────────────────────
  describe('text validation', () => {
    test('throws TypeError when text is a number', () => {
      expect(() => encrypt(42, VALID_KEY)).toThrow(TypeError);
    });

    test('throws TypeError when text is null', () => {
      expect(() => encrypt(null, VALID_KEY)).toThrow(TypeError);
    });

    test('throws TypeError when text is undefined', () => {
      expect(() => encrypt(undefined, VALID_KEY)).toThrow(TypeError);
    });

    test('throws TypeError when text is an object', () => {
      expect(() => encrypt({}, VALID_KEY)).toThrow(TypeError);
    });

    test('error message mentions "string"', () => {
      expect(() => encrypt(99, VALID_KEY)).toThrow(/string/i);
    });
  });
});

// ── decrypt() ────────────────────────────────────────────────────────────────

describe('decrypt()', () => {
  // ── Happy path ─────────────────────────────────────────────────────────────
  describe('happy path', () => {
    test('decrypts a known token back to its original plain text', () => {
      const plain = 'secret message';
      const token = encrypt(plain, VALID_KEY);
      expect(decrypt(token, VALID_KEY)).toBe(plain);
    });

    test('decrypts an empty-string encryption', () => {
      const token = encrypt('', VALID_KEY);
      expect(decrypt(token, VALID_KEY)).toBe('');
    });
  });

  // ── secretKey validation ───────────────────────────────────────────────────
  describe('secretKey validation', () => {
    test('throws TypeError when secretKey is null', () => {
      expect(() => decrypt(makeValidToken(), null)).toThrow(TypeError);
    });

    test('throws TypeError when secretKey is undefined', () => {
      expect(() => decrypt(makeValidToken(), undefined)).toThrow(TypeError);
    });

    test('throws TypeError when secretKey is a number', () => {
      expect(() => decrypt(makeValidToken(), 12345678901234567890123456789012))
        .toThrow(TypeError);
    });

    test('throws RangeError when secretKey is too short', () => {
      expect(() => decrypt(makeValidToken(), 'short')).toThrow(RangeError);
    });

    test('throws RangeError when secretKey is too long', () => {
      expect(() => decrypt(makeValidToken(), 'a'.repeat(33))).toThrow(RangeError);
    });

    test('key error is raised before cipher-text is parsed', () => {
      // Even with a completely malformed cipher text, key error wins
      expect(() => decrypt('bad', 'tooshort')).toThrow(RangeError);
    });
  });

  // ── cipherText type validation ─────────────────────────────────────────────
  describe('cipherText type validation', () => {
    test('throws TypeError when cipherText is null', () => {
      expect(() => decrypt(null, VALID_KEY)).toThrow(TypeError);
    });

    test('throws TypeError when cipherText is undefined', () => {
      expect(() => decrypt(undefined, VALID_KEY)).toThrow(TypeError);
    });

    test('throws TypeError when cipherText is a number', () => {
      expect(() => decrypt(123, VALID_KEY)).toThrow(TypeError);
    });

    test('throws TypeError when cipherText is an empty string', () => {
      expect(() => decrypt('', VALID_KEY)).toThrow(TypeError);
    });
  });

  // ── cipherText segment-count validation ───────────────────────────────────
  describe('cipherText segment-count validation', () => {
    test('throws RangeError when there are only two segments', () => {
      expect(() => decrypt('aabb:ccdd', VALID_KEY)).toThrow(RangeError);
    });

    test('throws RangeError when there are four segments', () => {
      const [iv, enc, tag] = makeValidToken().split(':');
      expect(() => decrypt(`${iv}:${enc}:${tag}:extra`, VALID_KEY)).toThrow(RangeError);
    });

    test('throws RangeError when there is only one segment (no colons)', () => {
      expect(() => decrypt('deadbeef', VALID_KEY)).toThrow(RangeError);
    });

    test('error message mentions segment count or format', () => {
      expect(() => decrypt('only:two', VALID_KEY))
        .toThrow(/segment/i);
    });
  });

  // ── IV segment validation ──────────────────────────────────────────────────
  describe('IV segment validation', () => {
    function tokenWithIV(ivHex) {
      const [, enc, tag] = makeValidToken().split(':');
      return `${ivHex}:${enc}:${tag}`;
    }

    test(`throws RangeError when IV is shorter than ${IV_HEX_LENGTH} hex chars`, () => {
      expect(() => decrypt(tokenWithIV('ab'.repeat(5)), VALID_KEY))  // 10 chars
        .toThrow(RangeError);
    });

    test(`throws RangeError when IV is longer than ${IV_HEX_LENGTH} hex chars`, () => {
      expect(() => decrypt(tokenWithIV('ab'.repeat(13)), VALID_KEY)) // 26 chars
        .toThrow(RangeError);
    });

    test('throws RangeError when IV contains non-hex characters', () => {
      const badIV = 'z'.repeat(IV_HEX_LENGTH);
      expect(() => decrypt(tokenWithIV(badIV), VALID_KEY)).toThrow(RangeError);
    });

    test('error message mentions IV', () => {
      expect(() => decrypt(tokenWithIV('short'), VALID_KEY)).toThrow(/IV/i);
    });
  });

  // ── Encrypted-text segment validation ─────────────────────────────────────
  describe('encrypted-text segment validation', () => {
    function tokenWithEncrypted(encHex) {
      const [iv, , tag] = makeValidToken().split(':');
      return `${iv}:${encHex}:${tag}`;
    }

    test('allows an empty encrypted-text segment (empty plaintext encryption)', () => {
      // AES-GCM can encrypt an empty string; the resulting ciphertext is also
      // empty. The token format is still valid: iv::authTag.
      const token = encrypt('', VALID_KEY);
      expect(decrypt(token, VALID_KEY)).toBe('');
    });

    test('throws RangeError when encrypted-text has an odd number of hex chars', () => {
      expect(() => decrypt(tokenWithEncrypted('abc'), VALID_KEY)).toThrow(RangeError);
    });

    test('throws RangeError when encrypted-text contains non-hex characters', () => {
      expect(() => decrypt(tokenWithEncrypted('zz'), VALID_KEY)).toThrow(RangeError);
    });

    test('error message mentions non-hex characters for a bad encrypted-text segment', () => {
      expect(() => decrypt(tokenWithEncrypted('zz'), VALID_KEY))
        .toThrow(/non-hexadecimal/i);
    });
  });

  // ── Auth-tag segment validation ────────────────────────────────────────────
  describe('auth-tag segment validation', () => {
    function tokenWithAuthTag(tagHex) {
      const [iv, enc] = makeValidToken().split(':');
      return `${iv}:${enc}:${tagHex}`;
    }

    test(`throws RangeError when auth-tag is shorter than ${AUTH_TAG_HEX_LENGTH} chars`, () => {
      expect(() => decrypt(tokenWithAuthTag('ab'.repeat(5)), VALID_KEY)) // 10 chars
        .toThrow(RangeError);
    });

    test(`throws RangeError when auth-tag is longer than ${AUTH_TAG_HEX_LENGTH} chars`, () => {
      expect(() => decrypt(tokenWithAuthTag('ab'.repeat(17)), VALID_KEY)) // 34 chars
        .toThrow(RangeError);
    });

    test('throws RangeError when auth-tag contains non-hex characters', () => {
      const badTag = 'zz'.repeat(AUTH_TAG_HEX_LENGTH / 2);
      expect(() => decrypt(tokenWithAuthTag(badTag), VALID_KEY)).toThrow(RangeError);
    });

    test('error message mentions auth-tag', () => {
      expect(() => decrypt(tokenWithAuthTag('ab'.repeat(3)), VALID_KEY))
        .toThrow(/auth.?tag/i);
    });
  });

  // ── Auth-tag integrity check ───────────────────────────────────────────────
  describe('authentication-tag integrity', () => {
    test('throws when the cipher text has been tampered with', () => {
      const token = encrypt('sensitive data', VALID_KEY);
      const [iv, enc, tag] = token.split(':');
      // Flip the last byte of the encrypted segment
      const tamperedEnc = enc.slice(0, -2) + (enc.slice(-2) === 'ff' ? '00' : 'ff');
      expect(() => decrypt(`${iv}:${tamperedEnc}:${tag}`, VALID_KEY)).toThrow();
    });

    test('throws when a different valid key is supplied', () => {
      const token = encrypt('sensitive data', VALID_KEY);
      const wrongKey = 'b'.repeat(KEY_LENGTH);
      expect(() => decrypt(token, wrongKey)).toThrow();
    });

    test('throws when the auth tag itself is replaced by a fake valid-length tag', () => {
      const token = encrypt('data', VALID_KEY);
      const [iv, enc] = token.split(':');
      const fakeTag = 'de'.repeat(AUTH_TAG_LENGTH); // correct length, wrong value
      expect(() => decrypt(`${iv}:${enc}:${fakeTag}`, VALID_KEY)).toThrow();
    });
  });
});
