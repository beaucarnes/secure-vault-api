const crypto = require('crypto');

const ALGORITHM = 'aes-256-gcm';

// ── Validation constants ────────────────────────────────────────────────────
/** AES-256 requires a 32-byte (256-bit) key. */
const KEY_LENGTH = 32;

/** GCM standard IV is 96 bits → 12 bytes → 24 hex characters. */
const IV_LENGTH = 12;
const IV_HEX_LENGTH = IV_LENGTH * 2; // 24

/** AES-GCM default authentication-tag is 128 bits → 16 bytes → 32 hex chars. */
const AUTH_TAG_LENGTH = 16;
const AUTH_TAG_HEX_LENGTH = AUTH_TAG_LENGTH * 2; // 32

/** Matches a non-empty, strictly hexadecimal string. */
const HEX_REGEX = /^[0-9a-fA-F]+$/;

/**
 * Matches a hex string that may be empty (used for the encrypted-text segment,
 * which is legitimately empty when the plaintext itself is empty).
 */
const HEX_REGEX_ALLOW_EMPTY = /^[0-9a-fA-F]*$/;

// ── Private helpers ─────────────────────────────────────────────────────────

/**
 * Validates the secret key and returns it as a Buffer.
 *
 * Checks:
 *  - Must be a non-empty string.
 *  - Must be exactly KEY_LENGTH (32) characters long.
 *
 * @param {string} secretKey
 * @returns {Buffer}
 * @throws {TypeError}  when secretKey is not a string.
 * @throws {RangeError} when secretKey length is not KEY_LENGTH.
 */
function validateSecretKey(secretKey) {
  if (typeof secretKey !== 'string' || secretKey.length === 0) {
    throw new TypeError(
      `Secret key must be a non-empty string; received ${typeof secretKey}.`
    );
  }
  if (secretKey.length !== KEY_LENGTH) {
    throw new RangeError(
      `Secret key must be exactly ${KEY_LENGTH} characters (256 bits); ` +
        `received ${secretKey.length} character(s).`
    );
  }
  return Buffer.from(secretKey);
}

/**
 * Validates the plain-text input to encrypt().
 *
 * Checks:
 *  - Must be a string (empty string is allowed).
 *
 * @param {*} text
 * @throws {TypeError} when text is not a string.
 */
function validatePlainText(text) {
  if (typeof text !== 'string') {
    throw new TypeError(
      `Plain text must be a string; received ${typeof text}.`
    );
  }
}

/**
 * Validates a cipher-text token and returns its decoded parts.
 *
 * Expected format:  <iv_hex>:<encryptedText_hex>:<authTag_hex>
 *
 * Checks (in order):
 *  1. Must be a non-empty string.
 *  2. Must contain exactly two colon (':') separators → three parts.
 *  3. IV part must be a valid hex string of exactly IV_HEX_LENGTH (24) chars.
 *  4. Encrypted-text part must be a non-empty valid hex string with an even
 *     number of characters (whole bytes only).
 *  5. Auth-tag part must be a valid hex string of exactly AUTH_TAG_HEX_LENGTH
 *     (32) chars.
 *
 * @param {string} cipherText
 * @returns {{ iv: Buffer, encryptedText: Buffer, authTag: Buffer }}
 * @throws {TypeError}  when cipherText is not a string.
 * @throws {RangeError} when the segment count is wrong.
 * @throws {RangeError} when any segment fails its length/format check.
 */
function validateCipherText(cipherText) {
  if (typeof cipherText !== 'string' || cipherText.length === 0) {
    throw new TypeError(
      `Cipher text must be a non-empty string; received ${typeof cipherText}.`
    );
  }

  const parts = cipherText.split(':');
  if (parts.length !== 3) {
    throw new RangeError(
      `Cipher text must have exactly 3 colon-separated segments ` +
        `(iv:encryptedText:authTag); found ${parts.length} segment(s).`
    );
  }

  const [ivHex, encryptedHex, authTagHex] = parts;

  // ── IV ──────────────────────────────────────────────────────────────────
  if (ivHex.length !== IV_HEX_LENGTH) {
    throw new RangeError(
      `IV segment must be ${IV_HEX_LENGTH} hex characters (${IV_LENGTH} bytes); ` +
        `received ${ivHex.length} character(s).`
    );
  }
  if (!HEX_REGEX.test(ivHex)) {
    throw new RangeError(
      'IV segment contains non-hexadecimal characters.'
    );
  }

  // ── Encrypted text ──────────────────────────────────────────────────────
  // An empty plaintext legitimately produces a zero-length ciphertext in
  // AES-GCM (the auth tag still covers it), so we allow length === 0 here.
  if (encryptedHex.length % 2 !== 0) {
    throw new RangeError(
      'Encrypted-text segment must have an even number of hex characters ' +
        '(whole bytes only).'
    );
  }
  if (!HEX_REGEX_ALLOW_EMPTY.test(encryptedHex)) {
    throw new RangeError(
      'Encrypted-text segment contains non-hexadecimal characters.'
    );
  }

  // ── Auth tag ────────────────────────────────────────────────────────────
  if (authTagHex.length !== AUTH_TAG_HEX_LENGTH) {
    throw new RangeError(
      `Auth-tag segment must be ${AUTH_TAG_HEX_LENGTH} hex characters ` +
        `(${AUTH_TAG_LENGTH} bytes); received ${authTagHex.length} character(s).`
    );
  }
  if (!HEX_REGEX.test(authTagHex)) {
    throw new RangeError(
      'Auth-tag segment contains non-hexadecimal characters.'
    );
  }

  return {
    iv: Buffer.from(ivHex, 'hex'),
    encryptedText: Buffer.from(encryptedHex, 'hex'),
    authTag: Buffer.from(authTagHex, 'hex'),
  };
}

// ── Public API ──────────────────────────────────────────────────────────────

/**
 * Encrypts plain text using AES-256-GCM.
 *
 * @param {string} text      - The plain text to encrypt.
 * @param {string} secretKey - A 32-character secret key (UTF-8).
 * @returns {string} Encrypted token in the format "iv:encryptedText:authTag"
 *                   where every segment is a lowercase hex string.
 * @throws {TypeError}  when either argument is not a string.
 * @throws {RangeError} when secretKey is not exactly 32 characters.
 */
function encrypt(text, secretKey) {
  validatePlainText(text);
  const keyBuffer = validateSecretKey(secretKey);

  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(ALGORITHM, keyBuffer, iv);

  let encrypted = cipher.update(text, 'utf8', 'hex');
  encrypted += cipher.final('hex');

  const authTag = cipher.getAuthTag().toString('hex');
  return `${iv.toString('hex')}:${encrypted}:${authTag}`;
}

/**
 * Decrypts an AES-256-GCM cipher-text token.
 *
 * @param {string} cipherText - Token in format "iv:encryptedText:authTag".
 * @param {string} secretKey  - A 32-character secret key (UTF-8).
 * @returns {string} Decrypted plain text.
 * @throws {TypeError}  when either argument fails its type check.
 * @throws {RangeError} when secretKey length or any cipher-text segment is wrong.
 * @throws {Error}      when the auth tag verification fails (tampered data).
 */
function decrypt(cipherText, secretKey) {
  const keyBuffer = validateSecretKey(secretKey);
  const { iv, encryptedText, authTag } = validateCipherText(cipherText);

  const decipher = crypto.createDecipheriv(ALGORITHM, keyBuffer, iv);
  decipher.setAuthTag(authTag);

  let decrypted = decipher.update(encryptedText, 'hex', 'utf8');
  decrypted += decipher.final('utf8');
  return decrypted;
}

module.exports = {
  encrypt,
  decrypt,
  // Constants exported so tests can reference canonical values
  KEY_LENGTH,
  IV_LENGTH,
  IV_HEX_LENGTH,
  AUTH_TAG_LENGTH,
  AUTH_TAG_HEX_LENGTH,
};
