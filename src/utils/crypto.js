const crypto = require('crypto');

const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 12; // 96 bits IV is standard for GCM

/**
 * Encrypts plain text using AES-256-GCM.
 * @param {string} text - The text to encrypt.
 * @param {string} secretKey - A 32-character secret key.
 * @returns {string} Encrypted string in the format "iv:encryptedText:authTag"
 */
function encrypt(text, secretKey) {
  if (typeof secretKey !== 'string') {
    throw new TypeError('Secret key must be a string.');
  }
  if (!secretKey || secretKey.length !== 32) {
    throw new Error('Key must be exactly 32 characters (256 bits).');
  }
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(ALGORITHM, Buffer.from(secretKey), iv);
  let encrypted = cipher.update(text, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  const authTag = cipher.getAuthTag().toString('hex');
  return `${iv.toString('hex')}:${encrypted}:${authTag}`;
}

/**
 * Decrypts AES-256-GCM encrypted text.
 * @param {string} cipherText - Encrypted string in format "iv:encryptedText:authTag"
 * @param {string} secretKey - A 32-character secret key.
 * @returns {string} Decrypted plain text.
 */
function decrypt(cipherText, secretKey) {
  if (typeof secretKey !== 'string') {
    throw new TypeError('Secret key must be a string.');
  }
  if (!secretKey || secretKey.length !== 32) {
    throw new Error('Key must be exactly 32 characters (256 bits).');
  }
  const parts = cipherText.split(':');
  if (parts.length !== 3) {
    throw new Error('Invalid cipher text format.');
  }
  const iv = Buffer.from(parts[0], 'hex');
  const encryptedText = Buffer.from(parts[1], 'hex');
  const authTag = Buffer.from(parts[2], 'hex');

  const decipher = crypto.createDecipheriv(ALGORITHM, Buffer.from(secretKey), iv);
  decipher.setAuthTag(authTag);
  let decrypted = decipher.update(encryptedText, 'hex', 'utf8');
  decrypted += decipher.final('utf8');
  return decrypted;
}

module.exports = { encrypt, decrypt };
