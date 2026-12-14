import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import type { ITokenCipher } from '../contracts/auth.js';

/**
 * AES-256-GCM authenticated encryption for vaulting OAuth tokens at rest.
 * Format: base64url(iv[12]) . base64url(authTag[16]) . base64url(ciphertext)
 */
export class AesGcmTokenCipher implements ITokenCipher {
  private readonly key: Buffer;

  constructor(hexKey32Bytes: string) {
    if (!/^[0-9a-fA-F]{64}$/.test(hexKey32Bytes)) {
      throw new Error('AesGcmTokenCipher requires a 64-character hex key (32 bytes)');
    }
    this.key = Buffer.from(hexKey32Bytes, 'hex');
  }

  encrypt(plaintext: string): string {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.key, iv);
    const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return `${iv.toString('base64url')}.${authTag.toString('base64url')}.${encrypted.toString('base64url')}`;
  }

  decrypt(payload: string): string {
    const parts = payload.split('.');
    if (parts.length !== 3) {
      throw new Error('Malformed encrypted token payload');
    }
    const [ivB64, tagB64, dataB64] = parts;
    if (!ivB64 || !tagB64 || !dataB64) {
      throw new Error('Incomplete encrypted token payload');
    }
    const iv = Buffer.from(ivB64, 'base64url');
    const authTag = Buffer.from(tagB64, 'base64url');
    const ciphertext = Buffer.from(dataB64, 'base64url');

    const decipher = createDecipheriv('aes-256-gcm', this.key, iv);
    decipher.setAuthTag(authTag);
    const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return decrypted.toString('utf8');
  }
}
