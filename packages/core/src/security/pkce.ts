import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export function generatePkcePair(): { codeVerifier: string; codeChallenge: string } {
  const codeVerifier = randomBytes(32).toString('base64url');
  const codeChallenge = computeS256Challenge(codeVerifier);
  return { codeVerifier, codeChallenge };
}

export function computeS256Challenge(codeVerifier: string): string {
  return createHash('sha256').update(codeVerifier, 'ascii').digest('base64url');
}

export function timingSafeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

/**
 * Signs an opaque session identifier with HMAC-SHA256 so invalid cookies
 * are rejected before touching the session store.
 */
export function signOpaqueCookieValue(value: string, hexSecret: string): string {
  const signature = createHmac('sha256', Buffer.from(hexSecret, 'hex'))
    .update(value, 'utf8')
    .digest('base64url');
  return `${value}.${signature}`;
}

export function verifySignedCookieValue(signed: string, hexSecret: string): string | null {
  const dotIdx = signed.lastIndexOf('.');
  if (dotIdx <= 0) return null;
  const value = signed.slice(0, dotIdx);
  const expected = signOpaqueCookieValue(value, hexSecret);
  return timingSafeEqualString(signed, expected) ? value : null;
}
