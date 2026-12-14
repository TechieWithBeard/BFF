import type { IOriginValidator } from '../contracts/policy.js';

const UNSAFE_CSP_CHARS = /[\s;,\r\n'"\\]/;

/**
 * Enforces strict URL/Origin parsing and prevents CSP header injection,
 * opaque `"null"` origins, wildcard origins, and scheme downgrades.
 */
export class StrictOriginValidator implements IOriginValidator {
  private readonly allowHttpLocalhost: boolean;

  constructor(options?: { allowHttpLocalhost?: boolean }) {
    this.allowHttpLocalhost = options?.allowHttpLocalhost ?? false;
  }

  canonicalizeOrigin(rawUrl: string): string {
    if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0) {
      throw new Error('Origin URL must be a non-empty string');
    }
    if (UNSAFE_CSP_CHARS.test(rawUrl.trim())) {
      throw new Error('Origin contains forbidden whitespace or CSP delimiter characters');
    }

    let parsed: URL;
    try {
      parsed = new URL(rawUrl.trim());
    } catch {
      throw new Error(`Invalid URL: ${rawUrl}`);
    }

    if (parsed.origin === 'null') {
      throw new Error('Opaque origins ("null", data:, blob:) are forbidden');
    }
    if (parsed.username || parsed.password) {
      throw new Error('Embedded credentials in origin URLs are forbidden');
    }
    if (parsed.hostname.includes('*')) {
      throw new Error('Wildcard hostnames are forbidden in strict origin policies');
    }

    const isLocalLoopback =
      parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1';

    if (parsed.protocol === 'https:') {
      return parsed.origin;
    }

    if (parsed.protocol === 'http:' && this.allowHttpLocalhost && isLocalLoopback) {
      return parsed.origin;
    }

    throw new Error(`Disallowed origin protocol "${parsed.protocol}" for ${parsed.hostname}`);
  }

  isValidOrigin(rawUrl: string): boolean {
    try {
      this.canonicalizeOrigin(rawUrl);
      return true;
    } catch {
      return false;
    }
  }

  isUrlAllowedForOriginList(targetUrl: string, allowedOrigins: readonly string[]): boolean {
    try {
      const targetOrigin = this.canonicalizeOrigin(targetUrl);
      const canonicalAllowlist = new Set(
        allowedOrigins.map((origin) => this.canonicalizeOrigin(origin))
      );
      return canonicalAllowlist.has(targetOrigin);
    } catch {
      return false;
    }
  }

  assertSafeCspToken(token: string): string {
    if (UNSAFE_CSP_CHARS.test(token)) {
      throw new Error(`Unsafe CSP token rejected: ${token}`);
    }
    return token;
  }
}
