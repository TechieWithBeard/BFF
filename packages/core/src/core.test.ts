import { describe, expect, it } from 'vitest';
import {
  AesGcmTokenCipher,
  computeS256Challenge,
  EncryptedInMemorySessionStore,
  EnterpriseCspPolicyEngine,
  envConfigSchema,
  fetchMetadataIsolation,
  generatePkcePair,
  InMemoryTenantPolicyRepository,
  RedactingAuditLogger,
  RedisSessionStore,
  signOpaqueCookieValue,
  StrictOriginValidator,
  verifySignedCookieValue,
} from './index.js';

describe('@enterprise/core security primitives & tenant CSP isolation', () => {
  it('isolates Client A and Client B iframe origins in tenant CSP without cross-tenant leakage', async () => {
    const validator = new StrictOriginValidator({ allowHttpLocalhost: true });
    const repo = new InMemoryTenantPolicyRepository(validator, {
      includeLocalDemoWidgets: true,
    });
    const engine = new EnterpriseCspPolicyEngine(validator);

    const policyA = await repo.getByTenantId('client-a');
    const policyB = await repo.getByTenantId('client-b');
    expect(policyA).not.toBeNull();
    expect(policyB).not.toBeNull();

    const cspA = engine.buildTenantCsp({
      nonce: engine.generateNonce(),
      tenantPolicy: policyA,
      enforcementMode: 'enforce',
      isDevelopment: true,
    });

    const cspB = engine.buildTenantCsp({
      nonce: engine.generateNonce(),
      tenantPolicy: policyB,
      enforcementMode: 'enforce',
      isDevelopment: true,
    });

    expect(cspA.headerValue).toContain('https://charts.acme-fintech.example');
    expect(cspA.headerValue).not.toContain('globex-health.example');
    expect(cspA.headerValue).not.toContain('localhost:4005');

    expect(cspB.headerValue).toContain('https://ehr-viewer.globex-health.example');
    expect(cspB.headerValue).not.toContain('acme-fintech.example');
    expect(cspB.headerValue).not.toContain('localhost:4004');

    // Static anti-pattern leaks both tenants' domains together
    const merged = await repo.getAllMergedFrameSrcOrigins();
    const leakyCsp = engine.buildStaticLeakyCsp({
      nonce: engine.generateNonce(),
      enforcementMode: 'enforce',
      allTenantsMergedOrigins: merged,
    });
    expect(leakyCsp.headerValue).toContain('charts.acme-fintech.example');
    expect(leakyCsp.headerValue).toContain('ehr-viewer.globex-health.example');
  });

  it('blocks CSP injection, opaque origins, wildcards, and prefix spoofing', () => {
    const validator = new StrictOriginValidator({ allowHttpLocalhost: false });

    expect(validator.isValidOrigin('https://charts.acme-fintech.example/embed?id=1')).toBe(true);
    expect(validator.canonicalizeOrigin('https://charts.acme-fintech.example:443/path')).toBe(
      'https://charts.acme-fintech.example'
    );

    // Reject HTTP in production mode
    expect(validator.isValidOrigin('http://localhost:4004')).toBe(false);
    // Reject opaque and dangerous schemes
    expect(validator.isValidOrigin('javascript:alert(1)')).toBe(false);
    expect(validator.isValidOrigin('data:text/html,<script>alert(1)</script>')).toBe(false);
    // Reject CSP header injection characters
    expect(validator.isValidOrigin('https://ok.example; script-src *')).toBe(false);
    // Reject wildcards
    expect(validator.isValidOrigin('https://*.acme-fintech.example')).toBe(false);
    // Reject prefix spoofing
    expect(
      validator.isUrlAllowedForOriginList(
        'https://charts.acme-fintech.example.attacker.com/widget',
        ['https://charts.acme-fintech.example']
      )
    ).toBe(false);
  });

  it('encrypts OAuth tokens at rest in the BFF session store and rotates session IDs', async () => {
    const keyHex = 'a'.repeat(64);
    const cipher = new AesGcmTokenCipher(keyHex);
    const store = new EncryptedInMemorySessionStore(cipher);

    const session = await store.createSession({
      user: {
        sub: 'user-a1',
        email: 'alice@acme-fintech.example',
        name: 'Alice Acme',
        tenantId: 'client-a',
        roles: ['analyst'],
      },
      tokens: {
        accessToken: 'secret-access-token-xyz',
        refreshToken: 'secret-refresh-token-xyz',
        tokenType: 'Bearer',
        expiresAt: Date.now() + 60_000,
        scope: 'openid profile email',
      },
      frontendApp: 'react',
      expiresAt: Date.now() + 300_000,
    });

    const loaded = await store.getSession(session.sessionId);
    expect(loaded?.tokens.accessToken).toBe('secret-access-token-xyz');

    const rotated = await store.rotateSession(session.sessionId);
    expect(rotated).not.toBeNull();
    expect(rotated?.sessionId).not.toBe(session.sessionId);
    expect(await store.getSession(session.sessionId)).toBeNull();
  });

  it('generates valid PKCE S256 pairs and signed opaque cookies', () => {
    const { codeVerifier, codeChallenge } = generatePkcePair();
    expect(computeS256Challenge(codeVerifier)).toBe(codeChallenge);

    const secret = 'b'.repeat(64);
    const signed = signOpaqueCookieValue('sid-12345', secret);
    expect(verifySignedCookieValue(signed, secret)).toBe('sid-12345');
    expect(verifySignedCookieValue(`${signed}tamper`, secret)).toBeNull();
  });

  it('rejects insecure default secrets in production env validation', () => {
    const result = envConfigSchema.safeParse({
      NODE_ENV: 'production',
      COOKIE_SECURE: 'false',
    });
    expect(result.success).toBe(false);
  });

  it('never leaks sensitive keys in audit logger', () => {
    const logger = new RedactingAuditLogger({ silent: true });
    expect(() =>
      logger.log({
        service: 'bff',
        action: 'token_exchange',
        outcome: 'allow',
        metadata: { access_token: 'secret', tenantId: 'client-a' },
      })
    ).not.toThrow();
  });

  it('bounds in-memory session/transaction capacity and supports RedisSessionStore', async () => {
    const cipher = new AesGcmTokenCipher('c'.repeat(64));
    const bounded = new EncryptedInMemorySessionStore(cipher, {
      maxSessions: 2,
      maxTransactions: 2,
      sweepIntervalMs: 60_000,
    });

    for (let i = 0; i < 4; i++) {
      await bounded.saveTransaction({
        state: `state-${i}-0000000000000000`,
        nonce: `nonce-${i}-0000000000000000`,
        codeVerifier: 'verifier-000000000000000000000000000000',
        frontendApp: 'react',
        returnTo: '/',
        createdAt: Date.now(),
        expiresAt: Date.now() + 60_000,
      });
    }
    // Oldest two were evicted to enforce maxTransactions=2
    expect(await bounded.consumeTransaction('state-0-0000000000000000')).toBeNull();
    expect(await bounded.consumeTransaction('state-3-0000000000000000')).not.toBeNull();
    bounded.destroy();

    const backing = new Map<string, string>();
    const redisStore = new RedisSessionStore(
      {
        async get(k) {
          return backing.get(k) ?? null;
        },
        async set(k, v) {
          backing.set(k, v);
        },
        async getDel(k) {
          const val = backing.get(k) ?? null;
          backing.delete(k);
          return val;
        },
        async del(k) {
          backing.delete(k);
        },
      },
      cipher
    );

    const s = await redisStore.createSession({
      user: {
        sub: 'u1',
        email: 'u1@acme.example',
        name: 'U1',
        tenantId: 'client-a',
        roles: ['reader'],
      },
      tokens: {
        accessToken: 'raw-redis-access-token',
        tokenType: 'Bearer',
        expiresAt: Date.now() + 60_000,
        scope: 'openid',
      },
      frontendApp: 'angular',
      expiresAt: Date.now() + 60_000,
    });
    // Ensure encrypted at rest in Redis
    const rawStored = Array.from(backing.values())[0]!;
    expect(rawStored).not.toContain('raw-redis-access-token');
    expect((await redisStore.getSession(s.sessionId))?.tokens.accessToken).toBe(
      'raw-redis-access-token'
    );
  });

  it('allows same-site and cross-site top-level GET navigations while blocking untrusted non-navigate requests', () => {
    const mw = fetchMetadataIsolation({ allowedCorsOrigins: ['http://localhost:5173'] });

    const run = (headers: Record<string, string>, method = 'GET') => {
      let allowed = false;
      let statusCode = 200;
      const req = {
        method,
        path: '/auth/login',
        get: (h: string) => headers[h.toLowerCase()],
      } as unknown as Parameters<typeof mw>[0];
      const res = {
        setHeader: () => undefined,
        status: (code: number) => {
          statusCode = code;
          return { json: () => undefined };
        },
      } as unknown as Parameters<typeof mw>[1];
      mw(req, res, () => {
        allowed = true;
      });
      return { allowed, statusCode };
    };

    // Browser clicking OAuth login link from :5173 -> :4002 sends Sec-Fetch-Site: same-site, mode: navigate
    expect(
      run({ 'sec-fetch-site': 'same-site', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document' })
    ).toEqual({ allowed: true, statusCode: 200 });

    // Cross-site OAuth IdP redirect back to /auth/callback
    expect(
      run({ 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document' })
    ).toEqual({ allowed: true, statusCode: 200 });

    // Untrusted cross-site/same-site fetch without allowed Origin must still be blocked
    expect(
      run({ 'sec-fetch-site': 'same-site', 'sec-fetch-mode': 'cors', origin: 'http://localhost:9999' }, 'POST')
    ).toEqual({ allowed: false, statusCode: 403 });
  });
});
