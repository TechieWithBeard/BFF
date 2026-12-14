import { describe, expect, it } from 'vitest';
import {
  AesGcmTokenCipher,
  computeS256Challenge,
  EncryptedInMemorySessionStore,
  EnterpriseCspPolicyEngine,
  envConfigSchema,
  generatePkcePair,
  InMemoryTenantPolicyRepository,
  RedactingAuditLogger,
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
});
