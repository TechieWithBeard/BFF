import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createIdpApp } from '../../oauth-mock-idp/src/server.js';
import { createDownstreamApiApp } from '../../downstream-api/src/server.js';
import { createBffApp } from './server.js';

describe('BFF end-to-end OAuth 2.1 PKCE + Tenant CSP Isolation', () => {
  let idpServer: ReturnType<Awaited<ReturnType<typeof createIdpApp>>['app']['listen']>;
  let apiServer: ReturnType<ReturnType<typeof createDownstreamApiApp>['app']['listen']>;
  let bffServer: ReturnType<ReturnType<typeof createBffApp>['app']['listen']>;

  let bffUrl = '';
  let idpUrl = '';
  let apiUrl = '';

  beforeAll(async () => {
    process.env['NODE_ENV'] = 'test';
    process.env['COOKIE_SECURE'] = 'false';

    const { app: idpApp } = await createIdpApp();
    idpServer = idpApp.listen(0);
    const idpPort = (idpServer.address() as AddressInfo).port;
    idpUrl = `http://127.0.0.1:${idpPort}`;
    process.env['IDP_ISSUER_URL'] = idpUrl;

    const { app: apiApp } = createDownstreamApiApp();
    apiServer = apiApp.listen(0);
    const apiPort = (apiServer.address() as AddressInfo).port;
    apiUrl = `http://127.0.0.1:${apiPort}`;
    process.env['DOWNSTREAM_API_URL'] = apiUrl;

    // Spin up BFF on ephemeral port and update BFF_PUBLIC_URL dynamically
    const preEnv = (await import('@enterprise/core')).envConfigSchema.parse({
      ...process.env,
      IDP_ISSUER_URL: idpUrl,
      DOWNSTREAM_API_URL: apiUrl,
    });
    const { app: bffApp } = createBffApp();
    bffServer = bffApp.listen(0);
    const bffPort = (bffServer.address() as AddressInfo).port;
    bffUrl = `http://127.0.0.1:${bffPort}`;
    bffServer.close();

    // Re-register IDP & BFF with final BFF_PUBLIC_URL
    idpServer.close();
    process.env['BFF_PUBLIC_URL'] = bffUrl;
    const { app: idpApp2 } = await createIdpApp();
    idpServer = idpApp2.listen(idpPort);

    const { envConfigSchema } = await import('@enterprise/core');
    const finalEnv = envConfigSchema.parse({
      ...process.env,
      IDP_ISSUER_URL: idpUrl,
      DOWNSTREAM_API_URL: apiUrl,
      BFF_PUBLIC_URL: bffUrl,
    });
    const { createDefaultBffDependencies } = await import('./server.js');
    const { app: bffApp2 } = createBffApp(createDefaultBffDependencies(finalEnv));
    bffServer = bffApp2.listen(bffPort);
    void preEnv;
  });

  afterAll(() => {
    bffServer?.close();
    apiServer?.close();
    idpServer?.close();
  });

  async function loginAsTenant(tenant: 'client-a' | 'client-b'): Promise<string> {
    const loginRes = await fetch(
      `${bffUrl}/auth/login?app=react&tenantHint=${tenant}&autoConsent=true`,
      { redirect: 'manual' }
    );
    expect(loginRes.status).toBe(302);
    const idpAuthUrl = loginRes.headers.get('location')!;

    const idpRes = await fetch(idpAuthUrl, { redirect: 'manual' });
    expect(idpRes.status).toBe(302);
    const callbackUrl = idpRes.headers.get('location')!;

    const cbRes = await fetch(callbackUrl, { redirect: 'manual' });
    expect(cbRes.status).toBe(302);
    const setCookie = cbRes.headers.get('set-cookie')!;
    expect(setCookie).toContain('HttpOnly');
    expect(setCookie).toContain('SameSite=Lax');
    return setCookie.split(';')[0]!;
  }

  it('issues tenant-isolated CSP headers & blocks cross-tenant iframe embed requests', async () => {
    const cookieA = await loginAsTenant('client-a');
    const cookieB = await loginAsTenant('client-b');

    const sessionARes = await fetch(`${bffUrl}/api/bff/session`, {
      headers: { Cookie: cookieA },
    });
    const cspHeaderA = sessionARes.headers.get('content-security-policy')!;
    const bodyA = (await sessionARes.json()) as {
      user: { tenantId: string };
      csp: { headerValue: string; exposedFrameSrcOrigins: string[] };
    };

    expect(bodyA.user.tenantId).toBe('client-a');
    expect(cspHeaderA).toContain('https://charts.acme-fintech.example');
    expect(cspHeaderA).not.toContain('globex-health.example');
    expect(JSON.stringify(bodyA)).not.toContain('accessToken');

    const sessionBRes = await fetch(`${bffUrl}/api/bff/session`, {
      headers: { Cookie: cookieB },
    });
    const cspHeaderB = sessionBRes.headers.get('content-security-policy')!;
    expect(cspHeaderB).toContain('https://ehr-viewer.globex-health.example');
    expect(cspHeaderB).not.toContain('acme-fintech.example');

    // Client A cannot embed Client B's domain
    const crossTenantEmbed = await fetch(`${bffUrl}/api/bff/validate-embed`, {
      method: 'POST',
      headers: { Cookie: cookieA, 'Content-Type': 'application/json' },
      body: JSON.stringify({ targetUrl: 'https://ehr-viewer.globex-health.example/viewer' }),
    });
    expect(crossTenantEmbed.status).toBe(403);

    // Client A can embed its own allowed domain
    const validEmbed = await fetch(`${bffUrl}/api/bff/validate-embed`, {
      method: 'POST',
      headers: { Cookie: cookieA, 'Content-Type': 'application/json' },
      body: JSON.stringify({ targetUrl: 'https://charts.acme-fintech.example/portfolio' }),
    });
    expect(validEmbed.status).toBe(200);

    // Downstream API call succeeds via server-side Bearer token & omits X-Frame-Options when cross-origin frame-ancestors exist
    const dashRes = await fetch(`${bffUrl}/api/bff/dashboard`, {
      headers: { Cookie: cookieA },
    });
    expect(dashRes.status).toBe(200);
    expect(dashRes.headers.get('x-frame-options')).toBeNull();
    expect(dashRes.headers.get('x-ratelimit-limit')).toBe('180');
    const dashJson = (await dashRes.json()) as { upstream: { tenantId: string } };
    expect(dashJson.upstream.tenantId).toBe('client-a');
  });

  it('deduplicates concurrent access-token refreshes (single-flight) without dropping session', async () => {
    const {
      AesGcmTokenCipher,
      EncryptedInMemorySessionStore,
      EnterpriseCspPolicyEngine,
      envConfigSchema,
      InMemoryTenantPolicyRepository,
      RedactingAuditLogger,
      signOpaqueCookieValue,
      StrictOriginValidator,
    } = await import('@enterprise/core');
    const { HttpUpstreamApiClient } = await import('./adapters/upstream-client.js');

    let refreshCalls = 0;
    const env = envConfigSchema.parse({ ...process.env, IDP_ISSUER_URL: idpUrl, DOWNSTREAM_API_URL: apiUrl });
    const validator = new StrictOriginValidator({ allowHttpLocalhost: true });
    const store = new EncryptedInMemorySessionStore(new AesGcmTokenCipher(env.SESSION_ENCRYPTION_KEY));

    const fakeSession = await store.createSession({
      user: {
        sub: 'u-race',
        email: 'race@acme.example',
        name: 'Race Tester',
        tenantId: 'client-a',
        roles: ['reader'],
      },
      tokens: {
        accessToken: 'near-expiry-token',
        refreshToken: 'rt-single-flight',
        tokenType: 'Bearer',
        expiresAt: Date.now() + 5_000, // within 30s proactive refresh window
        scope: 'openid',
      },
      frontendApp: 'react',
      expiresAt: Date.now() + 300_000,
    });

    const { app: raceApp } = createBffApp({
      env,
      oauthProvider: {
        buildAuthorizationUrl: () => '',
        exchangeAuthorizationCode: async () => {
          throw new Error('unused');
        },
        refreshAccessToken: async () => {
          refreshCalls += 1;
          await new Promise((r) => setTimeout(r, 30));
          return {
            accessToken: 'refreshed-token-ok',
            refreshToken: 'rt-rotated',
            tokenType: 'Bearer',
            expiresAt: Date.now() + 900_000,
            scope: 'openid',
          };
        },
        verifyAccessToken: async () => fakeSession.user,
        revokeToken: async () => undefined,
      },
      sessionStore: store,
      tenantPolicyRepo: new InMemoryTenantPolicyRepository(validator, { includeLocalDemoWidgets: true }),
      originValidator: validator,
      cspEngine: new EnterpriseCspPolicyEngine(validator),
      upstreamClient: new HttpUpstreamApiClient(apiUrl),
      auditLogger: new RedactingAuditLogger({ silent: true }),
    });

    const raceServer = raceApp.listen(0);
    const racePort = (raceServer.address() as AddressInfo).port;
    const cookie = `bff_sid=${signOpaqueCookieValue(fakeSession.sessionId, env.COOKIE_SIGNING_SECRET)}`;

    try {
      const [r1, r2, r3] = await Promise.all([
        fetch(`http://127.0.0.1:${racePort}/api/bff/session`, { headers: { Cookie: cookie } }),
        fetch(`http://127.0.0.1:${racePort}/api/bff/session`, { headers: { Cookie: cookie } }),
        fetch(`http://127.0.0.1:${racePort}/api/bff/session`, { headers: { Cookie: cookie } }),
      ]);
      expect(r1.status).toBe(200);
      expect(r2.status).toBe(200);
      expect(r3.status).toBe(200);
      expect(((await r1.json()) as { authenticated: boolean }).authenticated).toBe(true);
      expect(refreshCalls).toBe(1);
    } finally {
      raceServer.close();
      store.destroy();
    }
  });
});
