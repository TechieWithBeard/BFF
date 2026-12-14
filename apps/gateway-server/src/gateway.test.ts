import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { envConfigSchema } from '@enterprise/core';
import { createIdpApp } from '../../oauth-mock-idp/src/server.js';
import { createGatewayApp } from './server.js';

describe('API Gateway edge cookie validation & dynamic CSP', () => {
  let idpServer: ReturnType<Awaited<ReturnType<typeof createIdpApp>>['app']['listen']>;
  let gwServer: ReturnType<ReturnType<typeof createGatewayApp>['app']['listen']>;
  let gwUrl = '';

  beforeAll(async () => {
    process.env['NODE_ENV'] = 'test';
    process.env['COOKIE_SECURE'] = 'false';

    const { app: idpApp } = await createIdpApp();
    idpServer = idpApp.listen(0);
    const idpPort = (idpServer.address() as AddressInfo).port;
    const idpUrl = `http://127.0.0.1:${idpPort}`;
    process.env['IDP_ISSUER_URL'] = idpUrl;

    const { app: tmpGw } = createGatewayApp();
    gwServer = tmpGw.listen(0);
    const gwPort = (gwServer.address() as AddressInfo).port;
    gwUrl = `http://127.0.0.1:${gwPort}`;
    gwServer.close();
    idpServer.close();

    process.env['GATEWAY_PUBLIC_URL'] = gwUrl;
    const { app: idpApp2 } = await createIdpApp();
    idpServer = idpApp2.listen(idpPort);

    const finalEnv = envConfigSchema.parse({
      ...process.env,
      IDP_ISSUER_URL: idpUrl,
      GATEWAY_PUBLIC_URL: gwUrl,
    });
    const { app: gwApp2 } = createGatewayApp(finalEnv);
    gwServer = gwApp2.listen(gwPort);
  });

  afterAll(() => {
    gwServer?.close();
    idpServer?.close();
  });

  it('validates edge JWT cookie and injects tenant-specific frame-src without cross-tenant leakage', async () => {
    const loginRes = await fetch(
      `${gwUrl}/auth/login?app=angular&tenantHint=client-b&autoConsent=true`,
      { redirect: 'manual' }
    );
    const idpRes = await fetch(loginRes.headers.get('location')!, { redirect: 'manual' });
    const cbRes = await fetch(idpRes.headers.get('location')!, { redirect: 'manual' });
    const cookieB = cbRes.headers.get('set-cookie')!.split(';')[0]!;

    const sessionRes = await fetch(`${gwUrl}/api/gateway/session`, {
      headers: { Cookie: cookieB },
    });
    const csp = sessionRes.headers.get('content-security-policy')!;
    expect(csp).toContain('https://ehr-viewer.globex-health.example');
    expect(csp).not.toContain('acme-fintech.example');
    expect(csp).not.toContain("'nonce-"); // Gateway lacks HTML template nonce injection
  });
});
