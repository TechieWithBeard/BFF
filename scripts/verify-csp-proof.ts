import type { AddressInfo } from 'node:net';
import { envConfigSchema } from '../packages/core/dist/index.js';
import { createIdpApp } from '../apps/oauth-mock-idp/dist/server.js';
import { createDownstreamApiApp } from '../apps/downstream-api/dist/server.js';
import { createBffApp, createDefaultBffDependencies } from '../apps/bff-server/dist/server.js';
import { createGatewayApp } from '../apps/gateway-server/dist/server.js';

async function runProof() {
  process.env['NODE_ENV'] = 'development';
  process.env['COOKIE_SECURE'] = 'false';

  // Reserve ephemeral ports cleanly
  const { app: apiApp } = createDownstreamApiApp();
  const apiServer = apiApp.listen(0);
  const apiPort = (apiServer.address() as AddressInfo).port;
  const apiUrl = `http://127.0.0.1:${apiPort}`;

  const { app: tmpIdp } = await createIdpApp();
  const idpServerTmp = tmpIdp.listen(0);
  const idpPort = (idpServerTmp.address() as AddressInfo).port;
  const idpUrl = `http://127.0.0.1:${idpPort}`;
  idpServerTmp.close();

  const tmpEnv = envConfigSchema.parse({ ...process.env, IDP_ISSUER_URL: idpUrl, DOWNSTREAM_API_URL: apiUrl });
  const bffTmp = createBffApp(createDefaultBffDependencies(tmpEnv)).app.listen(0);
  const bffPort = (bffTmp.address() as AddressInfo).port;
  const bffUrl = `http://127.0.0.1:${bffPort}`;
  bffTmp.close();

  const gwTmp = createGatewayApp(tmpEnv).app.listen(0);
  const gwPort = (gwTmp.address() as AddressInfo).port;
  const gwUrl = `http://127.0.0.1:${gwPort}`;
  gwTmp.close();

  process.env['IDP_ISSUER_URL'] = idpUrl;
  process.env['DOWNSTREAM_API_URL'] = apiUrl;
  process.env['BFF_PUBLIC_URL'] = bffUrl;
  process.env['GATEWAY_PUBLIC_URL'] = gwUrl;

  const finalEnv = envConfigSchema.parse(process.env);
  const { app: idpApp } = await createIdpApp();
  const idpServer = idpApp.listen(idpPort);
  const bffServer = createBffApp(createDefaultBffDependencies(finalEnv)).app.listen(bffPort);
  const gwServer = createGatewayApp(finalEnv).app.listen(gwPort);

  async function oauthLogin(baseUrl: string, tenant: 'client-a' | 'client-b') {
    const r1 = await fetch(`${baseUrl}/auth/login?app=react&tenantHint=${tenant}&autoConsent=true`, { redirect: 'manual' });
    const r2 = await fetch(r1.headers.get('location')!, { redirect: 'manual' });
    const r3 = await fetch(r2.headers.get('location')!, { redirect: 'manual' });
    return r3.headers.get('set-cookie')!.split(';')[0]!;
  }

  try {
    const bffCookieA = await oauthLogin(bffUrl, 'client-a');
    const bffCookieB = await oauthLogin(bffUrl, 'client-b');
    const gwCookieA = await oauthLogin(gwUrl, 'client-a');
    const gwCookieB = await oauthLogin(gwUrl, 'client-b');

    const bffA = await fetch(`${bffUrl}/api/bff/session`, { headers: { Cookie: bffCookieA } });
    const bffB = await fetch(`${bffUrl}/api/bff/session`, { headers: { Cookie: bffCookieB } });
    const gwA = await fetch(`${gwUrl}/api/gateway/session`, { headers: { Cookie: gwCookieA } });
    const gwB = await fetch(`${gwUrl}/api/gateway/session`, { headers: { Cookie: gwCookieB } });
    const cmpRes = await fetch(`${bffUrl}/api/bff/csp-comparison`, { headers: { Cookie: bffCookieA } });
    const cmpJson = (await cmpRes.json()) as {
      approaches: { staticAllDomains: { headerValue: string } };
    };

    const crossBlock = await fetch(`${bffUrl}/api/bff/validate-embed`, {
      method: 'POST',
      headers: { Cookie: bffCookieA, 'Content-Type': 'application/json' },
      body: JSON.stringify({ targetUrl: 'https://ehr-viewer.globex-health.example/viewer' }),
    });

    const proof = {
      staticAllDomainsCsp: cmpJson.approaches.staticAllDomains.headerValue,
      gatewayClientACsp: gwA.headers.get('content-security-policy'),
      gatewayClientBCsp: gwB.headers.get('content-security-policy'),
      bffClientACsp: bffA.headers.get('content-security-policy'),
      bffClientBCsp: bffB.headers.get('content-security-policy'),
      crossTenantEmbedStatusForClientAOnClientBDomain: crossBlock.status,
      bffCookieAttributeSample: bffCookieA.split('=')[0],
      gatewayCookieAttributeSample: gwCookieA.split('=')[0],
    };

    console.log(JSON.stringify(proof, null, 2));
  } finally {
    bffServer.close();
    gwServer.close();
    apiServer.close();
    idpServer.close();
  }
}

void runProof();
