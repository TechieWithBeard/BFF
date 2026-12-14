import type { AddressInfo } from 'node:net';
import { performance } from 'node:perf_hooks';
import { envConfigSchema } from '../packages/core/dist/index.js';
import { createIdpApp } from '../apps/oauth-mock-idp/dist/server.js';
import { createDownstreamApiApp } from '../apps/downstream-api/dist/server.js';
import { createBffApp, createDefaultBffDependencies } from '../apps/bff-server/dist/server.js';
import { createGatewayApp } from '../apps/gateway-server/dist/server.js';

interface TierResult {
  readonly concurrency: number;
  readonly totalRequests: number;
  readonly okCount: number;
  readonly errorCount: number;
  readonly durationMs: number;
  readonly rps: number;
  readonly minMs: number;
  readonly p50Ms: number;
  readonly p95Ms: number;
  readonly p99Ms: number;
  readonly maxMs: number;
}

function percentile(sorted: readonly number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return Number(sorted[idx]!.toFixed(2));
}

async function runLoadTier(options: {
  urls: readonly string[];
  cookies: readonly string[];
  concurrency: number;
  totalRequests: number;
}): Promise<TierResult> {
  const latencies: number[] = [];
  let okCount = 0;
  let errorCount = 0;
  let nextIdx = 0;

  const startAll = performance.now();

  async function worker() {
    while (true) {
      const idx = nextIdx++;
      if (idx >= options.totalRequests) return;
      const targetUrl = options.urls[idx % options.urls.length]!;
      const cookie = options.cookies[idx % options.cookies.length]!;
      const t0 = performance.now();
      try {
        const res = await fetch(targetUrl, {
          headers: { Cookie: cookie },
        });
        await res.arrayBuffer();
        const elapsed = performance.now() - t0;
        latencies.push(elapsed);
        if (res.status === 200) {
          okCount += 1;
        } else {
          errorCount += 1;
        }
      } catch {
        latencies.push(performance.now() - t0);
        errorCount += 1;
      }
    }
  }

  await Promise.all(Array.from({ length: options.concurrency }, () => worker()));
  const durationMs = performance.now() - startAll;
  const sorted = [...latencies].sort((a, b) => a - b);

  return {
    concurrency: options.concurrency,
    totalRequests: options.totalRequests,
    okCount,
    errorCount,
    durationMs: Number(durationMs.toFixed(1)),
    rps: Number(((options.totalRequests / durationMs) * 1000).toFixed(1)),
    minMs: Number((sorted[0] ?? 0).toFixed(2)),
    p50Ms: percentile(sorted, 50),
    p95Ms: percentile(sorted, 95),
    p99Ms: percentile(sorted, 99),
    maxMs: Number((sorted[sorted.length - 1] ?? 0).toFixed(2)),
  };
}

async function main() {
  process.env['NODE_ENV'] = 'development';
  process.env['COOKIE_SECURE'] = 'false';
  process.env['RATE_LIMIT_MAX_REQUESTS'] = '500000';
  process.env['AUDIT_LOG_SILENT'] = 'true';

  const { app: tmpIdp } = await createIdpApp();
  const tmpIdpServer = tmpIdp.listen(0);
  const idpPort = (tmpIdpServer.address() as AddressInfo).port;
  const idpUrl = `http://127.0.0.1:${idpPort}`;
  tmpIdpServer.close();

  process.env['IDP_ISSUER_URL'] = idpUrl;
  const { app: apiApp } = createDownstreamApiApp();
  const apiServer = apiApp.listen(0);
  const apiPort = (apiServer.address() as AddressInfo).port;
  const apiUrl = `http://127.0.0.1:${apiPort}`;

  const tmpEnv = envConfigSchema.parse({
    ...process.env,
    IDP_ISSUER_URL: idpUrl,
    DOWNSTREAM_API_URL: apiUrl,
  });
  const tmpBff = createBffApp(createDefaultBffDependencies(tmpEnv)).app.listen(0);
  const bffPort = (tmpBff.address() as AddressInfo).port;
  const bffUrl = `http://127.0.0.1:${bffPort}`;
  tmpBff.close();

  const tmpGw = createGatewayApp(tmpEnv).app.listen(0);
  const gwPort = (tmpGw.address() as AddressInfo).port;
  const gwUrl = `http://127.0.0.1:${gwPort}`;
  tmpGw.close();

  process.env['IDP_ISSUER_URL'] = idpUrl;
  process.env['DOWNSTREAM_API_URL'] = apiUrl;
  process.env['BFF_PUBLIC_URL'] = bffUrl;
  process.env['GATEWAY_PUBLIC_URL'] = gwUrl;

  const finalEnv = envConfigSchema.parse(process.env);
  const { app: idpApp } = await createIdpApp();
  const idpServer = idpApp.listen(idpPort);
  const bffDeps = createDefaultBffDependencies(finalEnv);
  const bffServer = createBffApp(bffDeps).app.listen(bffPort);
  const gwServer = createGatewayApp(finalEnv).app.listen(gwPort);

  async function login(baseUrl: string, tenant: 'client-a' | 'client-b') {
    const r1 = await fetch(
      `${baseUrl}/auth/login?app=react&tenantHint=${tenant}&autoConsent=true`,
      { redirect: 'manual' }
    );
    const r2 = await fetch(r1.headers.get('location')!, { redirect: 'manual' });
    const r3 = await fetch(r2.headers.get('location')!, { redirect: 'manual' });
    return r3.headers.get('set-cookie')!.split(';')[0]!;
  }

  try {
    const bffCookies = [
      await login(bffUrl, 'client-a'),
      await login(bffUrl, 'client-b'),
    ];
    const gwCookies = [
      await login(gwUrl, 'client-a'),
      await login(gwUrl, 'client-b'),
    ];

    // Warmup JIT & JWKS cache (including downstream-api JWKS fetch)
    await runLoadTier({ urls: [`${bffUrl}/api/bff/session`, `${bffUrl}/api/bff/dashboard`], cookies: bffCookies, concurrency: 10, totalRequests: 100 });
    await runLoadTier({ urls: [`${gwUrl}/api/gateway/session`, `${gwUrl}/api/gateway/proxy/dashboard`], cookies: gwCookies, concurrency: 10, totalRequests: 100 });

    const tiers = [10, 25, 50, 100];

    const sessionCspResults: { bff: TierResult[]; gateway: TierResult[] } = {
      bff: [],
      gateway: [],
    };
    const proxyResults: { bff: TierResult[]; gateway: TierResult[] } = {
      bff: [],
      gateway: [],
    };

    for (const c of tiers) {
      const bffRes = await runLoadTier({
        urls: [`${bffUrl}/api/bff/session`],
        cookies: bffCookies,
        concurrency: c,
        totalRequests: 2000,
      });
      const gwRes = await runLoadTier({
        urls: [`${gwUrl}/api/gateway/session`],
        cookies: gwCookies,
        concurrency: c,
        totalRequests: 2000,
      });
      if (bffRes.errorCount > 0 || gwRes.errorCount > 0) {
        throw new Error(`Unexpected HTTP errors in sessionCsp tier c=${c}: bff=${bffRes.errorCount}, gw=${gwRes.errorCount}`);
      }
      sessionCspResults.bff.push(bffRes);
      sessionCspResults.gateway.push(gwRes);
    }

    for (const c of tiers) {
      const bffRes = await runLoadTier({
        urls: [`${bffUrl}/api/bff/dashboard`],
        cookies: bffCookies,
        concurrency: c,
        totalRequests: 1200,
      });
      const gwRes = await runLoadTier({
        urls: [`${gwUrl}/api/gateway/proxy/dashboard`],
        cookies: gwCookies,
        concurrency: c,
        totalRequests: 1200,
      });
      if (bffRes.errorCount > 0 || gwRes.errorCount > 0) {
        throw new Error(`Unexpected HTTP errors in proxy tier c=${c}: bff=${bffRes.errorCount}, gw=${gwRes.errorCount}`);
      }
      proxyResults.bff.push(bffRes);
      proxyResults.gateway.push(gwRes);
    }

    // Scenario 3: Verify default rate limiter (180 req/min) triggers 429 cleanly under burst
    const limitedEnv = envConfigSchema.parse({
      ...process.env,
      RATE_LIMIT_MAX_REQUESTS: '180',
    });
    const limitedBffServer = createBffApp(createDefaultBffDependencies(limitedEnv)).app.listen(0);
    const limitedPort = (limitedBffServer.address() as AddressInfo).port;
    let status200 = 0;
    let status429 = 0;
    let burstErrors = 0;
    try {
      let sent = 0;
      await Promise.all(
        Array.from({ length: 40 }, async () => {
          while (true) {
            const idx = sent++;
            if (idx >= 220) return;
            try {
              const r = await fetch(`http://127.0.0.1:${limitedPort}/api/bff/session`);
              await r.arrayBuffer();
              if (r.status === 200) status200 += 1;
              else if (r.status === 429) status429 += 1;
              else burstErrors += 1;
            } catch {
              burstErrors += 1;
            }
          }
        })
      );
    } finally {
      limitedBffServer.close();
    }

    const mem = process.memoryUsage();
    console.log(
      JSON.stringify(
        {
          timestamp: new Date().toISOString(),
          nodeVersion: process.version,
          scenarios: {
            sessionAndDynamicCsp: sessionCspResults,
            downstreamProxy: proxyResults,
            rateLimiterBurst220: {
              configuredLimit: 180,
              status200,
              status429,
              burstErrors,
            },
          },
          memoryMb: {
            rss: Number((mem.rss / 1024 / 1024).toFixed(1)),
            heapUsed: Number((mem.heapUsed / 1024 / 1024).toFixed(1)),
          },
        },
        null,
        2
      )
    );
  } finally {
    bffServer.close();
    gwServer.close();
    apiServer.close();
    idpServer.close();
  }
}

void main();
