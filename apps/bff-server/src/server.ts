import { randomBytes, randomUUID } from 'node:crypto';
import cookieParser from 'cookie-parser';
import cors from 'cors';
import express, { type Request, type Response } from 'express';
import helmet from 'helmet';
import {
  AesGcmTokenCipher,
  applyBaselineSecurityHeaders,
  createRateLimiter,
  cspReportSchema,
  EncryptedInMemorySessionStore,
  EnterpriseCspPolicyEngine,
  envConfigSchema,
  fetchMetadataIsolation,
  generatePkcePair,
  InMemoryTenantPolicyRepository,
  oauthCallbackQuerySchema,
  oauthLoginQuerySchema,
  RedactingAuditLogger,
  signOpaqueCookieValue,
  StrictOriginValidator,
  validateEmbedRequestSchema,
  verifySignedCookieValue,
  type AuthSession,
  type FrontendAppType,
  type ICspPolicyEngine,
  type IOAuthProvider,
  type IOriginValidator,
  type ISecurityAuditLogger,
  type ISessionStore,
  type ITenantPolicyRepository,
  type IUpstreamApiClient,
  type ValidatedEnvConfig,
} from '@enterprise/core';
import { OidcOAuthProvider } from './adapters/oidc-provider.ts';
import { HttpUpstreamApiClient } from './adapters/upstream-client.ts';

export interface BffDependencies {
  readonly env: ValidatedEnvConfig;
  readonly oauthProvider: IOAuthProvider;
  readonly sessionStore: ISessionStore;
  readonly tenantPolicyRepo: ITenantPolicyRepository;
  readonly originValidator: IOriginValidator;
  readonly cspEngine: ICspPolicyEngine;
  readonly upstreamClient: IUpstreamApiClient;
  readonly auditLogger: ISecurityAuditLogger;
}

export function createDefaultBffDependencies(env: ValidatedEnvConfig): BffDependencies {
  const isDev = env.NODE_ENV !== 'production';
  const originValidator = new StrictOriginValidator({ allowHttpLocalhost: isDev });
  const tenantPolicyRepo = new InMemoryTenantPolicyRepository(originValidator, {
    includeLocalDemoWidgets: isDev,
  });
  const cspEngine = new EnterpriseCspPolicyEngine(originValidator);
  const cipher = new AesGcmTokenCipher(env.SESSION_ENCRYPTION_KEY);
  const sessionStore = new EncryptedInMemorySessionStore(cipher);
  const oauthProvider = new OidcOAuthProvider({
    issuerUrl: env.IDP_ISSUER_URL,
    clientId: env.OAUTH_CLIENT_ID,
    clientSecret: env.OAUTH_CLIENT_SECRET,
  });
  const upstreamClient = new HttpUpstreamApiClient(env.DOWNSTREAM_API_URL);
  const auditLogger = new RedactingAuditLogger();

  return {
    env,
    oauthProvider,
    sessionStore,
    tenantPolicyRepo,
    originValidator,
    cspEngine,
    upstreamClient,
    auditLogger,
  };
}

export function createBffApp(deps?: BffDependencies) {
  const env = deps?.env ?? envConfigSchema.parse(process.env);
  const d = deps ?? createDefaultBffDependencies(env);

  // Use __Host- prefix when running over HTTPS (production / Kubernetes Ingress)
  const sessionCookieName = env.COOKIE_SECURE ? '__Host-bff_sid' : 'bff_sid';
  const frontendOriginMap: Record<FrontendAppType, string> = {
    react: env.ALLOWED_FRONTEND_ORIGINS[0] ?? 'http://localhost:5173',
    angular: env.ALLOWED_FRONTEND_ORIGINS[1] ?? 'http://localhost:4200',
  };

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  app.use(
    helmet({
      contentSecurityPolicy: false, // Managed per-request & per-tenant by EnterpriseCspPolicyEngine
      xFrameOptions: false, // Omitted when cross-origin frame-ancestors are permitted; set dynamically otherwise
    })
  );
  app.use(createRateLimiter({ windowMs: 60_000, maxRequests: env.RATE_LIMIT_MAX_REQUESTS }));
  app.use(
    applyBaselineSecurityHeaders({
      isProduction: env.NODE_ENV === 'production',
      reportEndpointUrl: `${env.BFF_PUBLIC_URL}/api/bff/csp-report`,
    })
  );
  app.use(
    cors({
      origin: (origin, callback) => {
        if (!origin) {
          callback(null, true);
          return;
        }
        callback(null, env.ALLOWED_FRONTEND_ORIGINS.includes(origin));
      },
      credentials: true,
      exposedHeaders: ['Content-Security-Policy', 'Content-Security-Policy-Report-Only'],
    })
  );
  app.use(
    fetchMetadataIsolation({
      allowedCorsOrigins: env.ALLOWED_FRONTEND_ORIGINS,
    })
  );
  app.use(cookieParser());
  app.use(
    express.json({
      limit: '16kb',
      type: ['application/json', 'application/csp-report', 'application/reports+json'],
    })
  );

  // Deduplicates concurrent refresh-token rotation calls for the same session
  const inFlightRefreshes = new Map<string, Promise<AuthSession | null>>();

  async function resolveSession(req: Request): Promise<AuthSession | null> {
    const rawCookie = req.cookies?.[sessionCookieName];
    if (typeof rawCookie !== 'string') return null;

    const sessionId = verifySignedCookieValue(rawCookie, env.COOKIE_SIGNING_SECRET);
    if (!sessionId) return null;

    const session = await d.sessionStore.getSession(sessionId);
    if (!session) return null;

    // Proactively refresh access token server-side when within 30s of expiry (single-flight per session)
    if (session.tokens.expiresAt - Date.now() < 30_000 && session.tokens.refreshToken) {
      let pending = inFlightRefreshes.get(sessionId);
      if (!pending) {
        pending = (async () => {
          try {
            const refreshed = await d.oauthProvider.refreshAccessToken(session.tokens.refreshToken!);
            return await d.sessionStore.updateTokens(sessionId, refreshed);
          } catch {
            await d.sessionStore.deleteSession(sessionId);
            return null;
          } finally {
            inFlightRefreshes.delete(sessionId);
          }
        })();
        inFlightRefreshes.set(sessionId, pending);
      }
      return pending;
    }

    return session;
  }

  async function attachTenantCsp(req: Request, res: Response, session: AuthSession | null) {
    const policy = session ? await d.tenantPolicyRepo.getByTenantId(session.user.tenantId) : null;
    const nonce = d.cspEngine.generateNonce();
    const csp = d.cspEngine.buildTenantCsp({
      nonce,
      tenantPolicy: policy,
      enforcementMode: env.CSP_ENFORCEMENT_MODE,
      reportEndpointUrl: `${env.BFF_PUBLIC_URL}/api/bff/csp-report`,
      connectSrcOrigins: [env.BFF_PUBLIC_URL, ...env.ALLOWED_FRONTEND_ORIGINS],
      isDevelopment: env.NODE_ENV !== 'production',
    });
    res.setHeader(csp.headerName, csp.headerValue);
    // Only send X-Frame-Options when no cross-origin frame-ancestors are permitted
    if (!policy || policy.allowedFrameAncestors.length === 0) {
      res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    }
    return { policy, csp };
  }

  app.get('/healthz', (_req, res) => {
    res.json({ status: 'ok', service: 'bff-server' });
  });

  /**
   * Starts OAuth 2.1 Authorization Code + PKCE flow.
   */
  app.get('/auth/login', async (req, res) => {
    const parsed = oauthLoginQuerySchema.safeParse(req.query);
    if (!parsed.success) {
      res.status(400).json({ error: 'INVALID_LOGIN_REQUEST', details: parsed.error.flatten() });
      return;
    }

    const { app: frontendApp, tenantHint, returnTo } = parsed.data;
    const autoConsent = env.NODE_ENV !== 'production' && req.query['autoConsent'] === 'true';
    const state = randomBytes(24).toString('base64url');
    const nonce = randomBytes(24).toString('base64url');
    const { codeVerifier, codeChallenge } = generatePkcePair();

    await d.sessionStore.saveTransaction({
      state,
      nonce,
      codeVerifier,
      frontendApp,
      returnTo,
      createdAt: Date.now(),
      expiresAt: Date.now() + 300_000,
    });

    const authUrl = d.oauthProvider.buildAuthorizationUrl({
      state,
      nonce,
      codeChallenge,
      redirectUri: `${env.BFF_PUBLIC_URL}/auth/callback`,
      ...(tenantHint ? { tenantHint } : {}),
      ...(autoConsent ? { autoConsent: true } : {}),
    });

    d.auditLogger.log({
      service: 'bff-server',
      action: 'oauth_login_initiated',
      outcome: 'allow',
      metadata: { frontendApp, tenantHint },
    });

    res.redirect(302, authUrl);
  });

  /**
   * Confidential OAuth 2.1 callback: exchanges code + PKCE verifier server-side,
   * vaults tokens in encrypted session store, sets opaque HttpOnly cookie.
   */
  app.get('/auth/callback', async (req, res) => {
    const parsed = oauthCallbackQuerySchema.safeParse(req.query);
    if (!parsed.success || parsed.data.error || !parsed.data.code) {
      res.status(400).json({
        error: 'OAUTH_CALLBACK_FAILED',
        details: parsed.success ? parsed.data.error : parsed.error.flatten(),
      });
      return;
    }

    const tx = await d.sessionStore.consumeTransaction(parsed.data.state);
    if (!tx) {
      d.auditLogger.log({
        service: 'bff-server',
        action: 'oauth_state_invalid',
        outcome: 'deny',
      });
      res.status(400).json({ error: 'INVALID_OR_EXPIRED_STATE' });
      return;
    }

    try {
      const { user, tokens } = await d.oauthProvider.exchangeAuthorizationCode({
        code: parsed.data.code,
        codeVerifier: tx.codeVerifier,
        redirectUri: `${env.BFF_PUBLIC_URL}/auth/callback`,
        expectedNonce: tx.nonce,
      });

      const session = await d.sessionStore.createSession({
        user,
        tokens,
        frontendApp: tx.frontendApp,
        expiresAt: Date.now() + 3_600_000,
      });

      const signedCookie = signOpaqueCookieValue(session.sessionId, env.COOKIE_SIGNING_SECRET);
      res.cookie(sessionCookieName, signedCookie, {
        httpOnly: true,
        secure: env.COOKIE_SECURE,
        sameSite: 'lax',
        path: '/',
        maxAge: 3_600_000,
      });

      d.auditLogger.log({
        service: 'bff-server',
        action: 'oauth_session_created',
        outcome: 'allow',
        tenantId: user.tenantId,
        subject: user.sub,
      });

      const targetBase = frontendOriginMap[tx.frontendApp];
      const redirectUrl = new URL(tx.returnTo, targetBase);
      res.redirect(302, redirectUrl.toString());
    } catch (error) {
      d.auditLogger.log({
        service: 'bff-server',
        action: 'oauth_exchange_error',
        outcome: 'error',
        metadata: { message: error instanceof Error ? error.message : 'unknown' },
      });
      res.status(502).json({ error: 'TOKEN_EXCHANGE_FAILED' });
    }
  });

  app.post('/auth/logout', async (req, res) => {
    const session = await resolveSession(req);
    if (session) {
      if (session.tokens.refreshToken) {
        await d.oauthProvider.revokeToken(session.tokens.refreshToken);
      }
      await d.sessionStore.deleteSession(session.sessionId);
      d.auditLogger.log({
        service: 'bff-server',
        action: 'session_terminated',
        outcome: 'allow',
        tenantId: session.user.tenantId,
        subject: session.user.sub,
      });
    }

    res.clearCookie(sessionCookieName, {
      httpOnly: true,
      secure: env.COOKIE_SECURE,
      sameSite: 'lax',
      path: '/',
    });
    res.setHeader('Clear-Site-Data', '"cookies", "storage", "cache"');
    res.json({ loggedOut: true });
  });

  /**
   * Returns authenticated user context + tenant iframe policy + computed CSP header.
   * Notice: ZERO OAuth tokens ever leave this server.
   */
  app.get('/api/bff/session', async (req, res) => {
    const session = await resolveSession(req);
    const { policy, csp } = await attachTenantCsp(req, res, session);

    if (!session) {
      res.json({
        authenticated: false,
        architecture: 'BFF',
        user: null,
        policy: null,
        csp,
      });
      return;
    }

    res.json({
      authenticated: true,
      architecture: 'BFF',
      tokenStorage: 'Server-side AES-256-GCM Session Vault (zero browser tokens)',
      cookieAttributes: {
        name: sessionCookieName,
        httpOnly: true,
        sameSite: 'Lax',
        secure: env.COOKIE_SECURE,
      },
      user: session.user,
      policy,
      csp,
    });
  });

  /**
   * Server-rendered HTML entry shell demonstrating per-request CSP nonce +
   * tenant-scoped frame-src & frame-ancestors enforced directly on the document.
   */
  app.get('/api/bff/app-shell', async (req, res) => {
    const session = await resolveSession(req);
    const { policy, csp } = await attachTenantCsp(req, res, session);

    const safeText = (s: string) =>
      s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

    res.type('html').send(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>BFF Protected Document Shell</title>
</head>
<body>
  <h1>BFF Document Shell — ${safeText(policy?.displayName ?? 'Unauthenticated')}</h1>
  <p id="csp-info"></p>
  <script nonce="${csp.nonce}">
    document.getElementById('csp-info').textContent = 'Executed with per-request BFF cryptographic nonce.';
  </script>
</body>
</html>`);
  });

  /**
   * Server-side pre-flight validation before rendering an <iframe> in React/Angular.
   */
  app.post('/api/bff/validate-embed', async (req, res) => {
    const session = await resolveSession(req);
    const { policy, csp } = await attachTenantCsp(req, res, session);

    if (!session || !policy) {
      res.status(401).json({ allowed: false, reason: 'UNAUTHENTICATED' });
      return;
    }

    const parsed = validateEmbedRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ allowed: false, reason: 'INVALID_URL_FORMAT' });
      return;
    }

    const allowed = d.originValidator.isUrlAllowedForOriginList(
      parsed.data.targetUrl,
      policy.allowedFrameSrcOrigins
    );

    d.auditLogger.log({
      service: 'bff-server',
      action: 'iframe_embed_validation',
      outcome: allowed ? 'allow' : 'deny',
      tenantId: session.user.tenantId,
      subject: session.user.sub,
      metadata: { targetUrl: parsed.data.targetUrl },
    });

    res.status(allowed ? 200 : 403).json({
      allowed,
      tenantId: session.user.tenantId,
      targetUrl: parsed.data.targetUrl,
      allowedFrameSrcOrigins: policy.allowedFrameSrcOrigins,
      enforcedCspHeader: csp.headerValue,
      reason: allowed
        ? 'ORIGIN_MATCHES_TENANT_POLICY'
        : 'CROSS_TENANT_OR_UNTRUSTED_ORIGIN_BLOCKED',
    });
  });

  /**
   * Proxies to downstream microservice using server-side Bearer token.
   */
  app.get('/api/bff/dashboard', async (req, res) => {
    const session = await resolveSession(req);
    await attachTenantCsp(req, res, session);

    if (!session) {
      res.status(401).json({ error: 'UNAUTHENTICATED' });
      return;
    }

    const correlationId = randomUUID();
    const upstream = await d.upstreamClient.request({
      method: 'GET',
      path: '/api/v1/tenant-dashboard',
      accessToken: session.tokens.accessToken,
      tenantId: session.user.tenantId,
      correlationId,
    });

    res.status(upstream.status).json({
      proxiedBy: 'bff-server',
      correlationId,
      upstream: upstream.data,
    });
  });

  /**
   * Side-by-side comparison payload comparing Static All-Domains vs Gateway vs BFF
   * for the currently authenticated tenant.
   */
  app.get('/api/bff/csp-comparison', async (req, res) => {
    if (env.NODE_ENV === 'production') {
      res.status(404).json({ error: 'COMPARISON_DISABLED_IN_PRODUCTION' });
      return;
    }
    const session = await resolveSession(req);
    const { policy, csp: bffCsp } = await attachTenantCsp(req, res, session);
    const mergedOrigins = await d.tenantPolicyRepo.getAllMergedFrameSrcOrigins();

    const staticLeakyCsp = d.cspEngine.buildStaticLeakyCsp({
      nonce: 'static-not-supported',
      enforcementMode: env.CSP_ENFORCEMENT_MODE,
      allTenantsMergedOrigins: mergedOrigins,
      isDevelopment: true,
    });

    res.json({
      tenantId: session?.user.tenantId ?? null,
      approaches: {
        staticAllDomains: {
          name: 'Approach 1: Static Merged CSP (Anti-Pattern)',
          leaksCrossTenantDomains: true,
          headerName: staticLeakyCsp.headerName,
          headerValue: staticLeakyCsp.headerValue,
          exposedOrigins: staticLeakyCsp.exposedFrameSrcOrigins,
          verdict:
            'FAIL: Exposes Client A partner domains to Client B and expands iframe attack surface.',
        },
        gatewayDynamic: {
          name: 'Approach 2: API Gateway / Ingress Dynamic CSP',
          leaksCrossTenantDomains: false,
          gatewayEndpoint: `${env.GATEWAY_PUBLIC_URL}/api/gateway/session`,
          notes:
            'Gateway validates auth cookie/JWT at edge and injects tenant frame-src/frame-ancestors, but cannot easily inject per-request HTML script nonces without buffering/rewriting HTML.',
        },
        bffDynamic: {
          name: 'Approach 3: Backend-for-Frontend (BFF)',
          leaksCrossTenantDomains: false,
          headerName: bffCsp.headerName,
          headerValue: bffCsp.headerValue,
          perRequestNonce: bffCsp.nonce,
          exposedOrigins: bffCsp.exposedFrameSrcOrigins,
          tenantPolicy: policy,
          verdict:
            'PASS: Strict tenant isolation, per-request CSP nonces, zero tokens in browser JS.',
        },
      },
    });
  });

  app.post('/api/bff/csp-report', (req, res) => {
    const parsed = cspReportSchema.safeParse(req.body);
    d.auditLogger.log({
      service: 'bff-server',
      action: 'csp_violation_reported',
      outcome: 'deny',
      metadata: parsed.success ? { report: parsed.data } : { invalidReport: true },
    });
    res.status(204).end();
  });

  return { app, env, deps: d };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const { app, env } = createBffApp();
  app.listen(env.BFF_PORT, () => {
    console.info(`[bff-server] listening on ${env.BFF_PUBLIC_URL}`);
  });
}
