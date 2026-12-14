import { randomBytes } from 'node:crypto';
import cookieParser from 'cookie-parser';
import cors from 'cors';
import express, { type Request, type Response } from 'express';
import helmet from 'helmet';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import {
  applyBaselineSecurityHeaders,
  createRateLimiter,
  EnterpriseCspPolicyEngine,
  envConfigSchema,
  fetchMetadataIsolation,
  generatePkcePair,
  InMemoryTenantPolicyRepository,
  oauthCallbackQuerySchema,
  oauthLoginQuerySchema,
  RedactingAuditLogger,
  StrictOriginValidator,
  type GatewayAuthContext,
  type IGatewayAuthValidator,
  type TenantId,
  type UserClaims,
  type ValidatedEnvConfig,
} from '@enterprise/core';

/**
 * Gateway Edge Validator: validates an authentication cookie containing a signed
 * JWT at the API Gateway / Ingress edge without maintaining a full BFF token vault.
 */
export class JwtCookieGatewayValidator implements IGatewayAuthValidator {
  private readonly cookieName: string;
  private readonly issuerUrl: string;
  private readonly jwks: ReturnType<typeof createRemoteJWKSet>;

  constructor(options: { cookieName: string; issuerUrl: string }) {
    this.cookieName = options.cookieName;
    this.issuerUrl = options.issuerUrl;
    this.jwks = createRemoteJWKSet(new URL(`${options.issuerUrl}/.well-known/jwks.json`));
  }

  async validateRequest(
    headers: Readonly<Record<string, string | string[] | undefined>>,
    cookies?: Record<string, unknown>
  ): Promise<GatewayAuthContext> {
    const rawCookie = cookies?.[this.cookieName];
    const token =
      typeof rawCookie === 'string'
        ? rawCookie
        : this.extractCookieFromHeader(headers['cookie'], this.cookieName);

    if (!token) {
      return {
        authenticated: false,
        source: 'anonymous',
        user: null,
        tenantId: null,
      };
    }

    try {
      const { payload } = await jwtVerify(token, this.jwks, {
        issuer: this.issuerUrl,
        audience: 'enterprise-downstream-api',
      });
      const tenantId = String(payload['tenant_id'] ?? '') as TenantId;
      const user: UserClaims = {
        sub: String(payload.sub),
        email: String(payload['email'] ?? ''),
        name: String(payload['name'] ?? ''),
        tenantId,
        roles: Array.isArray(payload['roles']) ? payload['roles'].map(String) : [],
      };
      return {
        authenticated: true,
        source: 'gateway-jwt-cookie',
        user,
        tenantId,
      };
    } catch {
      return {
        authenticated: false,
        source: 'anonymous',
        user: null,
        tenantId: null,
      };
    }
  }

  private extractCookieFromHeader(
    cookieHeader: string | string[] | undefined,
    name: string
  ): string | null {
    const raw = Array.isArray(cookieHeader) ? cookieHeader.join('; ') : cookieHeader;
    if (!raw) return null;
    for (const part of raw.split(';')) {
      const [k, ...rest] = part.trim().split('=');
      if (k === name) {
        return decodeURIComponent(rest.join('='));
      }
    }
    return null;
  }
}

export function createGatewayApp(customEnv?: ValidatedEnvConfig) {
  const env = customEnv ?? envConfigSchema.parse(process.env);
  const isDev = env.NODE_ENV !== 'production';
  const cookieName = env.COOKIE_SECURE ? '__Host-gw_auth' : 'gw_auth';

  const originValidator = new StrictOriginValidator({ allowHttpLocalhost: isDev });
  const tenantPolicyRepo = new InMemoryTenantPolicyRepository(originValidator, {
    includeLocalDemoWidgets: isDev,
  });
  const cspEngine = new EnterpriseCspPolicyEngine(originValidator);
  const auditLogger = new RedactingAuditLogger();
  const gatewayValidator = new JwtCookieGatewayValidator({
    cookieName,
    issuerUrl: env.IDP_ISSUER_URL,
  });

  // Bounded, TTL-tracked PKCE transaction map for edge auth demo
  const edgeTransactions = new Map<
    string,
    { codeVerifier: string; nonce: string; app: 'react' | 'angular'; returnTo: string; expiresAt: number }
  >();
  const edgeSweep = setInterval(() => {
    const now = Date.now();
    for (const [k, tx] of edgeTransactions) {
      if (now >= tx.expiresAt) edgeTransactions.delete(k);
    }
  }, 60_000);
  edgeSweep.unref();
  const jwks = createRemoteJWKSet(new URL(`${env.IDP_ISSUER_URL}/.well-known/jwks.json`));

  const frontendOriginMap = {
    react: env.ALLOWED_FRONTEND_ORIGINS[0] ?? 'http://localhost:5173',
    angular: env.ALLOWED_FRONTEND_ORIGINS[1] ?? 'http://localhost:4200',
  };

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);
  app.use(helmet({ contentSecurityPolicy: false, xFrameOptions: false }));
  app.use(createRateLimiter({ windowMs: 60_000, maxRequests: env.RATE_LIMIT_MAX_REQUESTS }));
  app.use(applyBaselineSecurityHeaders({ isProduction: env.NODE_ENV === 'production' }));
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
  app.use(fetchMetadataIsolation({ allowedCorsOrigins: env.ALLOWED_FRONTEND_ORIGINS }));
  app.use(cookieParser());
  app.use(express.json({ limit: '16kb' }));

  /**
   * Gateway Edge Middleware: validates auth cookie and injects tenant-specific
   * CSP frame-src & frame-ancestors headers via shared EnterpriseCspPolicyEngine.
   */
  async function injectGatewayTenantCsp(req: Request, res: Response) {
    const authCtx = await gatewayValidator.validateRequest(req.headers, req.cookies);
    const policy = authCtx.tenantId
      ? await tenantPolicyRepo.getByTenantId(authCtx.tenantId)
      : null;

    const csp = cspEngine.buildTenantCsp({
      nonce: 'gateway-edge-no-html-nonce',
      tenantPolicy: policy,
      enforcementMode: env.CSP_ENFORCEMENT_MODE,
      connectSrcOrigins: [env.GATEWAY_PUBLIC_URL, ...env.ALLOWED_FRONTEND_ORIGINS],
      isDevelopment: isDev,
      scriptSrcMode: 'self',
    });

    res.setHeader(csp.headerName, csp.headerValue);
    if (!policy || policy.allowedFrameAncestors.length === 0) {
      res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    }
    return { authCtx, policy, headerValue: csp.headerValue };
  }

  app.get('/healthz', (_req, res) => {
    res.json({ status: 'ok', service: 'gateway-server' });
  });

  app.get('/auth/login', (req, res) => {
    const parsed = oauthLoginQuerySchema.safeParse(req.query);
    if (!parsed.success) {
      res.status(400).json({ error: 'INVALID_LOGIN_REQUEST' });
      return;
    }

    const state = randomBytes(24).toString('base64url');
    const nonce = randomBytes(24).toString('base64url');
    const { codeVerifier, codeChallenge } = generatePkcePair();
    if (edgeTransactions.size >= 10_000) {
      const oldest = edgeTransactions.keys().next().value;
      if (oldest) edgeTransactions.delete(oldest);
    }
    edgeTransactions.set(state, {
      codeVerifier,
      nonce,
      app: parsed.data.app,
      returnTo: parsed.data.returnTo,
      expiresAt: Date.now() + 300_000,
    });

    const url = new URL(`${env.IDP_ISSUER_URL}/oauth2/authorize`);
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('client_id', env.OAUTH_CLIENT_ID);
    url.searchParams.set('redirect_uri', `${env.GATEWAY_PUBLIC_URL}/auth/callback`);
    url.searchParams.set('scope', 'openid profile email api:read');
    url.searchParams.set('state', state);
    url.searchParams.set('nonce', nonce);
    url.searchParams.set('code_challenge', codeChallenge);
    url.searchParams.set('code_challenge_method', 'S256');
    if (parsed.data.tenantHint) {
      url.searchParams.set('login_hint', parsed.data.tenantHint);
    }
    if (env.NODE_ENV !== 'production' && req.query['autoConsent'] === 'true') {
      url.searchParams.set('auto_consent', 'true');
    }

    res.redirect(302, url.toString());
  });

  app.get('/auth/callback', async (req, res) => {
    const parsed = oauthCallbackQuerySchema.safeParse(req.query);
    if (!parsed.success || !parsed.data.code) {
      res.status(400).json({ error: 'GATEWAY_OAUTH_CALLBACK_FAILED' });
      return;
    }
    const tx = edgeTransactions.get(parsed.data.state);
    edgeTransactions.delete(parsed.data.state);
    if (!tx || Date.now() >= tx.expiresAt) {
      res.status(400).json({ error: 'INVALID_OR_EXPIRED_STATE' });
      return;
    }

    const tokenRes = await fetch(`${env.IDP_ISSUER_URL}/oauth2/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      signal: AbortSignal.timeout(5000),
      body: JSON.stringify({
        grant_type: 'authorization_code',
        code: parsed.data.code,
        redirect_uri: `${env.GATEWAY_PUBLIC_URL}/auth/callback`,
        client_id: env.OAUTH_CLIENT_ID,
        client_secret: env.OAUTH_CLIENT_SECRET,
        code_verifier: tx.codeVerifier,
      }),
    });

    if (!tokenRes.ok) {
      res.status(502).json({ error: 'GATEWAY_TOKEN_EXCHANGE_FAILED' });
      return;
    }

    const tokenJson = (await tokenRes.json()) as { access_token: string; id_token?: string };
    if (!tokenJson.id_token) {
      res.status(502).json({ error: 'MISSING_ID_TOKEN' });
      return;
    }
    try {
      const { payload: idPayload } = await jwtVerify(tokenJson.id_token, jwks, {
        issuer: env.IDP_ISSUER_URL,
        audience: env.OAUTH_CLIENT_ID,
      });
      if (idPayload['nonce'] !== tx.nonce) {
        res.status(400).json({ error: 'OIDC_NONCE_MISMATCH' });
        return;
      }
    } catch {
      res.status(502).json({ error: 'ID_TOKEN_VERIFICATION_FAILED' });
      return;
    }

    // Gateway stores JWT directly in cookie (stateless edge cookie pattern)
    res.cookie(cookieName, tokenJson.access_token, {
      httpOnly: true,
      secure: env.COOKIE_SECURE,
      sameSite: 'lax',
      path: '/',
      maxAge: 900_000,
    });

    const redirectUrl = new URL(tx.returnTo, frontendOriginMap[tx.app]);
    res.redirect(302, redirectUrl.toString());
  });

  app.post('/auth/logout', (_req, res) => {
    res.clearCookie(cookieName, {
      httpOnly: true,
      secure: env.COOKIE_SECURE,
      sameSite: 'lax',
      path: '/',
    });
    res.setHeader('Clear-Site-Data', '"cookies", "storage", "cache"');
    res.json({ loggedOut: true });
  });

  app.get('/api/gateway/session', async (req, res) => {
    const { authCtx, policy, headerValue } = await injectGatewayTenantCsp(req, res);
    auditLogger.log({
      service: 'gateway-server',
      action: 'gateway_csp_injected',
      outcome: authCtx.authenticated ? 'allow' : 'deny',
      ...(authCtx.tenantId ? { tenantId: authCtx.tenantId } : {}),
    });

    res.json({
      architecture: 'API_GATEWAY',
      authenticated: authCtx.authenticated,
      authSource: authCtx.source,
      user: authCtx.user,
      policy,
      cspHeaderValue: headerValue,
      tradeOffs: {
        pros: [
          'Stateless edge validation via JWKS/JWT cookie without central Redis dependency',
          'Centralized policy enforcement across heterogeneous upstream apps',
        ],
        cons: [
          'Cannot inject per-request HTML script nonces cleanly without buffering/rewriting HTML bodies',
          'JWT in cookie cannot be immediately revoked without a token revocation list at edge',
          'Couples infrastructure/Ingress layer to application-level tenant policy & frontend CSP needs',
        ],
      },
    });
  });

  app.get('/api/gateway/proxy/dashboard', async (req, res) => {
    const { authCtx } = await injectGatewayTenantCsp(req, res);
    const jwtCookie = req.cookies?.[cookieName];
    if (!authCtx.authenticated || typeof jwtCookie !== 'string') {
      res.status(401).json({ error: 'GATEWAY_UNAUTHENTICATED' });
      return;
    }

    const upstreamRes = await fetch(`${env.DOWNSTREAM_API_URL}/api/v1/tenant-dashboard`, {
      signal: AbortSignal.timeout(5000),
      headers: {
        Authorization: `Bearer ${jwtCookie}`,
        'X-Tenant-Id': authCtx.tenantId ?? '',
      },
    });
    const data = await upstreamRes.json();
    res.status(upstreamRes.status).json({
      proxiedBy: 'gateway-server',
      upstream: data,
    });
  });

  return { app, env };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const { app, env } = createGatewayApp();
  app.listen(env.GATEWAY_PORT, () => {
    console.info(`[gateway-server] listening on ${env.GATEWAY_PUBLIC_URL}`);
  });
}
