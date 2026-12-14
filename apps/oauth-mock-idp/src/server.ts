import { randomBytes } from 'node:crypto';
import express from 'express';
import helmet from 'helmet';
import { exportJWK, generateKeyPair, SignJWT, type JWK } from 'jose';
import { z } from 'zod';
import {
  computeS256Challenge,
  envConfigSchema,
  RedactingAuditLogger,
  timingSafeEqualString,
  type TenantId,
} from '@enterprise/core';

interface DemoUser {
  readonly sub: string;
  readonly email: string;
  readonly name: string;
  readonly tenantId: TenantId;
  readonly roles: readonly string[];
}

const DEMO_USERS: Record<'client-a' | 'client-b', DemoUser> = {
  'client-a': {
    sub: 'usr_acme_alice_01',
    email: 'alice.chen@acme-fintech.example',
    name: 'Alice Chen (Acme FinTech)',
    tenantId: 'client-a',
    roles: ['portfolio-manager', 'iframe-admin'],
  },
  'client-b': {
    sub: 'usr_globex_bob_02',
    email: 'bob.patel@globex-health.example',
    name: 'Bob Patel (Globex Health)',
    tenantId: 'client-b',
    roles: ['clinical-director', 'iframe-admin'],
  },
};

interface AuthCodeRecord {
  readonly code: string;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly codeChallenge: string;
  readonly nonce: string;
  readonly user: DemoUser;
  readonly expiresAt: number;
}

interface RefreshTokenRecord {
  readonly token: string;
  readonly clientId: string;
  readonly user: DemoUser;
  readonly expiresAt: number;
}

const authorizeQuerySchema = z.object({
  response_type: z.literal('code'),
  client_id: z.string().min(3),
  redirect_uri: z.url(),
  scope: z.string().default('openid profile email'),
  state: z.string().min(16),
  nonce: z.string().min(16),
  code_challenge: z.string().min(32),
  code_challenge_method: z.literal('S256'),
  login_hint: z.enum(['client-a', 'client-b']).optional(),
  auto_consent: z.enum(['true', 'false']).optional(),
});

const tokenBodySchema = z.discriminatedUnion('grant_type', [
  z.object({
    grant_type: z.literal('authorization_code'),
    code: z.string().min(8),
    redirect_uri: z.url(),
    client_id: z.string().min(3),
    client_secret: z.string().min(16),
    code_verifier: z.string().min(32),
  }),
  z.object({
    grant_type: z.literal('refresh_token'),
    refresh_token: z.string().min(16),
    client_id: z.string().min(3),
    client_secret: z.string().min(16),
  }),
]);

export async function createIdpApp() {
  const env = envConfigSchema.parse(process.env);
  const logger = new RedactingAuditLogger();

  const { publicKey, privateKey } = await generateKeyPair('ES256');
  const publicJwk: JWK = await exportJWK(publicKey);
  const kid = randomBytes(8).toString('hex');
  publicJwk.kid = kid;
  publicJwk.alg = 'ES256';
  publicJwk.use = 'sig';

  const registeredRedirectUris = new Set([
    `${env.BFF_PUBLIC_URL}/auth/callback`,
    `${env.GATEWAY_PUBLIC_URL}/auth/callback`,
  ]);

  const authCodes = new Map<string, AuthCodeRecord>();
  const refreshTokens = new Map<string, RefreshTokenRecord>();
  const idpSweep = setInterval(() => {
    const now = Date.now();
    for (const [k, v] of authCodes) if (now >= v.expiresAt) authCodes.delete(k);
    for (const [k, v] of refreshTokens) if (now >= v.expiresAt) refreshTokens.delete(k);
  }, 60_000);
  idpSweep.unref();

  const app = express();
  app.disable('x-powered-by');
  app.use(helmet({ contentSecurityPolicy: false }));
  app.use(express.urlencoded({ extended: false, limit: '16kb' }));
  app.use(express.json({ limit: '16kb' }));

  app.get('/healthz', (_req, res) => {
    res.json({ status: 'ok', service: 'oauth-mock-idp' });
  });

  app.get('/.well-known/openid-configuration', (_req, res) => {
    res.json({
      issuer: env.IDP_ISSUER_URL,
      authorization_endpoint: `${env.IDP_ISSUER_URL}/oauth2/authorize`,
      token_endpoint: `${env.IDP_ISSUER_URL}/oauth2/token`,
      revocation_endpoint: `${env.IDP_ISSUER_URL}/oauth2/revoke`,
      jwks_uri: `${env.IDP_ISSUER_URL}/.well-known/jwks.json`,
      response_types_supported: ['code'],
      code_challenge_methods_supported: ['S256'],
      id_token_signing_alg_values_supported: ['ES256'],
    });
  });

  app.get('/.well-known/jwks.json', (_req, res) => {
    res.json({ keys: [publicJwk] });
  });

  app.get('/oauth2/authorize', (req, res) => {
    const parsed = authorizeQuerySchema.safeParse(req.query);
    if (!parsed.success) {
      res.status(400).json({ error: 'invalid_request', details: parsed.error.flatten() });
      return;
    }

    const q = parsed.data;
    if (q.client_id !== env.OAUTH_CLIENT_ID || !registeredRedirectUris.has(q.redirect_uri)) {
      logger.log({
        service: 'oauth-mock-idp',
        action: 'authorize_rejected',
        outcome: 'deny',
        metadata: { clientId: q.client_id, redirectUri: q.redirect_uri },
      });
      res.status(400).json({ error: 'unauthorized_client_or_redirect_uri' });
      return;
    }

    // If login_hint + auto_consent=true is explicitly passed for non-prod automated verification
    if (env.NODE_ENV !== 'production' && q.login_hint && q.auto_consent === 'true') {
      const user = DEMO_USERS[q.login_hint];
      const code = randomBytes(24).toString('base64url');
      authCodes.set(code, {
        code,
        clientId: q.client_id,
        redirectUri: q.redirect_uri,
        codeChallenge: q.code_challenge,
        nonce: q.nonce,
        user,
        expiresAt: Date.now() + 120_000,
      });

      const redirect = new URL(q.redirect_uri);
      redirect.searchParams.set('code', code);
      redirect.searchParams.set('state', q.state);
      res.redirect(302, redirect.toString());
      return;
    }

    // Render interactive IdP account chooser with strict CSP & hidden inputs
    const escapeHtml = (val: string) =>
      val
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');

    const redirectOrigin = new URL(q.redirect_uri).origin;
    res.setHeader(
      'Content-Security-Policy',
      `default-src 'none'; style-src 'unsafe-inline'; form-action 'self' ${redirectOrigin}; frame-ancestors 'none'; base-uri 'none'`
    );
    res.type('html').send(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Enterprise OAuth 2.1 IdP — Sign In</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #f8fafc; display: grid; place-items: center; min-height: 100vh; margin: 0; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 2rem; max-width: 440px; width: 90%; box-shadow: 0 20px 50px rgba(0,0,0,.4); }
    h1 { margin: 0 0 .5rem; font-size: 1.25rem; }
    p { color: #94a3b8; font-size: .9rem; line-height: 1.5; }
    .btn { width: 100%; padding: .9rem 1rem; margin-top: .75rem; border-radius: 10px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-weight: 600; cursor: pointer; text-align: left; }
    .btn:hover { border-color: #38bdf8; background: #0c4a6e; }
    .meta { display: block; font-size: .78rem; color: #38bdf8; margin-top: .25rem; font-weight: 400; }
  </style>
</head>
<body>
  <main class="card">
    <h1>Enterprise OAuth 2.1 Identity Provider</h1>
    <p>PKCE S256 &amp; OIDC Nonce verified. Select a tenant persona to authenticate and issue a tenant-scoped session:</p>
    <form method="POST" action="/oauth2/authorize/consent">
      <input type="hidden" name="client_id" value="${escapeHtml(q.client_id)}" />
      <input type="hidden" name="redirect_uri" value="${escapeHtml(q.redirect_uri)}" />
      <input type="hidden" name="state" value="${escapeHtml(q.state)}" />
      <input type="hidden" name="nonce" value="${escapeHtml(q.nonce)}" />
      <input type="hidden" name="code_challenge" value="${escapeHtml(q.code_challenge)}" />
      <button class="btn" type="submit" name="tenant" value="client-a">
        Alice Chen — Acme FinTech (Client A)
        <span class="meta">tenant_id: client-a | Allowed iframe: charts.acme-fintech.example, :4004</span>
      </button>
      <button class="btn" type="submit" name="tenant" value="client-b">
        Bob Patel — Globex Health (Client B)
        <span class="meta">tenant_id: client-b | Allowed iframe: ehr-viewer.globex-health.example, :4005</span>
      </button>
    </form>
  </main>
</body>
</html>`);
  });

  app.post('/oauth2/authorize/consent', (req, res) => {
    const consentSchema = z.object({
      client_id: z.string().min(3),
      redirect_uri: z.url(),
      state: z.string().min(16),
      nonce: z.string().min(16),
      code_challenge: z.string().min(32),
      tenant: z.enum(['client-a', 'client-b']),
    });
    const parsed = consentSchema.safeParse(req.body);
    if (!parsed.success || !registeredRedirectUris.has(parsed.data.redirect_uri)) {
      res.status(400).json({ error: 'invalid_consent_request' });
      return;
    }

    const d = parsed.data;
    const code = randomBytes(24).toString('base64url');
    authCodes.set(code, {
      code,
      clientId: d.client_id,
      redirectUri: d.redirect_uri,
      codeChallenge: d.code_challenge,
      nonce: d.nonce,
      user: DEMO_USERS[d.tenant],
      expiresAt: Date.now() + 120_000,
    });

    const redirect = new URL(d.redirect_uri);
    redirect.searchParams.set('code', code);
    redirect.searchParams.set('state', d.state);
    res.redirect(302, redirect.toString());
  });

  app.post('/oauth2/token', async (req, res) => {
    const parsed = tokenBodySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'invalid_request', details: parsed.error.flatten() });
      return;
    }

    const body = parsed.data;
    if (
      body.client_id !== env.OAUTH_CLIENT_ID ||
      !timingSafeEqualString(body.client_secret, env.OAUTH_CLIENT_SECRET)
    ) {
      logger.log({
        service: 'oauth-mock-idp',
        action: 'client_auth_failed',
        outcome: 'deny',
        metadata: { clientId: body.client_id },
      });
      res.status(401).json({ error: 'invalid_client' });
      return;
    }

    let user: DemoUser;
    let nonce: string | undefined;

    if (body.grant_type === 'authorization_code') {
      const record = authCodes.get(body.code);
      authCodes.delete(body.code);
      if (
        !record ||
        Date.now() > record.expiresAt ||
        record.clientId !== body.client_id ||
        record.redirectUri !== body.redirect_uri
      ) {
        res.status(400).json({ error: 'invalid_grant' });
        return;
      }
      const computedChallenge = computeS256Challenge(body.code_verifier);
      if (!timingSafeEqualString(computedChallenge, record.codeChallenge)) {
        logger.log({
          service: 'oauth-mock-idp',
          action: 'pkce_verification_failed',
          outcome: 'deny',
          tenantId: record.user.tenantId,
        });
        res.status(400).json({ error: 'invalid_grant', error_description: 'PKCE mismatch' });
        return;
      }
      user = record.user;
      nonce = record.nonce;
    } else {
      const rt = refreshTokens.get(body.refresh_token);
      refreshTokens.delete(body.refresh_token);
      if (!rt || Date.now() > rt.expiresAt || rt.clientId !== body.client_id) {
        res.status(400).json({ error: 'invalid_grant' });
        return;
      }
      user = rt.user;
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const expiresIn = 900;

    const accessToken = await new SignJWT({
      tenant_id: user.tenantId,
      email: user.email,
      name: user.name,
      roles: user.roles,
      scope: 'openid profile email api:read',
    })
      .setProtectedHeader({ alg: 'ES256', kid })
      .setIssuer(env.IDP_ISSUER_URL)
      .setAudience('enterprise-downstream-api')
      .setSubject(user.sub)
      .setIssuedAt(nowSec)
      .setExpirationTime(nowSec + expiresIn)
      .sign(privateKey);

    const idToken = await new SignJWT({
      tenant_id: user.tenantId,
      email: user.email,
      name: user.name,
      roles: user.roles,
      ...(nonce ? { nonce } : {}),
    })
      .setProtectedHeader({ alg: 'ES256', kid })
      .setIssuer(env.IDP_ISSUER_URL)
      .setAudience(env.OAUTH_CLIENT_ID)
      .setSubject(user.sub)
      .setIssuedAt(nowSec)
      .setExpirationTime(nowSec + expiresIn)
      .sign(privateKey);

    const newRefreshToken = randomBytes(32).toString('base64url');
    refreshTokens.set(newRefreshToken, {
      token: newRefreshToken,
      clientId: body.client_id,
      user,
      expiresAt: Date.now() + 86_400_000,
    });

    logger.log({
      service: 'oauth-mock-idp',
      action: 'token_issued',
      outcome: 'allow',
      tenantId: user.tenantId,
      subject: user.sub,
    });

    res.json({
      token_type: 'Bearer',
      access_token: accessToken,
      id_token: idToken,
      refresh_token: newRefreshToken,
      expires_in: expiresIn,
      scope: 'openid profile email api:read',
    });
  });

  app.post('/oauth2/revoke', (req, res) => {
    const token = typeof req.body?.token === 'string' ? req.body.token : '';
    if (token) {
      refreshTokens.delete(token);
    }
    res.status(200).json({ revoked: true });
  });

  return { app, env };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const { app, env } = await createIdpApp();
  app.listen(env.IDP_PORT, () => {
    console.info(`[oauth-mock-idp] listening on ${env.IDP_ISSUER_URL}`);
  });
}
