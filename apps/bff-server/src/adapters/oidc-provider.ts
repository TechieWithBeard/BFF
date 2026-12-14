import { createRemoteJWKSet, jwtVerify } from 'jose';
import type {
  AuthorizationUrlParams,
  IOAuthProvider,
  OAuthTokens,
  UserClaims,
} from '@enterprise/core';

export interface OidcProviderConfig {
  readonly issuerUrl: string;
  readonly clientId: string;
  readonly clientSecret: string;
}

/**
 * Confidential-client OAuth 2.1 + OIDC implementation using PKCE (S256),
 * nonce verification, and JWKS signature validation.
 */
export class OidcOAuthProvider implements IOAuthProvider {
  private readonly config: OidcProviderConfig;
  private readonly jwks: ReturnType<typeof createRemoteJWKSet>;

  constructor(config: OidcProviderConfig) {
    this.config = config;
    this.jwks = createRemoteJWKSet(new URL(`${config.issuerUrl}/.well-known/jwks.json`));
  }

  buildAuthorizationUrl(params: AuthorizationUrlParams): string {
    const url = new URL(`${this.config.issuerUrl}/oauth2/authorize`);
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('client_id', this.config.clientId);
    url.searchParams.set('redirect_uri', params.redirectUri);
    url.searchParams.set('scope', 'openid profile email api:read');
    url.searchParams.set('state', params.state);
    url.searchParams.set('nonce', params.nonce);
    url.searchParams.set('code_challenge', params.codeChallenge);
    url.searchParams.set('code_challenge_method', 'S256');
    if (params.tenantHint) {
      url.searchParams.set('login_hint', params.tenantHint);
    }
    if (params.autoConsent) {
      url.searchParams.set('auto_consent', 'true');
    }
    return url.toString();
  }

  async exchangeAuthorizationCode(input: {
    code: string;
    codeVerifier: string;
    redirectUri: string;
    expectedNonce: string;
  }): Promise<{ user: UserClaims; tokens: OAuthTokens }> {
    const response = await fetch(`${this.config.issuerUrl}/oauth2/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      signal: AbortSignal.timeout(5000),
      body: JSON.stringify({
        grant_type: 'authorization_code',
        code: input.code,
        redirect_uri: input.redirectUri,
        client_id: this.config.clientId,
        client_secret: this.config.clientSecret,
        code_verifier: input.codeVerifier,
      }),
    });

    if (!response.ok) {
      const errText = await response.text();
      throw new Error(`OAuth token exchange failed (${response.status}): ${errText}`);
    }

    const tokenData = (await response.json()) as {
      access_token: string;
      id_token: string;
      refresh_token?: string;
      expires_in: number;
      scope: string;
    };

    const { payload: idPayload } = await jwtVerify(tokenData.id_token, this.jwks, {
      issuer: this.config.issuerUrl,
      audience: this.config.clientId,
    });

    if (idPayload['nonce'] !== input.expectedNonce) {
      throw new Error('OIDC ID token nonce mismatch');
    }

    const user: UserClaims = {
      sub: String(idPayload.sub),
      email: String(idPayload['email'] ?? ''),
      name: String(idPayload['name'] ?? ''),
      tenantId: String(idPayload['tenant_id'] ?? '') as UserClaims['tenantId'],
      roles: Array.isArray(idPayload['roles']) ? idPayload['roles'].map(String) : [],
    };

    const tokens: OAuthTokens = {
      accessToken: tokenData.access_token,
      ...(tokenData.refresh_token ? { refreshToken: tokenData.refresh_token } : {}),
      idToken: tokenData.id_token,
      tokenType: 'Bearer',
      expiresAt: Date.now() + tokenData.expires_in * 1000,
      scope: tokenData.scope,
    };

    return { user, tokens };
  }

  async refreshAccessToken(refreshToken: string): Promise<OAuthTokens> {
    const response = await fetch(`${this.config.issuerUrl}/oauth2/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      signal: AbortSignal.timeout(5000),
      body: JSON.stringify({
        grant_type: 'refresh_token',
        refresh_token: refreshToken,
        client_id: this.config.clientId,
        client_secret: this.config.clientSecret,
      }),
    });

    if (!response.ok) {
      throw new Error(`OAuth refresh failed (${response.status})`);
    }

    const tokenData = (await response.json()) as {
      access_token: string;
      id_token?: string;
      refresh_token?: string;
      expires_in: number;
      scope: string;
    };

    return {
      accessToken: tokenData.access_token,
      ...(tokenData.refresh_token ? { refreshToken: tokenData.refresh_token } : {}),
      ...(tokenData.id_token ? { idToken: tokenData.id_token } : {}),
      tokenType: 'Bearer',
      expiresAt: Date.now() + tokenData.expires_in * 1000,
      scope: tokenData.scope,
    };
  }

  async verifyAccessToken(accessToken: string): Promise<UserClaims> {
    const { payload } = await jwtVerify(accessToken, this.jwks, {
      issuer: this.config.issuerUrl,
      audience: 'enterprise-downstream-api',
    });

    return {
      sub: String(payload.sub),
      email: String(payload['email'] ?? ''),
      name: String(payload['name'] ?? ''),
      tenantId: String(payload['tenant_id'] ?? '') as UserClaims['tenantId'],
      roles: Array.isArray(payload['roles']) ? payload['roles'].map(String) : [],
    };
  }

  async revokeToken(token: string): Promise<void> {
    await fetch(`${this.config.issuerUrl}/oauth2/revoke`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      signal: AbortSignal.timeout(3000),
      body: JSON.stringify({ token }),
    }).catch(() => undefined);
  }
}
