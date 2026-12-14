export type FrontendAppType = 'react' | 'angular';

export type TenantId = 'client-a' | 'client-b' | (string & {});

/**
 * OAuth 2.1 token set held exclusively on the server (BFF token vault).
 * Browser clients must never receive raw access or refresh tokens.
 */
export interface OAuthTokens {
  readonly accessToken: string;
  readonly refreshToken?: string;
  readonly idToken?: string;
  readonly tokenType: 'Bearer';
  readonly expiresAt: number;
  readonly scope: string;
}

/**
 * Authenticated principal claims extracted from verified ID/Access tokens.
 */
export interface UserClaims {
  readonly sub: string;
  readonly email: string;
  readonly name: string;
  readonly tenantId: TenantId;
  readonly roles: readonly string[];
}

/**
 * Server-side BFF session persisted via ISessionStore.
 */
export interface AuthSession {
  readonly sessionId: string;
  readonly user: UserClaims;
  readonly tokens: OAuthTokens;
  readonly frontendApp: FrontendAppType;
  readonly createdAt: number;
  readonly expiresAt: number;
  readonly lastRotatedAt: number;
}

/**
 * Ephemeral OAuth PKCE + state + nonce transaction bound to an authorization request.
 */
export interface OAuthTransaction {
  readonly state: string;
  readonly nonce: string;
  readonly codeVerifier: string;
  readonly frontendApp: FrontendAppType;
  readonly returnTo: string;
  readonly createdAt: number;
  readonly expiresAt: number;
}

export interface AuthorizationUrlParams {
  readonly state: string;
  readonly nonce: string;
  readonly codeChallenge: string;
  readonly redirectUri: string;
  readonly tenantHint?: string;
  readonly autoConsent?: boolean;
}

/**
 * Abstraction for OAuth 2.1 / OIDC identity providers (Okta, Entra ID, Keycloak, etc.).
 */
export interface IOAuthProvider {
  buildAuthorizationUrl(params: AuthorizationUrlParams): string;
  exchangeAuthorizationCode(input: {
    code: string;
    codeVerifier: string;
    redirectUri: string;
    expectedNonce: string;
  }): Promise<{ user: UserClaims; tokens: OAuthTokens }>;
  refreshAccessToken(refreshToken: string): Promise<OAuthTokens>;
  verifyAccessToken(accessToken: string): Promise<UserClaims>;
  revokeToken(token: string): Promise<void>;
}

/**
 * Symmetric authenticated encryption abstraction for vaulting tokens at rest.
 */
export interface ITokenCipher {
  encrypt(plaintext: string): string;
  decrypt(ciphertext: string): string;
}

/**
 * Pluggable server-side session store (In-Memory for dev, Redis/Valkey in Kubernetes).
 */
export interface ISessionStore {
  createSession(input: Omit<AuthSession, 'sessionId' | 'createdAt' | 'lastRotatedAt'>): Promise<AuthSession>;
  getSession(sessionId: string): Promise<AuthSession | null>;
  updateTokens(sessionId: string, tokens: OAuthTokens): Promise<AuthSession | null>;
  rotateSession(sessionId: string): Promise<AuthSession | null>;
  deleteSession(sessionId: string): Promise<void>;
  saveTransaction(tx: OAuthTransaction): Promise<void>;
  consumeTransaction(state: string): Promise<OAuthTransaction | null>;
}
