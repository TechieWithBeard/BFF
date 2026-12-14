import type { TenantId, UserClaims } from './auth.js';

export interface GatewayAuthContext {
  readonly authenticated: boolean;
  readonly source: 'bff-session-cookie' | 'gateway-jwt-cookie' | 'anonymous';
  readonly user: UserClaims | null;
  readonly tenantId: TenantId | null;
}

/**
 * Edge/Gateway authenticator abstraction. Validates authentication cookies or
 * signed JWTs at the ingress/gateway layer before resolving tenant CSP policies.
 */
export interface IGatewayAuthValidator {
  validateRequest(headers: Readonly<Record<string, string | string[] | undefined>>): Promise<GatewayAuthContext>;
}

export interface UpstreamRequestOptions {
  readonly method: 'GET' | 'POST' | 'PUT' | 'DELETE';
  readonly path: string;
  readonly accessToken: string;
  readonly tenantId: TenantId;
  readonly correlationId: string;
  readonly body?: unknown;
}

export interface UpstreamResponse<T = unknown> {
  readonly status: number;
  readonly data: T;
}

/**
 * BFF-to-Downstream API client abstraction. Ensures downstream services only
 * receive verified server-side Bearer tokens and explicit tenant context.
 */
export interface IUpstreamApiClient {
  request<T = unknown>(options: UpstreamRequestOptions): Promise<UpstreamResponse<T>>;
}
