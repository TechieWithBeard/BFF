export interface UserProfile {
  readonly sub: string;
  readonly email: string;
  readonly name: string;
  readonly tenantId: string;
  readonly roles: readonly string[];
}

export interface TenantEmbedPolicyDto {
  readonly tenantId: string;
  readonly displayName: string;
  readonly description: string;
  readonly allowedFrameSrcOrigins: readonly string[];
  readonly allowedFrameAncestors: readonly string[];
  readonly iframeSandboxTokens: readonly string[];
}

export interface BffSessionResponse {
  readonly authenticated: boolean;
  readonly architecture: 'BFF';
  readonly tokenStorage?: string;
  readonly user: UserProfile | null;
  readonly policy: TenantEmbedPolicyDto | null;
  readonly csp: {
    readonly headerName: string;
    readonly headerValue: string;
    readonly nonce: string;
    readonly exposedFrameSrcOrigins: readonly string[];
  };
}

export interface GatewaySessionResponse {
  readonly architecture: 'API_GATEWAY';
  readonly authenticated: boolean;
  readonly authSource: string;
  readonly user: UserProfile | null;
  readonly policy: TenantEmbedPolicyDto | null;
  readonly cspHeaderValue: string;
  readonly tradeOffs: {
    readonly pros: readonly string[];
    readonly cons: readonly string[];
  };
}

export interface CspComparisonResponse {
  readonly tenantId: string | null;
  readonly approaches: {
    readonly staticAllDomains: {
      readonly name: string;
      readonly leaksCrossTenantDomains: boolean;
      readonly headerValue: string;
      readonly exposedOrigins: readonly string[];
      readonly verdict: string;
    };
    readonly gatewayDynamic: {
      readonly name: string;
      readonly leaksCrossTenantDomains: boolean;
      readonly notes: string;
    };
    readonly bffDynamic: {
      readonly name: string;
      readonly leaksCrossTenantDomains: boolean;
      readonly headerValue: string;
      readonly perRequestNonce: string;
      readonly exposedOrigins: readonly string[];
      readonly verdict: string;
    };
  };
}

/**
 * Abstraction for BFF & Gateway HTTP communication.
 * Uses credentials: 'include' exclusively; never reads/stores tokens in Web Storage.
 */
export interface IEnterpriseAuthClient {
  getBffSession(): Promise<BffSessionResponse>;
  getGatewaySession(): Promise<GatewaySessionResponse>;
  getCspComparison(): Promise<CspComparisonResponse>;
  getDashboardData(): Promise<unknown>;
  validateEmbedUrl(targetUrl: string): Promise<{ allowed: boolean; reason: string; enforcedCspHeader: string }>;
  logoutBff(): Promise<void>;
  logoutGateway(): Promise<void>;
  getBffLoginUrl(tenantHint?: 'client-a' | 'client-b'): string;
  getGatewayLoginUrl(tenantHint?: 'client-a' | 'client-b'): string;
}

/**
 * Browser-side origin guard using the modern Origin API with URL fallback.
 */
export function isOriginInAllowlist(candidateUrl: string, allowlist: readonly string[]): boolean {
  try {
    const parsedCandidate = new URL(candidateUrl);
    if (parsedCandidate.origin === 'null') return false;
    if ('Origin' in globalThis) {
      const OriginCtor = (globalThis as unknown as { Origin: { from(v: string): { isSameOrigin(o: unknown): boolean } } }).Origin;
      const targetOrigin = OriginCtor.from(parsedCandidate.origin);
      return allowlist.some((allowed) => targetOrigin.isSameOrigin(OriginCtor.from(allowed)));
    }
    return allowlist.some((allowed) => new URL(allowed).origin === parsedCandidate.origin);
  } catch {
    return false;
  }
}

export class FetchEnterpriseAuthClient implements IEnterpriseAuthClient {
  private readonly bffBaseUrl: string;
  private readonly gatewayBaseUrl: string;

  constructor(
    bffBaseUrl = import.meta.env['VITE_BFF_URL'] ?? 'http://localhost:4002',
    gatewayBaseUrl = import.meta.env['VITE_GATEWAY_URL'] ?? 'http://localhost:4003'
  ) {
    this.bffBaseUrl = bffBaseUrl;
    this.gatewayBaseUrl = gatewayBaseUrl;
  }

  getBffLoginUrl(tenantHint?: 'client-a' | 'client-b'): string {
    const url = new URL(`${this.bffBaseUrl}/auth/login`);
    url.searchParams.set('app', 'react');
    if (tenantHint) url.searchParams.set('tenantHint', tenantHint);
    return url.toString();
  }

  getGatewayLoginUrl(tenantHint?: 'client-a' | 'client-b'): string {
    const url = new URL(`${this.gatewayBaseUrl}/auth/login`);
    url.searchParams.set('app', 'react');
    if (tenantHint) url.searchParams.set('tenantHint', tenantHint);
    return url.toString();
  }

  async getBffSession(): Promise<BffSessionResponse> {
    const res = await fetch(`${this.bffBaseUrl}/api/bff/session`, { credentials: 'include' });
    return (await res.json()) as BffSessionResponse;
  }

  async getGatewaySession(): Promise<GatewaySessionResponse> {
    const res = await fetch(`${this.gatewayBaseUrl}/api/gateway/session`, {
      credentials: 'include',
    });
    return (await res.json()) as GatewaySessionResponse;
  }

  async getCspComparison(): Promise<CspComparisonResponse> {
    const res = await fetch(`${this.bffBaseUrl}/api/bff/csp-comparison`, {
      credentials: 'include',
    });
    return (await res.json()) as CspComparisonResponse;
  }

  async getDashboardData(): Promise<unknown> {
    const res = await fetch(`${this.bffBaseUrl}/api/bff/dashboard`, {
      credentials: 'include',
    });
    return await res.json();
  }

  async validateEmbedUrl(targetUrl: string) {
    const res = await fetch(`${this.bffBaseUrl}/api/bff/validate-embed`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ targetUrl }),
    });
    return (await res.json()) as { allowed: boolean; reason: string; enforcedCspHeader: string };
  }

  async logoutBff(): Promise<void> {
    await fetch(`${this.bffBaseUrl}/auth/logout`, { method: 'POST', credentials: 'include' });
  }

  async logoutGateway(): Promise<void> {
    await fetch(`${this.gatewayBaseUrl}/auth/logout`, { method: 'POST', credentials: 'include' });
  }
}
