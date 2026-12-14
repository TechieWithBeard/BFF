import { HttpClient } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { firstValueFrom } from 'rxjs';

export interface BffSessionDto {
  readonly authenticated: boolean;
  readonly architecture: 'BFF';
  readonly tokenStorage?: string;
  readonly user: {
    readonly sub: string;
    readonly email: string;
    readonly name: string;
    readonly tenantId: string;
  } | null;
  readonly policy: {
    readonly tenantId: string;
    readonly displayName: string;
    readonly allowedFrameSrcOrigins: readonly string[];
    readonly iframeSandboxTokens: readonly string[];
  } | null;
  readonly csp: {
    readonly headerValue: string;
    readonly nonce: string;
  };
}

export interface GatewaySessionDto {
  readonly architecture: 'API_GATEWAY';
  readonly authenticated: boolean;
  readonly authSource: string;
  readonly user: { readonly tenantId: string } | null;
  readonly cspHeaderValue: string;
}

/**
 * Abstracted Angular BFF & Gateway client service.
 */
@Injectable({ providedIn: 'root' })
export class EnterpriseBffService {
  private readonly http = inject(HttpClient);
  readonly bffBaseUrl = 'http://localhost:4002';
  readonly gatewayBaseUrl = 'http://localhost:4003';

  getBffLoginUrl(tenantHint: 'client-a' | 'client-b'): string {
    return `${this.bffBaseUrl}/auth/login?app=angular&tenantHint=${tenantHint}`;
  }

  getGatewayLoginUrl(tenantHint: 'client-a' | 'client-b'): string {
    return `${this.gatewayBaseUrl}/auth/login?app=angular&tenantHint=${tenantHint}`;
  }

  getBffSession(): Promise<BffSessionDto> {
    return firstValueFrom(this.http.get<BffSessionDto>(`${this.bffBaseUrl}/api/bff/session`));
  }

  getGatewaySession(): Promise<GatewaySessionDto> {
    return firstValueFrom(
      this.http.get<GatewaySessionDto>(`${this.gatewayBaseUrl}/api/gateway/session`)
    );
  }

  getCspComparison(): Promise<unknown> {
    return firstValueFrom(this.http.get(`${this.bffBaseUrl}/api/bff/csp-comparison`));
  }

  validateEmbed(targetUrl: string): Promise<{ allowed: boolean; reason: string }> {
    return firstValueFrom(
      this.http.post<{ allowed: boolean; reason: string }>(
        `${this.bffBaseUrl}/api/bff/validate-embed`,
        { targetUrl }
      )
    );
  }

  logoutBff(): Promise<unknown> {
    return firstValueFrom(this.http.post(`${this.bffBaseUrl}/auth/logout`, {}));
  }

  logoutGateway(): Promise<unknown> {
    return firstValueFrom(this.http.post(`${this.gatewayBaseUrl}/auth/logout`, {}));
  }
}
