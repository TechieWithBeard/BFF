import type { TenantId } from './auth.js';

export type CspEnforcementMode = 'enforce' | 'report-only';

/**
 * Per-tenant iframe embedding and CSP policy configuration.
 */
export interface TenantEmbedPolicy {
  readonly tenantId: TenantId;
  readonly displayName: string;
  readonly description: string;
  /** Origins this tenant is permitted to embed inside <iframe> elements (frame-src). */
  readonly allowedFrameSrcOrigins: readonly string[];
  /** Parent origins permitted to embed this app in an <iframe> (frame-ancestors). */
  readonly allowedFrameAncestors: readonly string[];
  /** Strict postMessage target/receiver allowlist for iframe bridge. */
  readonly allowedPostMessageOrigins: readonly string[];
  /** Least-privilege HTML iframe sandbox tokens required by this tenant's widgets. */
  readonly iframeSandboxTokens: readonly string[];
  readonly updatedAt: string;
}

export interface CspBuildContext {
  readonly nonce: string;
  readonly tenantPolicy: TenantEmbedPolicy | null;
  readonly enforcementMode: CspEnforcementMode;
  readonly reportEndpointUrl?: string;
  readonly connectSrcOrigins?: readonly string[];
  readonly isDevelopment?: boolean;
  /** 'nonce' for BFF-rendered HTML/APIs; 'self' for Gateway edge header injection. */
  readonly scriptSrcMode?: 'nonce' | 'self';
}

export interface CspBuildResult {
  readonly headerName: 'Content-Security-Policy' | 'Content-Security-Policy-Report-Only';
  readonly headerValue: string;
  readonly nonce: string;
  readonly directives: Readonly<Record<string, readonly string[]>>;
  readonly exposedFrameSrcOrigins: readonly string[];
  readonly exposedFrameAncestors: readonly string[];
}

/**
 * Repository abstraction for loading tenant-specific CSP/iframe policies
 * (PostgreSQL, DynamoDB, ConfigMap/OPA, or Policy Service).
 */
export interface ITenantPolicyRepository {
  getByTenantId(tenantId: TenantId): Promise<TenantEmbedPolicy | null>;
  listPolicies(): Promise<readonly TenantEmbedPolicy[]>;
  /**
   * Used exclusively to demonstrate Approach 1 (Static All-Domains anti-pattern)
   * where all tenants' allowed origins leak into every tenant's CSP header.
   */
  getAllMergedFrameSrcOrigins(): Promise<readonly string[]>;
}

/**
 * Origin and CSP source validator preventing open-redirect, opaque-origin,
 * scheme-downgrade, and CSP directive-injection attacks.
 */
export interface IOriginValidator {
  canonicalizeOrigin(rawUrl: string): string;
  isValidOrigin(rawUrl: string): boolean;
  isUrlAllowedForOriginList(targetUrl: string, allowedOrigins: readonly string[]): boolean;
  assertSafeCspToken(token: string): string;
}

/**
 * Builds deterministic, tenant-isolated Content-Security-Policy headers.
 */
export interface ICspPolicyEngine {
  generateNonce(): string;
  buildTenantCsp(context: CspBuildContext): CspBuildResult;
  buildStaticLeakyCsp(context: Omit<CspBuildContext, 'tenantPolicy'> & { allTenantsMergedOrigins: readonly string[] }): CspBuildResult;
}

export interface AuditEvent {
  readonly timestamp: string;
  readonly service: string;
  readonly action: string;
  readonly outcome: 'allow' | 'deny' | 'error';
  readonly tenantId?: string;
  readonly subject?: string;
  readonly metadata?: Readonly<Record<string, unknown>>;
}

export interface ISecurityAuditLogger {
  log(event: Omit<AuditEvent, 'timestamp'>): void;
}
