import { randomBytes } from 'node:crypto';
import type {
  CspBuildContext,
  CspBuildResult,
  ICspPolicyEngine,
  IOriginValidator,
} from '../contracts/policy.js';

/**
 * Generates tenant-scoped Content-Security-Policy headers with per-request
 * cryptographic nonces so Client A's allowed iframe domains are never leaked
 * to Client B or unauthenticated sessions.
 */
export class EnterpriseCspPolicyEngine implements ICspPolicyEngine {
  private readonly originValidator: IOriginValidator;

  constructor(originValidator: IOriginValidator) {
    this.originValidator = originValidator;
  }

  generateNonce(): string {
    return randomBytes(16).toString('base64');
  }

  buildTenantCsp(context: CspBuildContext): CspBuildResult {
    const safeNonce = this.originValidator.assertSafeCspToken(context.nonce);

    const validatedFrameSrc = context.tenantPolicy
      ? context.tenantPolicy.allowedFrameSrcOrigins.map((origin) =>
          this.originValidator.canonicalizeOrigin(origin)
        )
      : [];

    const validatedFrameAncestors = context.tenantPolicy
      ? context.tenantPolicy.allowedFrameAncestors.map((origin) =>
          this.originValidator.canonicalizeOrigin(origin)
        )
      : [];

    const frameSrcDirective =
      validatedFrameSrc.length > 0 ? ["'self'", ...validatedFrameSrc] : ["'none'"];
    const frameAncestorsDirective =
      validatedFrameAncestors.length > 0
        ? ["'self'", ...validatedFrameAncestors]
        : ["'self'"];

    const connectSrc = [
      "'self'",
      ...(context.connectSrcOrigins ?? []).map((origin) =>
        this.originValidator.canonicalizeOrigin(origin)
      ),
    ];

    const scriptSrc =
      context.scriptSrcMode === 'self'
        ? ["'self'"]
        : ["'nonce-" + safeNonce + "'", "'strict-dynamic'", "'report-sample'"];
    const styleSrc =
      context.scriptSrcMode === 'self'
        ? ["'self'"]
        : ["'self'", "'nonce-" + safeNonce + "'"];

    const directives: Record<string, readonly string[]> = {
      'default-src': ["'self'"],
      'script-src': scriptSrc,
      'style-src': styleSrc,
      'img-src': ["'self'", 'data:'],
      'connect-src': connectSrc,
      'frame-src': frameSrcDirective,
      'frame-ancestors': frameAncestorsDirective,
      'object-src': ["'none'"],
      'base-uri': ["'none'"],
      'form-action': ["'self'"],
    };

    if (!context.isDevelopment) {
      directives['upgrade-insecure-requests'] = [];
    }

    if (context.reportEndpointUrl) {
      directives['report-to'] = ['bff-csp'];
    }

    return {
      headerName:
        context.enforcementMode === 'report-only'
          ? 'Content-Security-Policy-Report-Only'
          : 'Content-Security-Policy',
      headerValue: this.serializeDirectives(directives),
      nonce: safeNonce,
      directives,
      exposedFrameSrcOrigins: validatedFrameSrc,
      exposedFrameAncestors: validatedFrameAncestors,
    };
  }

  /**
   * Anti-pattern reference (Approach 1): merges all clients' allowed iframe domains
   * into one static CSP header, exposing Client A domains to Client B and vice-versa.
   */
  buildStaticLeakyCsp(
    context: Omit<CspBuildContext, 'tenantPolicy'> & {
      allTenantsMergedOrigins: readonly string[];
    }
  ): CspBuildResult {
    const validatedAll = context.allTenantsMergedOrigins.map((origin) =>
      this.originValidator.canonicalizeOrigin(origin)
    );
    const uniqueAll = Array.from(new Set(validatedAll));

    const directives: Record<string, readonly string[]> = {
      'default-src': ["'self'"],
      'script-src': ["'self'"],
      'frame-src': ["'self'", ...uniqueAll],
      'frame-ancestors': ["'self'"],
      'object-src': ["'none'"],
      'base-uri': ["'none'"],
    };

    return {
      headerName:
        context.enforcementMode === 'report-only'
          ? 'Content-Security-Policy-Report-Only'
          : 'Content-Security-Policy',
      headerValue: this.serializeDirectives(directives),
      nonce: context.nonce,
      directives,
      exposedFrameSrcOrigins: uniqueAll,
      exposedFrameAncestors: [],
    };
  }

  private serializeDirectives(directives: Readonly<Record<string, readonly string[]>>): string {
    return Object.entries(directives)
      .map(([name, values]) => (values.length === 0 ? name : `${name} ${values.join(' ')}`))
      .join('; ');
  }
}
