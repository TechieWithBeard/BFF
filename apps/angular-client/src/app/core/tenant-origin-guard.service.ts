import { Injectable, inject } from '@angular/core';
import { DomSanitizer, type SafeResourceUrl } from '@angular/platform-browser';

/**
 * Validates candidate iframe URLs against the authenticated tenant's allowlist
 * before wrapping with Angular's SafeResourceUrl.
 */
@Injectable({ providedIn: 'root' })
export class TenantOriginGuardService {
  private readonly sanitizer = inject(DomSanitizer);

  isAllowed(candidateUrl: string, allowlist: readonly string[]): boolean {
    try {
      const parsed = new URL(candidateUrl);
      if (parsed.origin === 'null') return false;
      if ('Origin' in globalThis) {
        const OriginCtor = (globalThis as unknown as {
          Origin: { from(v: string): { isSameOrigin(o: unknown): boolean } };
        }).Origin;
        const candidateOrigin = OriginCtor.from(parsed.origin);
        return allowlist.some((allowed) => candidateOrigin.isSameOrigin(OriginCtor.from(allowed)));
      }
      return allowlist.some((allowed) => new URL(allowed).origin === parsed.origin);
    } catch {
      return false;
    }
  }

  toTrustedIframeUrl(candidateUrl: string, allowlist: readonly string[]): SafeResourceUrl | null {
    if (!this.isAllowed(candidateUrl, allowlist)) {
      return null;
    }
    return this.sanitizer.bypassSecurityTrustResourceUrl(candidateUrl);
  }
}
