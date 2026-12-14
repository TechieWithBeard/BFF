import { JsonPipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, inject, OnInit, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import type { SafeResourceUrl } from '@angular/platform-browser';
import {
  EnterpriseBffService,
  type BffSessionDto,
  type GatewaySessionDto,
} from './core/enterprise-bff.service';
import { TenantOriginGuardService } from './core/tenant-origin-guard.service';

@Component({
  selector: 'app-root',
  standalone: true,
  imports: [FormsModule, JsonPipe],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <main style="font-family: system-ui, sans-serif; max-width: 1120px; margin: 2rem auto; padding: 0 1rem; color: #0f172a;">
      <header style="display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #cbd5e1; padding-bottom: 1rem;">
        <div>
          <h1 style="margin: 0;">Enterprise BFF vs Gateway — Angular 22</h1>
          <p style="margin: 0.25rem 0 0; color: #475569;">
            Standalone Signals + HttpOnly Cookie Interceptor + Tenant Origin Guard
          </p>
        </div>
        <button type="button" (click)="refresh()" style="padding: 0.5rem 0.9rem; cursor: pointer;">
          Refresh State
        </button>
      </header>

      <section style="display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; margin-top: 1.25rem;">
        <article style="border: 1px solid #cbd5e1; border-radius: 10px; padding: 1rem;">
          <h2>1. BFF OAuth 2.1 Session (Port 4002)</h2>
          <div style="display: flex; gap: 0.75rem; flex-wrap: wrap; margin-bottom: 0.75rem;">
            <a [href]="bff.getBffLoginUrl('client-a')">Login Client A (Acme)</a>
            <a [href]="bff.getBffLoginUrl('client-b')">Login Client B (Globex)</a>
            @if (bffSession()?.authenticated) {
              <button type="button" (click)="logoutBff()">Logout BFF</button>
            }
          </div>
          <pre style="background: #f8fafc; padding: 0.75rem; border-radius: 8px; overflow-x: auto; font-size: 12px;">{{ bffSession() | json }}</pre>
        </article>

        <article style="border: 1px solid #cbd5e1; border-radius: 10px; padding: 1rem;">
          <h2>2. API Gateway Edge Session (Port 4003)</h2>
          <div style="display: flex; gap: 0.75rem; flex-wrap: wrap; margin-bottom: 0.75rem;">
            <a [href]="bff.getGatewayLoginUrl('client-a')">Gateway Login Client A</a>
            <a [href]="bff.getGatewayLoginUrl('client-b')">Gateway Login Client B</a>
            @if (gatewaySession()?.authenticated) {
              <button type="button" (click)="logoutGateway()">Logout Gateway</button>
            }
          </div>
          <pre style="background: #f8fafc; padding: 0.75rem; border-radius: 8px; overflow-x: auto; font-size: 12px;">{{ gatewaySession() | json }}</pre>
        </article>
      </section>

      <section style="border: 1px solid #cbd5e1; border-radius: 10px; padding: 1rem; margin-top: 1.25rem;">
        <h2>3. Tenant-Isolated Iframe Embed Sandbox</h2>
        <div style="display: flex; gap: 0.5rem; flex-wrap: wrap; margin-bottom: 0.75rem;">
          <input [(ngModel)]="embedUrl" aria-label="Iframe URL" style="flex: 1; min-width: 280px; padding: 0.5rem;" />
          <button type="button" (click)="embedUrl = 'http://localhost:4004/widget'">Client A (:4004)</button>
          <button type="button" (click)="embedUrl = 'http://localhost:4005/widget'">Client B (:4005)</button>
          <button type="button" (click)="validateAndEmbed()">Validate &amp; Embed</button>
        </div>
        <p><strong>Verdict:</strong> {{ embedVerdict() }}</p>
        @if (trustedIframeUrl()) {
          <iframe
            title="Angular Tenant Widget"
            [src]="trustedIframeUrl()"
            sandbox="allow-scripts allow-same-origin"
            style="width: 100%; height: 140px; border: 1px solid #94a3b8; border-radius: 8px;"
          ></iframe>
        }
      </section>

      <section style="border: 1px solid #cbd5e1; border-radius: 10px; padding: 1rem; margin-top: 1.25rem;">
        <h2>4. Live CSP Comparison (Static vs Gateway vs BFF)</h2>
        <pre style="background: #0f172a; color: #e2e8f0; padding: 1rem; border-radius: 8px; overflow-x: auto; font-size: 12px;">{{ comparison() | json }}</pre>
      </section>
    </main>
  `,
})
export class AppComponent implements OnInit {
  readonly bff = inject(EnterpriseBffService);
  private readonly originGuard = inject(TenantOriginGuardService);

  readonly bffSession = signal<BffSessionDto | null>(null);
  readonly gatewaySession = signal<GatewaySessionDto | null>(null);
  readonly comparison = signal<unknown>(null);
  readonly embedVerdict = signal('Idle');
  readonly trustedIframeUrl = signal<SafeResourceUrl | null>(null);
  embedUrl = 'http://localhost:4004/widget';

  ngOnInit(): void {
    void this.refresh();
  }

  async refresh(): Promise<void> {
    const [bffRes, gwRes, cmpRes] = await Promise.all([
      this.bff.getBffSession(),
      this.bff.getGatewaySession(),
      this.bff.getCspComparison(),
    ]);
    this.bffSession.set(bffRes);
    this.gatewaySession.set(gwRes);
    this.comparison.set(cmpRes);
  }

  async validateAndEmbed(): Promise<void> {
    this.trustedIframeUrl.set(null);
    const session = this.bffSession();
    if (!session?.policy) {
      this.embedVerdict.set('Sign in via BFF first.');
      return;
    }
    const safeUrl = this.originGuard.toTrustedIframeUrl(
      this.embedUrl,
      session.policy.allowedFrameSrcOrigins
    );
    const serverRes = await this.bff.validateEmbed(this.embedUrl);
    if (safeUrl && serverRes.allowed) {
      this.embedVerdict.set(`ALLOWED (${serverRes.reason})`);
      this.trustedIframeUrl.set(safeUrl);
    } else {
      this.embedVerdict.set(`BLOCKED (${serverRes.reason})`);
    }
  }

  async logoutBff(): Promise<void> {
    await this.bff.logoutBff();
    await this.refresh();
  }

  async logoutGateway(): Promise<void> {
    await this.bff.logoutGateway();
    await this.refresh();
  }
}
