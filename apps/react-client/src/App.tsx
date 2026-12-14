import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  FetchEnterpriseAuthClient,
  isOriginInAllowlist,
  type BffSessionResponse,
  type CspComparisonResponse,
  type GatewaySessionResponse,
} from './services/bffClient';

export function App() {
  const client = useMemo(() => new FetchEnterpriseAuthClient(), []);
  const [bffSession, setBffSession] = useState<BffSessionResponse | null>(null);
  const [gatewaySession, setGatewaySession] = useState<GatewaySessionResponse | null>(null);
  const [comparison, setComparison] = useState<CspComparisonResponse | null>(null);
  const [dashboard, setDashboard] = useState<unknown>(null);
  const [embedUrl, setEmbedUrl] = useState('http://localhost:4004/widget');
  const [embedStatus, setEmbedStatus] = useState<string>('Idle');
  const [activeIframeUrl, setActiveIframeUrl] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const refreshState = useCallback(async () => {
    try {
      setErrorMsg(null);
      const [bff, gw, cmp] = await Promise.all([
        client.getBffSession(),
        client.getGatewaySession(),
        client.getCspComparison(),
      ]);
      setBffSession(bff);
      setGatewaySession(gw);
      setComparison(cmp);

      if (bff.authenticated) {
        setDashboard(await client.getDashboardData());
      } else {
        setDashboard(null);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to connect to BFF/Gateway servers');
    }
  }, [client]);

  useEffect(() => {
    void refreshState();
  }, [refreshState]);

  async function handleValidateAndEmbed() {
    setActiveIframeUrl(null);
    if (!bffSession?.policy) {
      setEmbedStatus('Sign in via BFF first to resolve tenant CSP policy.');
      return;
    }

    // Defense-in-depth: client-side Origin check + server-side BFF check
    const clientSideAllowed = isOriginInAllowlist(
      embedUrl,
      bffSession.policy.allowedFrameSrcOrigins
    );
    const serverResult = await client.validateEmbedUrl(embedUrl);

    if (clientSideAllowed && serverResult.allowed) {
      setEmbedStatus(`ALLOWED (${serverResult.reason})`);
      setActiveIframeUrl(embedUrl);
    } else {
      setEmbedStatus(`BLOCKED (${serverResult.reason})`);
    }
  }

  return (
    <main style={{ fontFamily: 'system-ui, sans-serif', maxWidth: 1120, margin: '2rem auto', padding: '0 1rem', color: '#0f172a' }}>
      <header style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderBottom: '1px solid #cbd5e1', paddingBottom: '1rem' }}>
        <div>
          <h1 style={{ margin: 0 }}>Enterprise BFF vs Gateway — React 19</h1>
          <p style={{ margin: '0.25rem 0 0', color: '#475569' }}>
            OAuth 2.1 PKCE + Confidential Cookie Vault + Tenant-Isolated Dynamic CSP
          </p>
        </div>
        <button type="button" onClick={() => void refreshState()} style={{ padding: '0.5rem 0.9rem', cursor: 'pointer' }}>
          Refresh State
        </button>
      </header>

      {errorMsg && (
        <p role="alert" style={{ background: '#fee2e2', color: '#991b1b', padding: '0.75rem', borderRadius: 8 }}>
          {errorMsg}
        </p>
      )}

      <section style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem', marginTop: '1.25rem' }}>
        <article style={{ border: '1px solid #cbd5e1', borderRadius: 10, padding: '1rem' }}>
          <h2>1. BFF OAuth 2.1 Session (Port 4002)</h2>
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', marginBottom: '0.75rem' }}>
            <a href={client.getBffLoginUrl('client-a')}>Login Client A (Acme)</a>
            <a href={client.getBffLoginUrl('client-b')}>Login Client B (Globex)</a>
            {bffSession?.authenticated && (
              <button type="button" onClick={() => void client.logoutBff().then(refreshState)}>
                Logout BFF
              </button>
            )}
          </div>
          <pre style={{ background: '#f8fafc', padding: '0.75rem', borderRadius: 8, overflowX: 'auto', fontSize: 12 }}>
            {JSON.stringify(
              {
                authenticated: bffSession?.authenticated,
                user: bffSession?.user,
                tokenStorage: bffSession?.tokenStorage,
                allowedFrameSrc: bffSession?.policy?.allowedFrameSrcOrigins,
              },
              null,
              2
            )}
          </pre>
        </article>

        <article style={{ border: '1px solid #cbd5e1', borderRadius: 10, padding: '1rem' }}>
          <h2>2. API Gateway Edge Session (Port 4003)</h2>
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', marginBottom: '0.75rem' }}>
            <a href={client.getGatewayLoginUrl('client-a')}>Gateway Login Client A</a>
            <a href={client.getGatewayLoginUrl('client-b')}>Gateway Login Client B</a>
            {gatewaySession?.authenticated && (
              <button type="button" onClick={() => void client.logoutGateway().then(refreshState)}>
                Logout Gateway
              </button>
            )}
          </div>
          <pre style={{ background: '#f8fafc', padding: '0.75rem', borderRadius: 8, overflowX: 'auto', fontSize: 12 }}>
            {JSON.stringify(
              {
                authenticated: gatewaySession?.authenticated,
                authSource: gatewaySession?.authSource,
                tenantId: gatewaySession?.user?.tenantId ?? null,
                cspHeaderValue: gatewaySession?.cspHeaderValue,
              },
              null,
              2
            )}
          </pre>
        </article>
      </section>

      <section style={{ border: '1px solid #cbd5e1', borderRadius: 10, padding: '1rem', marginTop: '1.25rem' }}>
        <h2>3. Tenant-Isolated Iframe Embed Sandbox</h2>
        <p style={{ color: '#475569', fontSize: 14 }}>
          Test embedding Client A widget (<code>http://localhost:4004/widget</code>) vs Client B widget (<code>http://localhost:4005/widget</code>).
        </p>
        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', marginBottom: '0.75rem' }}>
          <input
            aria-label="Iframe target URL"
            value={embedUrl}
            onChange={(e) => setEmbedUrl(e.target.value)}
            style={{ flex: 1, minWidth: 280, padding: '0.5rem' }}
          />
          <button type="button" onClick={() => setEmbedUrl('http://localhost:4004/widget')}>
            Use Client A Widget (:4004)
          </button>
          <button type="button" onClick={() => setEmbedUrl('http://localhost:4005/widget')}>
            Use Client B Widget (:4005)
          </button>
          <button type="button" onClick={() => void handleValidateAndEmbed()}>
            Validate &amp; Embed
          </button>
        </div>
        <p><strong>Validation Verdict:</strong> {embedStatus}</p>
        {activeIframeUrl && bffSession?.policy && (
          <iframe
            title="Tenant Partner Widget"
            src={activeIframeUrl}
            sandbox={bffSession.policy.iframeSandboxTokens.join(' ')}
            style={{ width: '100%', height: 140, border: '1px solid #94a3b8', borderRadius: 8 }}
          />
        )}
      </section>

      <section style={{ border: '1px solid #cbd5e1', borderRadius: 10, padding: '1rem', marginTop: '1.25rem' }}>
        <h2>4. Live CSP Proof: Static All-Domains vs Gateway vs BFF</h2>
        <pre style={{ background: '#0f172a', color: '#e2e8f0', padding: '1rem', borderRadius: 8, overflowX: 'auto', fontSize: 12 }}>
          {JSON.stringify({ comparison, downstreamProxySample: dashboard }, null, 2)}
        </pre>
      </section>
    </main>
  );
}
