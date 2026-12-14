import express from 'express';
import helmet from 'helmet';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { envConfigSchema, RedactingAuditLogger } from '@enterprise/core';

const TENANT_PORTFOLIOS: Record<string, { summary: string; records: Array<{ id: string; label: string; value: string }> }> = {
  'client-a': {
    summary: 'Acme FinTech Treasury & KYC Pipeline',
    records: [
      { id: 'ACME-101', label: 'FX Liquidity Pool', value: '$14.2M' },
      { id: 'ACME-102', label: 'KYC Verifications (24h)', value: '1,284 passed' },
    ],
  },
  'client-b': {
    summary: 'Globex Health Clinical Telemetry',
    records: [
      { id: 'GLBX-201', label: 'DICOM Imaging Queue', value: '42 active scans' },
      { id: 'GLBX-202', label: 'HL7 FHIR Sync SLA', value: '99.98%' },
    ],
  },
};

export function createDownstreamApiApp() {
  const env = envConfigSchema.parse(process.env);
  const logger = new RedactingAuditLogger();
  const jwks = createRemoteJWKSet(new URL(`${env.IDP_ISSUER_URL}/.well-known/jwks.json`));

  const app = express();
  app.disable('x-powered-by');
  app.use(helmet());
  app.use(express.json());

  app.get('/healthz', (_req, res) => {
    res.json({ status: 'ok', service: 'downstream-api' });
  });

  app.get('/api/v1/tenant-dashboard', async (req, res) => {
    const authHeader = req.get('Authorization');
    if (!authHeader?.startsWith('Bearer ')) {
      res.status(401).json({ error: 'MISSING_BEARER_TOKEN' });
      return;
    }

    const token = authHeader.slice('Bearer '.length).trim();
    try {
      const { payload } = await jwtVerify(token, jwks, {
        issuer: env.IDP_ISSUER_URL,
        audience: 'enterprise-downstream-api',
      });

      const jwtTenantId = String(payload['tenant_id'] ?? '');
      const headerTenantId = req.get('X-Tenant-Id');
      if (headerTenantId && headerTenantId !== jwtTenantId) {
        logger.log({
          service: 'downstream-api',
          action: 'tenant_mismatch_blocked',
          outcome: 'deny',
          tenantId: jwtTenantId,
          metadata: { headerTenantId },
        });
        res.status(403).json({ error: 'TENANT_CONTEXT_MISMATCH' });
        return;
      }

      const data = TENANT_PORTFOLIOS[jwtTenantId];
      if (!data) {
        res.status(404).json({ error: 'TENANT_NOT_FOUND' });
        return;
      }

      res.json({
        tenantId: jwtTenantId,
        subject: payload.sub,
        servedBy: 'downstream-api',
        tokenVerifiedServerSide: true,
        ...data,
      });
    } catch {
      res.status(401).json({ error: 'INVALID_OR_EXPIRED_TOKEN' });
    }
  });

  return { app, env };
}

function createDemoPartnerWidgetApp(tenantName: string, accent: string, allowedFrameAncestor: string) {
  const widgetApp = express();
  widgetApp.disable('x-powered-by');
  widgetApp.get('/widget', (_req, res) => {
    res.setHeader(
      'Content-Security-Policy',
      `default-src 'none'; style-src 'unsafe-inline'; frame-ancestors ${allowedFrameAncestor}`
    );
    res.type('html').send(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8" /><title>${tenantName} Partner Widget</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 0; padding: 1.25rem; background: #0b1120; color: #e2e8f0; border-left: 4px solid ${accent}; }
  h2 { margin: 0 0 .35rem; font-size: 1rem; color: ${accent}; }
  p { margin: 0; font-size: .85rem; color: #94a3b8; }
</style></head>
<body>
  <h2>${tenantName} — Trusted Partner Iframe Widget</h2>
  <p>Rendered inside a strict tenant-scoped CSP frame-src allowlist.</p>
</body></html>`);
  });
  return widgetApp;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const { app, env } = createDownstreamApiApp();
  app.listen(env.DOWNSTREAM_API_PORT, () => {
    console.info(`[downstream-api] listening on ${env.DOWNSTREAM_API_URL}`);
  });

  if (env.NODE_ENV !== 'production') {
    const allowedParents = env.ALLOWED_FRONTEND_ORIGINS.join(' ');
    createDemoPartnerWidgetApp('Acme FinTech Charts (Client A)', '#38bdf8', allowedParents).listen(4004, () => {
      console.info('[demo-widget-a] listening on http://localhost:4004/widget');
    });
    createDemoPartnerWidgetApp('Globex Health EHR (Client B)', '#34d399', allowedParents).listen(4005, () => {
      console.info('[demo-widget-b] listening on http://localhost:4005/widget');
    });
  }
}
