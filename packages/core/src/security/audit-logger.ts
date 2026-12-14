import type { AuditEvent, ISecurityAuditLogger } from '../contracts/policy.js';

const SENSITIVE_KEYS = new Set([
  'accesstoken',
  'access_token',
  'refreshtoken',
  'refresh_token',
  'idtoken',
  'id_token',
  'clientsecret',
  'client_secret',
  'authorization',
  'cookie',
  'set-cookie',
  'password',
  'codeverifier',
  'code_verifier',
]);

function redactObject(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => redactObject(item));
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      if (SENSITIVE_KEYS.has(k.toLowerCase())) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = redactObject(v);
      }
    }
    return out;
  }
  return value;
}

/**
 * Structured JSON audit logger that masks secret and credential fields before output.
 */
export class RedactingAuditLogger implements ISecurityAuditLogger {
  private readonly silent: boolean;

  constructor(options?: { silent?: boolean }) {
    this.silent = options?.silent ?? process.env['AUDIT_LOG_SILENT'] === 'true';
  }

  log(event: Omit<AuditEvent, 'timestamp'>): void {
    const safeEvent: AuditEvent = {
      timestamp: new Date().toISOString(),
      service: event.service,
      action: event.action,
      outcome: event.outcome,
      ...(event.tenantId !== undefined ? { tenantId: event.tenantId } : {}),
      ...(event.subject !== undefined ? { subject: event.subject } : {}),
      ...(event.metadata !== undefined
        ? { metadata: redactObject(event.metadata) as Readonly<Record<string, unknown>> }
        : {}),
    };
    if (!this.silent) {
      console.info(JSON.stringify(safeEvent));
    }
  }
}
