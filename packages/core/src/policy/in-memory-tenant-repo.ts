import type { TenantId } from '../contracts/auth.js';
import type {
  IOriginValidator,
  ITenantPolicyRepository,
  TenantEmbedPolicy,
} from '../contracts/policy.js';

/**
 * Enterprise tenant policy repository.
 * Each client/tenant has strictly isolated allowed iframe embed origins so
 * Client A never sees Client B's internal/partner embed domains in its CSP header.
 */
export class InMemoryTenantPolicyRepository implements ITenantPolicyRepository {
  private readonly policies = new Map<TenantId, TenantEmbedPolicy>();

  constructor(
    originValidator: IOriginValidator,
    options?: { includeLocalDemoWidgets?: boolean }
  ) {
    const includeLocalDemo = options?.includeLocalDemoWidgets ?? false;

    const initialPolicies: TenantEmbedPolicy[] = [
      {
        tenantId: 'client-a',
        displayName: 'Acme FinTech Corp (Client A)',
        description: 'Financial analytics & KYC partner iframe integrations',
        allowedFrameSrcOrigins: [
          'https://charts.acme-fintech.example',
          'https://kyc-vault.acme-partner.example',
          ...(includeLocalDemo ? ['http://localhost:4004'] : []),
        ],
        allowedFrameAncestors: [
          'https://portal.acme-fintech.example',
        ],
        allowedPostMessageOrigins: [
          'https://charts.acme-fintech.example',
          ...(includeLocalDemo ? ['http://localhost:4004'] : []),
        ],
        iframeSandboxTokens: ['allow-scripts', 'allow-same-origin'],
        updatedAt: '2026-12-01T00:00:00.000Z',
      },
      {
        tenantId: 'client-b',
        displayName: 'Globex Health Systems (Client B)',
        description: 'Clinical EHR & medical imaging partner iframe integrations',
        allowedFrameSrcOrigins: [
          'https://ehr-viewer.globex-health.example',
          'https://dicom-portal.globex-partner.example',
          ...(includeLocalDemo ? ['http://localhost:4005'] : []),
        ],
        allowedFrameAncestors: [
          'https://clinician.globex-health.example',
        ],
        allowedPostMessageOrigins: [
          'https://ehr-viewer.globex-health.example',
          ...(includeLocalDemo ? ['http://localhost:4005'] : []),
        ],
        iframeSandboxTokens: ['allow-scripts', 'allow-same-origin'],
        updatedAt: '2026-12-01T00:00:00.000Z',
      },
    ];

    for (const policy of initialPolicies) {
      for (const origin of [
        ...policy.allowedFrameSrcOrigins,
        ...policy.allowedFrameAncestors,
        ...policy.allowedPostMessageOrigins,
      ]) {
        originValidator.canonicalizeOrigin(origin);
      }
      this.policies.set(policy.tenantId, policy);
    }
  }

  async getByTenantId(tenantId: TenantId): Promise<TenantEmbedPolicy | null> {
    return this.policies.get(tenantId) ?? null;
  }

  async listPolicies(): Promise<readonly TenantEmbedPolicy[]> {
    return Array.from(this.policies.values());
  }

  async getAllMergedFrameSrcOrigins(): Promise<readonly string[]> {
    const merged = new Set<string>();
    for (const policy of this.policies.values()) {
      for (const origin of policy.allowedFrameSrcOrigins) {
        merged.add(origin);
      }
    }
    return Array.from(merged);
  }
}
