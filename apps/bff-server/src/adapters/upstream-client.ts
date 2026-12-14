import type {
  IUpstreamApiClient,
  UpstreamRequestOptions,
  UpstreamResponse,
} from '@enterprise/core';

/**
 * Server-to-server HTTP client attaching confidential Bearer tokens stored
 * inside the BFF session vault.
 */
export class HttpUpstreamApiClient implements IUpstreamApiClient {
  private readonly baseUrl: string;

  constructor(baseUrl: string) {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
  }

  async request<T = unknown>(options: UpstreamRequestOptions): Promise<UpstreamResponse<T>> {
    const response = await fetch(`${this.baseUrl}${options.path}`, {
      method: options.method,
      signal: AbortSignal.timeout(5000),
      headers: {
        Authorization: `Bearer ${options.accessToken}`,
        'X-Tenant-Id': options.tenantId,
        'X-Correlation-Id': options.correlationId,
        'Content-Type': 'application/json',
      },
      ...(options.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
    });

    const data = (await response.json()) as T;
    return {
      status: response.status,
      data,
    };
  }
}
