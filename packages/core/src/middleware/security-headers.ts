import type { NextFunction, Request, Response } from 'express';

/**
 * Companion baseline security headers applied across BFF & Gateway responses.
 */
export function applyBaselineSecurityHeaders(options?: {
  isProduction?: boolean;
  reportEndpointUrl?: string;
}) {
  const isProd = options?.isProduction ?? false;
  const reportUrl = options?.reportEndpointUrl;

  return (_req: Request, res: Response, next: NextFunction): void => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    res.setHeader('Permissions-Policy', 'camera=(), geolocation=(), microphone=()');
    res.setHeader('Cache-Control', 'no-store');
    if (isProd) {
      res.setHeader(
        'Strict-Transport-Security',
        'max-age=31536000; includeSubDomains; preload'
      );
    }
    if (reportUrl) {
      res.setHeader('Reporting-Endpoints', `bff-csp="${reportUrl}"`);
    }
    next();
  };
}

/**
 * Fetch Metadata Resource Isolation + legacy-browser CSRF guard.
 * Rejects unexpected cross-site fetches and blocks untrusted Origin or simple-form
 * Content-Type CSRF attempts even when Sec-Fetch-Site is omitted.
 */
export function fetchMetadataIsolation(options?: {
  allowedCorsOrigins?: readonly string[];
}) {
  const allowedOrigins = new Set(options?.allowedCorsOrigins ?? []);
  const stateChangingMethods = new Set(['POST', 'PUT', 'DELETE', 'PATCH']);
  const legacySimpleFormTypes = new Set([
    'application/x-www-form-urlencoded',
    'multipart/form-data',
    'text/plain',
  ]);

  return (req: Request, res: Response, next: NextFunction): void => {
    res.setHeader('Vary', 'Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site, Origin');

    const site = req.get('Sec-Fetch-Site');
    const mode = req.get('Sec-Fetch-Mode');
    const dest = req.get('Sec-Fetch-Dest') ?? '';
    const origin = req.get('Origin');

    // Enforce explicit Origin allowlist on state-changing requests whenever Origin is present
    if (stateChangingMethods.has(req.method)) {
      const contentType = (req.get('Content-Type') ?? '').split(';')[0]?.trim().toLowerCase() ?? '';
      if (req.path.startsWith('/api/') && legacySimpleFormTypes.has(contentType)) {
        res.status(415).json({
          error: 'UNSUPPORTED_MEDIA_TYPE',
          message: 'Simple form content types are rejected on JSON API endpoints',
        });
        return;
      }
      if (origin && !allowedOrigins.has(origin) && site !== 'same-origin') {
        res.status(403).json({
          error: 'CSRF_ORIGIN_REJECTED',
          message: 'State-changing request origin is not in allowlist',
        });
        return;
      }
    }

    // Non-browser / curl / legacy clients do not send Sec-Fetch-Site
    if (!site) {
      next();
      return;
    }

    if (site === 'same-origin' || site === 'none') {
      next();
      return;
    }

    // Allow explicit trusted SPA origins when running decoupled frontends (e.g. React :5173, Angular :4200)
    if (origin && allowedOrigins.has(origin)) {
      next();
      return;
    }

    // Allow top-level GET navigations (OAuth login links, IdP callbacks, document clicks) except object/embed
    if (
      (site === 'cross-site' || site === 'same-site') &&
      mode === 'navigate' &&
      req.method === 'GET' &&
      dest !== 'object' &&
      dest !== 'embed'
    ) {
      next();
      return;
    }

    res.status(403).json({
      error: 'FETCH_METADATA_REJECTED',
      message: 'Cross-site request blocked by resource isolation policy',
    });
  };
}

/**
 * Bounded fixed-window rate limiter protecting auth and validation endpoints.
 */
export function createRateLimiter(options?: {
  windowMs?: number;
  maxRequests?: number;
  maxBuckets?: number;
}) {
  const windowMs = options?.windowMs ?? 60_000;
  const maxRequests = options?.maxRequests ?? 120;
  const maxBuckets = options?.maxBuckets ?? 10_000;
  const buckets = new Map<string, { count: number; resetAt: number }>();

  const cleanup = setInterval(() => {
    const now = Date.now();
    for (const [key, entry] of buckets) {
      if (now >= entry.resetAt) buckets.delete(key);
    }
  }, windowMs);
  cleanup.unref();

  return (req: Request, res: Response, next: NextFunction): void => {
    const now = Date.now();
    const key = req.ip ?? 'unknown';
    let entry = buckets.get(key);

    if (!entry || now >= entry.resetAt) {
      if (!entry && buckets.size >= maxBuckets) {
        const oldestKey = buckets.keys().next().value;
        if (oldestKey) buckets.delete(oldestKey);
      }
      entry = { count: 0, resetAt: now + windowMs };
      buckets.set(key, entry);
    }

    entry.count += 1;
    res.setHeader('X-RateLimit-Limit', String(maxRequests));
    res.setHeader('X-RateLimit-Remaining', String(Math.max(0, maxRequests - entry.count)));

    if (entry.count > maxRequests) {
      res.status(429).json({
        error: 'RATE_LIMIT_EXCEEDED',
        message: 'Too many requests, please retry later',
      });
      return;
    }

    next();
  };
}
