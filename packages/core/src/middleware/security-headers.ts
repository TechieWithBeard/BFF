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
 * Fetch Metadata Resource Isolation middleware (Sec-Fetch-*).
 * Rejects unexpected cross-site state-changing or API fetches before session lookup.
 */
export function fetchMetadataIsolation(options?: {
  allowedCorsOrigins?: readonly string[];
}) {
  const allowedOrigins = new Set(options?.allowedCorsOrigins ?? []);

  return (req: Request, res: Response, next: NextFunction): void => {
    res.setHeader('Vary', 'Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site, Origin');

    const site = req.get('Sec-Fetch-Site');
    const mode = req.get('Sec-Fetch-Mode');
    const dest = req.get('Sec-Fetch-Dest') ?? '';
    const origin = req.get('Origin');

    // Non-browser / curl / legacy clients do not send Sec-Fetch-Site
    if (!site) {
      next();
      return;
    }

    if (site === 'same-origin' || site === 'none') {
      next();
      return;
    }

    // Allow explicit trusted local/SPA origins when running decoupled frontends (e.g. React :5173, Angular :4200)
    if (origin && allowedOrigins.has(origin)) {
      next();
      return;
    }

    // Allow top-level GET navigations (OAuth callbacks, document clicks) except object/embed
    if (
      site === 'cross-site' &&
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
