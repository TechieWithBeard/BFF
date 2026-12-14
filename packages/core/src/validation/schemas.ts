import { z } from 'zod';

const HEX_64_REGEX = /^[0-9a-fA-F]{64}$/;
const INSECURE_DEV_KEYS = new Set([
  '0000000000000000000000000000000000000000000000000000000000000000',
  '1111111111111111111111111111111111111111111111111111111111111111',
]);

export const envConfigSchema = z
  .object({
    NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
    IDP_PORT: z.coerce.number().int().min(1).max(65535).default(4000),
    DOWNSTREAM_API_PORT: z.coerce.number().int().min(1).max(65535).default(4001),
    BFF_PORT: z.coerce.number().int().min(1).max(65535).default(4002),
    GATEWAY_PORT: z.coerce.number().int().min(1).max(65535).default(4003),
    IDP_ISSUER_URL: z.url().default('http://localhost:4000'),
    DOWNSTREAM_API_URL: z.url().default('http://localhost:4001'),
    BFF_PUBLIC_URL: z.url().default('http://localhost:4002'),
    GATEWAY_PUBLIC_URL: z.url().default('http://localhost:4003'),
    OAUTH_CLIENT_ID: z.string().min(3).max(128).default('enterprise-bff-client'),
    OAUTH_CLIENT_SECRET: z
      .string()
      .min(16, 'OAUTH_CLIENT_SECRET must be at least 16 characters')
      .default('dev-only-replace-with-32-byte-secret-in-prod'),
    SESSION_ENCRYPTION_KEY: z
      .string()
      .regex(HEX_64_REGEX, 'SESSION_ENCRYPTION_KEY must be a 64-char hex string (32 bytes)')
      .default('0000000000000000000000000000000000000000000000000000000000000000'),
    COOKIE_SIGNING_SECRET: z
      .string()
      .regex(HEX_64_REGEX, 'COOKIE_SIGNING_SECRET must be a 64-char hex string (32 bytes)')
      .default('1111111111111111111111111111111111111111111111111111111111111111'),
    COOKIE_SECURE: z
      .enum(['true', 'false'])
      .default('false')
      .transform((val) => val === 'true'),
    ALLOWED_FRONTEND_ORIGINS: z
      .string()
      .default('http://localhost:5173,http://localhost:4200')
      .transform((val) =>
        val
          .split(',')
          .map((item) => item.trim())
          .filter(Boolean)
      ),
    CSP_ENFORCEMENT_MODE: z.enum(['enforce', 'report-only']).default('enforce'),
    RATE_LIMIT_MAX_REQUESTS: z.coerce.number().int().min(10).max(1_000_000).default(180),
  })
  .superRefine((cfg, ctx) => {
    if (cfg.NODE_ENV === 'production') {
      if (!cfg.COOKIE_SECURE) {
        ctx.addIssue({
          code: 'custom',
          path: ['COOKIE_SECURE'],
          message: 'COOKIE_SECURE must be true in production',
        });
      }
      if (INSECURE_DEV_KEYS.has(cfg.SESSION_ENCRYPTION_KEY)) {
        ctx.addIssue({
          code: 'custom',
          path: ['SESSION_ENCRYPTION_KEY'],
          message: 'Default SESSION_ENCRYPTION_KEY is forbidden in production',
        });
      }
      if (INSECURE_DEV_KEYS.has(cfg.COOKIE_SIGNING_SECRET)) {
        ctx.addIssue({
          code: 'custom',
          path: ['COOKIE_SIGNING_SECRET'],
          message: 'Default COOKIE_SIGNING_SECRET is forbidden in production',
        });
      }
      if (cfg.OAUTH_CLIENT_SECRET.startsWith('dev-only-')) {
        ctx.addIssue({
          code: 'custom',
          path: ['OAUTH_CLIENT_SECRET'],
          message: 'Default OAUTH_CLIENT_SECRET is forbidden in production',
        });
      }
    }
  });

export type ValidatedEnvConfig = z.infer<typeof envConfigSchema>;

export const oauthLoginQuerySchema = z.object({
  app: z.enum(['react', 'angular']).default('react'),
  tenantHint: z.enum(['client-a', 'client-b']).optional(),
  returnTo: z
    .string()
    .max(512)
    .default('/')
    .refine((val) => val.startsWith('/') && !val.startsWith('//'), {
      message: 'returnTo must be a relative path starting with /',
    }),
});

export const oauthCallbackQuerySchema = z.object({
  code: z.string().min(8).max(512).optional(),
  state: z.string().min(16).max(256),
  error: z.string().max(128).optional(),
  error_description: z.string().max(512).optional(),
});

export const validateEmbedRequestSchema = z.object({
  targetUrl: z.string().min(8).max(2048),
});

export const cspReportSchema = z.object({
  type: z.string().max(64).optional(),
  url: z.string().max(2048).optional(),
  body: z
    .object({
      documentURL: z.string().max(2048).optional(),
      blockedURL: z.string().max(2048).optional(),
      effectiveDirective: z.string().max(128).optional(),
      originalPolicy: z.string().max(4096).optional(),
      disposition: z.string().max(32).optional(),
    })
    .optional(),
  'csp-report': z
    .object({
      'document-uri': z.string().max(2048).optional(),
      'blocked-uri': z.string().max(2048).optional(),
      'violated-directive': z.string().max(128).optional(),
      'effective-directive': z.string().max(128).optional(),
    })
    .optional(),
});
