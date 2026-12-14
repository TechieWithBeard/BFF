# Enterprise BFF vs API Gateway Architecture (React 19, Angular 22, Node.js, OAuth 2.1, Kubernetes)

Production-oriented reference architecture comparing **Static CSP**, **API Gateway Dynamic CSP**, and **Backend-for-Frontend (BFF)** for multi-tenant `<iframe>` embedding (`frame-src` / `frame-ancestors`) with strict tenant isolation.

## Workspace Layout

- [`packages/core`](file:///Users/techiewithbeard/Downloads/vishnu-portfolio/BFF/packages/core) — Enterprise abstractions (`IOAuthProvider`, `ISessionStore`, `ITokenCipher`, `ITenantPolicyRepository`, `ICspPolicyEngine`, `IOriginValidator`, `IGatewayAuthValidator`, `IUpstreamApiClient`), Zod v4 validation, AES-256-GCM token vaulting, Fetch Metadata middleware.
- [`apps/oauth-mock-idp`](file:///Users/techiewithbeard/Downloads/vishnu-portfolio/BFF/apps/oauth-mock-idp) — Local OAuth 2.1 + OIDC IdP (ES256 JWKS, PKCE S256, `state`, `nonce`) with Client A (Acme FinTech) and Client B (Globex Health).
- [`apps/downstream-api`](file:///Users/techiewithbeard/Downloads/vishnu-portfolio/BFF/apps/downstream-api) — Protected microservice verifying Bearer JWTs & `X-Tenant-Id`, plus local demo partner widget origins (`:4004`, `:4005`).
- [`apps/bff-server`](file:///Users/techiewithbeard/Downloads/vishnu-portfolio/BFF/apps/bff-server) — Node/Express 5 BFF owning OAuth 2.1 PKCE, opaque `HttpOnly` session cookies, per-request CSP nonces, tenant-scoped `frame-src`/`frame-ancestors`, and downstream proxy.
- [`apps/gateway-server`](file:///Users/techiewithbeard/Downloads/vishnu-portfolio/BFF/apps/gateway-server) — Node/Express 5 API Gateway demonstrating edge cookie/JWT validation & dynamic CSP header injection.
- [`apps/react-client`](file:///Users/techiewithbeard/Downloads/vishnu-portfolio/BFF/apps/react-client) — React 19 + Vite 8 BFF consumer UI.
- [`apps/angular-client`](file:///Users/techiewithbeard/Downloads/vishnu-portfolio/BFF/apps/angular-client) — Angular 22 standalone + signals BFF consumer UI.
- [`k8s`](file:///Users/techiewithbeard/Downloads/vishnu-portfolio/BFF/k8s) — Hardened Kubernetes manifests (`Namespace`, `ConfigMap`, `Secret` template, `Deployment`, `Service`, `NetworkPolicy`, `Ingress`, `HPA`).
- [`docs`](file:///Users/techiewithbeard/Downloads/vishnu-portfolio/BFF/docs) — [ARCHITECTURE.md](file:///Users/techiewithbeard/Downloads/vishnu-portfolio/BFF/docs/ARCHITECTURE.md), [ADR-001](file:///Users/techiewithbeard/Downloads/vishnu-portfolio/BFF/docs/ADR-001-gateway-vs-bff-csp.md), and [LINKEDIN_POST.md](file:///Users/techiewithbeard/Downloads/vishnu-portfolio/BFF/docs/LINKEDIN_POST.md).

## Quick Start

```bash
npm install
npm run typecheck
npm run test
npm run build
npm run verify:proof
```

Run services locally (in separate terminals):
```bash
npm run dev:idp
npm run dev:api
npm run dev:bff
npm run dev:gateway
npm run dev:react
npm run dev:angular
```
