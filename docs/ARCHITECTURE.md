# Enterprise BFF vs API Gateway Architecture Notes

## 1. Problem Statement: Tenant-Specific Iframe Embedding Without Cross-Tenant Exposure

In a multi-tenant enterprise SaaS platform serving **Client A (Acme FinTech)** and **Client B (Globex Health)**, each authenticated tenant is allowed to embed only its own trusted partner domains inside `<iframe>` elements (enforced via `Content-Security-Policy` `frame-src` and `frame-ancestors`).

Three architectural options exist:

1. **Approach 1 — Static Merged CSP (Anti-Pattern)**  
   Combine every tenant's allowed domains into a single static Ingress/CDN `Content-Security-Policy` header.
   - **Fatal Flaw**: Every logged-in user (and even unauthenticated visitors) receives Client A's and Client B's internal/partner domains in HTTP response headers, leaking B2B partner topology and widening the iframe/XSS blast radius.

2. **Approach 2 — API Gateway Dynamic CSP (`apps/gateway-server`)**  
   An edge gateway validates the incoming authentication cookie/JWT via `IGatewayAuthValidator`, resolves `ITenantPolicyRepository`, and injects `frame-src` / `frame-ancestors` headers before proxying upstream responses.

3. **Approach 3 — Backend-for-Frontend (`apps/bff-server`)**  
   A dedicated server-side BFF owns the OAuth 2.1 + PKCE confidential-client flow, vaults tokens server-side using AES-256-GCM (`ITokenCipher` + `ISessionStore`), issues only an opaque `HttpOnly` cookie (`__Host-bff_sid` in HTTPS), resolves `ITenantPolicyRepository`, and builds a per-request cryptographic nonce + tenant-scoped CSP via `ICspPolicyEngine`.

---

## 2. Architecture Flows

```mermaid
sequenceDiagram
    autonumber
    actor User as Browser (React 19 / Angular 22)
    participant BFF as BFF Server (Node/TS)
    participant IdP as OAuth 2.1 IdP
    participant Policy as ITenantPolicyRepository
    participant API as Downstream API

    User->>BFF: GET /auth/login?app=react&tenantHint=client-a
    BFF->>BFF: Generate PKCE S256 verifier, state, nonce
    BFF-->>User: 302 Redirect to IdP /oauth2/authorize
    User->>IdP: Authenticate as Client A (Acme FinTech)
    IdP-->>User: 302 Redirect /auth/callback?code=...&state=...
    User->>BFF: GET /auth/callback
    BFF->>IdP: POST /oauth2/token (code + code_verifier + client_secret)
    IdP-->>BFF: Access Token + Refresh Token + ID Token (ES256)
    BFF->>BFF: Verify ID Token signature & nonce, encrypt tokens (AES-256-GCM)
    BFF-->>User: Set-Cookie: __Host-bff_sid=<opaque-hmac>; HttpOnly; SameSite=Lax; Secure
    User->>BFF: GET /api/bff/session (Cookie only, zero tokens in JS)
    BFF->>Policy: getByTenantId("client-a")
    Policy-->>BFF: allowedFrameSrc: [charts.acme-fintech.example]
    BFF-->>User: 200 OK + Content-Security-Policy: frame-src 'self' https://charts.acme-fintech.example; script-src 'nonce-...'
    User->>BFF: GET /api/bff/dashboard
    BFF->>API: GET /api/v1/tenant-dashboard (Authorization: Bearer <vaulted-jwt>, X-Tenant-Id: client-a)
    API-->>BFF: Tenant A Data
    BFF-->>User: Sanitized Dashboard JSON
```

---

## 3. Enterprise Abstraction Layers (`packages/core`)

All services depend on explicit TypeScript interfaces rather than concrete vendors:

| Interface | Responsibility | Reference Implementation | Production Swap |
| :--- | :--- | :--- | :--- |
| `IOAuthProvider` | OAuth 2.1 + PKCE + OIDC verification & refresh | `OidcOAuthProvider` | Okta, Microsoft Entra ID, Keycloak |
| `ISessionStore` | Server-side session & PKCE transaction vault | `EncryptedInMemorySessionStore` | Redis / Valkey Cluster with TTL |
| `ITokenCipher` | Authenticated encryption at rest for OAuth tokens | `AesGcmTokenCipher` (AES-256-GCM) | KMS Envelope Encryption |
| `ITenantPolicyRepository` | Per-tenant iframe & CSP allowlists | `InMemoryTenantPolicyRepository` | PostgreSQL / OPA / Config Service |
| `IOriginValidator` | Strict URL parsing, CSP injection & spoof defense | `StrictOriginValidator` | Shared across Node & Edge |
| `ICspPolicyEngine` | Per-request nonce & tenant-isolated CSP serialization | `EnterpriseCspPolicyEngine` | Report-Only -> Enforce rollout |
| `IGatewayAuthValidator` | Edge JWT/cookie verification for Gateway mode | `JwtCookieGatewayValidator` | Envoy ext_authz / Kong / NGINX |
| `IUpstreamApiClient` | Server-to-server Bearer token propagation | `HttpUpstreamApiClient` | mTLS / Envoy Service Mesh |
| `ISecurityAuditLogger` | Structured telemetry with secret redaction | `RedactingAuditLogger` | OpenTelemetry / SIEM sink |

---

## 4. Defense-in-Depth Security Controls Implemented

- **OAuth 2.1 Confidential Client + PKCE (S256) + `state` + `nonce`**: Prevents authorization code interception, CSRF, and token substitution.
- **Zero Browser Token Exposure**: In BFF mode, `access_token` and `refresh_token` never enter `localStorage`, `sessionStorage`, or browser memory.
- **Hardened Cookies**: `__Host-bff_sid` (when `COOKIE_SECURE=true` in HTTPS/Kubernetes) with `HttpOnly`, `SameSite=Lax`, `Path=/`, and HMAC-SHA256 signature verified with `crypto.timingSafeEqual`.
- **CSP Injection & Spoof Prevention**: `StrictOriginValidator` rejects `;`, `,`, whitespace, CRLF, `javascript:`, `data:`, opaque `"null"` origins, wildcards `*`, and prefix spoofing (`charts.acme.example.attacker.com`).
- **Fetch Metadata Resource Isolation**: Rejects unexpected `Sec-Fetch-Site: cross-site` API/state-changing requests before session lookup and sets `Vary: Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site, Origin`.
- **Logout Hygiene**: Revokes refresh token at IdP, deletes encrypted session, and sends `Clear-Site-Data: "cookies", "storage", "cache"`.
- **Zero-Trust Kubernetes**: Restricted Pod Security namespace, non-root `readOnlyRootFilesystem`, dropped `ALL` capabilities, and `NetworkPolicy` blocking direct pod access to `downstream-api`.
