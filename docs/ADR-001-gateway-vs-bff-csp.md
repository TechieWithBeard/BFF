# ADR-001: Static CSP vs API Gateway Dynamic CSP vs BFF Pattern

- **Status**: Accepted
- **Scope**: Multi-tenant React 19 & Angular 22 web applications embedding client-specific partner `<iframe>` widgets.

## Context

Each enterprise client (`client-a`, `client-b`) has a confidential list of allowed iframe partner domains. We must enforce `Content-Security-Policy` (`frame-src` and `frame-ancestors`) per authenticated client without exposing Client A's allowed domains to Client B.

## Decision Matrix

| Evaluation Criterion | Approach 1: Static Merged CSP | Approach 2: API Gateway Dynamic CSP | Approach 3: BFF Pattern (Recommended) |
| :--- | :--- | :--- | :--- |
| **Cross-Tenant Domain Privacy** | **Fails** — leaks all clients in every response header | **Passes** — header set per authenticated tenant | **Passes** — header set per authenticated tenant |
| **Per-Request Script Nonces (`'nonce-...'`)** | Impossible (static) | Hard — requires HTML body buffering/rewriting at proxy | **Native** — BFF owns HTML/shell rendering context |
| **Token Confidentiality in Browser** | N/A (usually SPA public client in `localStorage`) | Medium — edge JWT cookie often stateless, harder instant revocation | **Highest** — opaque `HttpOnly` cookie + AES-256-GCM server token vault |
| **API Aggregation & Tailoring** | None | Limited (infrastructure proxy) | **Native** — tailored per React / Angular UX |
| **Infrastructure Coupling** | Low | **High** — Ingress/Gateway must know tenant DB & app CSP semantics | **Decoupled** — frontend team owns BFF; Gateway stays generic L7 routing |
| **Operational Footprint** | Minimal | Low (reuses existing Gateway) | Moderate (requires BFF pods + Redis session store at scale) |

## Decision

Adopt the **Backend-for-Frontend (BFF)** architecture for security-critical, multi-tenant web applications requiring strict tenant CSP isolation, per-request script nonces, instant session revocation, and zero browser token exposure. Retain **API Gateway** at the Kubernetes Ingress edge for TLS termination, WAF, rate limiting, and coarse L7 routing in front of the BFF.

## When API Gateway Dynamic CSP Is Still Appropriate

Choose the **API Gateway** approach when serving legacy static SPAs from an immutable CDN/S3 bucket where modifying HTML responses is infeasible, hash-based `script-src` suffices without per-request nonces, and an existing edge `ext_authz` service already resolves tenant metadata.
