# BFF vs. API Gateway Stress Test & Behavioral Evaluation

- **Runtime**: Node.js `v25.7.0` (loopback HTTP, `AUDIT_LOG_SILENT=true`, `RATE_LIMIT_MAX_REQUESTS=500000` for throughput tiers)
- **Script**: [`scripts/stress-test-bff-vs-gateway.ts`](file:///Users/techiewithbeard/Downloads/vishnu-portfolio/BFF/scripts/stress-test-bff-vs-gateway.ts) (`npm run stress:test`)
- **Zero Errors**: `0` failed responses across all `12,800` benchmarked requests (`8,000` Session+CSP + `4,800` Downstream Proxy).

---

## 1. Throughput Comparison (Requests / sec)

### Scenario A: Session Validation + Dynamic Tenant CSP (`2,000` reqs/tier)
```mermaid
xychart-beta
    title "Session + Dynamic CSP Throughput (RPS)"
    x-axis ["C=10", "C=25", "C=50", "C=100"]
    y-axis "Requests / sec" 0 --> 15000
    bar "BFF (HMAC + AES-GCM + Nonce)" [10734, 13057, 13296, 12299]
    bar "Gateway (ES256 JWKS + CSP)" [10564, 12839, 13048, 12703]
```

### Scenario B: Authenticated Downstream API Proxy (`1,200` reqs/tier)
```mermaid
xychart-beta
    title "Downstream Proxy Throughput (RPS)"
    x-axis ["C=10", "C=25", "C=50", "C=100"]
    y-axis "Requests / sec" 0 --> 9000
    bar "BFF Proxy" [6763, 7822, 7843, 7739]
    bar "Gateway Proxy" [7041, 7434, 7260, 7587]
```

---

## 2. Measured Latency Percentiles & Throughput

### Scenario A: Session + Tenant CSP (`GET /api/bff/session` vs `GET /api/gateway/session`)

| Concurrency | BFF RPS | BFF p50 (ms) | BFF p95 (ms) | BFF p99 (ms) | Gateway RPS | Gateway p50 (ms) | Gateway p95 (ms) | Gateway p99 (ms) |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **10** | 10,733.6 | 0.81 | 1.66 | 2.21 | 10,563.8 | 0.82 | 1.43 | 3.40 |
| **25** | 13,056.5 | 1.73 | 3.57 | 4.23 | 12,838.7 | 1.79 | 3.34 | 3.54 |
| **50** | 13,295.9 | 3.26 | 6.18 | 22.25 | 13,047.9 | 3.43 | 5.17 | 16.68 |
| **100** | 12,299.0 | 4.43 | 8.70 | 136.99 | 12,702.5 | 5.51 | 11.45 | 87.41 |

### Scenario B: Downstream Proxy (`GET /api/bff/dashboard` vs `GET /api/gateway/proxy/dashboard`)

| Concurrency | BFF RPS | BFF p50 (ms) | BFF p95 (ms) | BFF p99 (ms) | Gateway RPS | Gateway p50 (ms) | Gateway p95 (ms) | Gateway p99 (ms) |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **10** | 6,762.5 | 1.32 | 2.56 | 3.59 | 7,041.4 | 1.28 | 1.89 | 3.68 |
| **25** | 7,822.3 | 2.92 | 5.07 | 6.24 | 7,434.3 | 2.96 | 5.39 | 9.07 |
| **50** | 7,843.1 | 5.76 | 9.33 | 16.61 | 7,259.7 | 6.31 | 9.30 | 12.04 |
| **100** | 7,738.6 | 10.56 | 14.96 | 79.67 | 7,587.2 | 13.21 | 14.69 | 16.09 |

### Scenario C: Rate Limiter Burst (`220` concurrent requests vs `180/min` limit)
- `200 OK`: **180**
- `429 RATE_LIMIT_EXCEEDED`: **40**
- Network/transport errors: **0**
- Peak process memory after full suite: `378 MB` RSS / `133.3 MB` heapUsed.

---

## 3. How Both Behave Under Stress (Engineering Evaluation)

1. **Median Latency & Crypto Cost**:
   - **BFF** verifies an HMAC-SHA256 cookie and decrypts AES-256-GCM in memory, which is faster at median (`p50`: `4.43ms` vs `5.51ms` at `C=100` in Scenario A; `10.56ms` vs `13.21ms` at `C=100` in Scenario B) because **Gateway** performs asymmetric ES256 ECDSA verification at the edge **and** `downstream-api` performs ES256 verification again.
2. **Tail Latency (`p99`) & GC Pressure**:
   - At `C=100`, **BFF** shows higher `p99` spikes (`136.99ms` vs `87.41ms` in Scenario A; `79.67ms` vs `16.09ms` in Scenario B) due to AES-256-GCM buffer + JSON deserialization allocations on every request, whereas **Gateway** allocates fewer per-request session buffers.
3. **Production Scaling Caveat (In-Memory vs Redis)**:
   - This benchmark uses `EncryptedInMemorySessionStore`. In a multi-replica Kubernetes cluster using [`RedisSessionStore`](file:///Users/techiewithbeard/Downloads/vishnu-portfolio/BFF/packages/core/src/security/session-store.ts#L179), BFF adds a sub-millisecond Redis RTT (`~0.3–1.0ms`) per request, whereas a stateless JWT-cookie Gateway avoids central session store hops (trading off instant session revocation and per-request CSP script nonces).
4. **TCP Listen Backlog Finding**:
   - During initial testing on macOS (`kern.ipc.somaxconn=128`), firing `200+` simultaneous unpooled TCP SYN requests overflowed the kernel accept queue (`ECONNRESET`), underscoring why Kubernetes deployments sit behind an Ingress/Envoy connection-pooling proxy with keep-alive enabled.
