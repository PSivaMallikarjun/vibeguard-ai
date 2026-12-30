# Human verification guide

An observed marker only provides a source location. A missing marker can mean
external infrastructure, another language, or a missing implementation. Record
concrete test output, configuration, or a reviewed not-applicable rationale for
each control. Review runtime/production settings independently of source.

| Control | What to verify before attesting |
|---|---|
| Load balancing, reverse proxy, API gateway | Route health, TLS, forwarded-header trust and ingress access; test failover across instances. |
| Rate limiting | Per-user/tenant/IP limits, distributed counters, bounded retries, 429 and Retry-After, login abuse controls. |
| Cache/CDN | Explicit TTL, invalidation on mutation, cache keys including tenant/authorization; never cache private responses publicly. |
| Queue/jobs | Durable queue, bounded retries, dead-letter queue, singleton cron or distributed locking, worker restart recovery. |
| Scaling | Choose horizontal/vertical scaling based on measurements; validate stateless instances, resource limits, bottlenecks, autoscaling. |
| Resilience | Finite connection/read/overall timeouts, jittered exponential backoff, circuit breaker, load shedding, retry budgets. |
| Idempotency | Unique keys + atomic persistence, replay same response, concurrent duplicate test, avoid repeating payments. |
| Secrets | Inject with least privilege from host/secret manager; no real .env in Git or image layers, inspect history, rotate exposures. |
| Auth/authz | Deny by default, validate token issuer/audience/expiry, cookie flags, session revocation, authorize every endpoint. |
| MFA/passkeys/SSO | Verify enrollment, challenge, recovery, replay, federation audience and account linking; test bypass attempts. |
| RBAC/RLS/IDOR/mass assignment | Test cross-tenant reads/writes and guesses of resource IDs; explicitly allow fields, test privilege escalation; validate RLS under app role. |
| Injection | Parameterized SQL, strict command argument allowlists, no shell interpolation; canonicalize paths within authorized directories; regression tests. |
| XSS/CSRF | Context-sensitive output escaping, CSP, trusted sanitization; CSRF token/origin checks for cookie-based mutation. |
| SSRF | URL scheme and destination allowlists, DNS rebinding protection, block internal and metadata ranges, redirect checks, egress controls. |
| Key rotation/audit logs | Demonstrate dual-key transition/revoke old credentials; record actor, operation, timestamp and result; protect logs, redact secrets. |
| Crypto | TLS in transit, managed encryption at rest, password KDF such as Argon2id or suitable bcrypt config, unique salts; no reversible password encryption. |
| Indexes | EXPLAIN with representative data, index critical filters/joins, monitor write overhead. |
| Migrations/normalization | Review FK/unique constraints and normalization or justified denormalization; test migration on staging copy and rollback/forward fix. |
| Pools/replicas | Connection budget across all instances, bounded pool timeouts, replica lag, routing consistency, failover. |
| Soft deletes | Filter deleted records everywhere, uniqueness behavior, retention/restore and privacy deletion. |
| Backup/DR | Restore verified backup, encrypt and isolate copies, set RPO/RTO, document disaster exercise. |
| Health/shutdown | Readiness vs liveness; disconnect dependencies, drain HTTP and queue work on SIGTERM, validate time budget. |
| Docker | Small reviewed base image, non-root, read-only filesystem, no privileged mode, secret-free layers, image scanning. |
| CI/CD/staging | Test protected pipeline, build immutable artifact once, review via branch protection, stage before deploy, prove rollback, isolate secrets. |
| IaC | Review plan/diff, remote state encryption and locking, least privilege, drift detection, no public defaults. |
| Feature flags/API versions | Safe defaults, flag ownership and expiry, backward compatibility contract tests, rollback path. |
| Tests | Unit/integration/E2E, auth/tenant regressions, concurrent/idempotency tests, realistic load and thresholds on authorized staging. |
| Telemetry | Structured redacted logs, metrics, tracing with correlation, error tracking, actionable alerts with runbooks. |
| Errors/status codes | Consistent error envelope, no stack/credential leaks, correct 2xx/4xx/5xx, validate retry behavior. |
| Debug/profiling/memory | Reproduce errors, profile CPU/heap, watch RSS over long test, close handles and cancel tasks. |
| Time/encoding | Use timezone-aware UTC storage, locale/DST boundaries, UTF-8 round trip, correct sorting/collation. |
| Concurrency/async | Test races, locks/transactions, cancellation, bounded concurrency, nonblocking async IO, no shared mutable state hazards. |
| Accessibility/mobile | Keyboard/focus, labels, screen reader, semantic HTML, color contrast, mobile viewport and touch targets; automated + human checks. |
| Cost/debt/docs | Budgets, per-request cost/usage, runaway retry protection, ownership/backlog, review official library docs, read complete error messages. |

## Evidence quality
Record artifact ID, timestamp, environment, expected and actual behavior,
responsible reviewer and remediation ticket. A screenshot or grep match without
a behavior test is weak evidence. Store private logs separately.
