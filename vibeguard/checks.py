"""Static indicators are not proofs of operational controls."""
import re
from .core import Inventory, make_finding as F

# Each control is independently surfaced, including unknowns. Matching a marker
# is evidence of implementation intent, not proof of enforcement.
CONTROLS = {
"architecture": [
("load-balancing","Load balancing / reverse proxy / API gateway",r"proxy_pass|loadBalancer|kind: Ingress|api.gateway|traefik|haproxy"),
("rate-limit","Rate limiting / brute-force limits",r"rate.?limit|slowapi|throttl"),
("cache-cdn","Caching / CDN / cache invalidation",r"redis|cache-control|cache.invalidate|cloudfront|cdn"),
("queue","Message queues / background and cron jobs",r"celery|bullmq|rabbitmq|kafka|cron|backgroundtasks|hangfire"),
("scale","Horizontal / vertical scaling; stateless services",r"HorizontalPodAutoscaler|replicas:|autoscal|session.store"),
("resilience","Circuit breakers / backoff / timeouts",r"circuit.?breaker|tenacity|exponential.backoff|timeout\s*[=:]|retry"),
("idempotency","Idempotency / duplicate request handling",r"idempoten|deduplication"),
],
"security":[
("secrets","Environment variables and secrets management",r"os\.environ|os\.getenv|process\.env|secretmanager|keyvault|vault"),
("auth","Authentication and authorization",r"authenticate|authorization|require.auth|jwt|oauth|passport|Identity"),
("mfa","2FA / passkeys / SSO",r"totp|webauthn|passkey|saml|oidc|mfa"),
("access-control","RBAC / row-level security / IDOR / mass assignment",r"row.level.security|CREATE POLICY|enable row level|rbac|permission|authorize|allowed_fields"),
("injection","SQL injection / command injection / path traversal prevention",r"parameterized|bindparam|safe_join|shell\s*=\s*False|prepared.statement|resolve\("),
("browser","XSS / CSRF protection",r"csrf|content-security-policy|sanitize|helmet"),
("ssrf","SSRF controls / URL allowlisting",r"allowlist|allowed.hosts|is_private|is_loopback"),
("rotation","API key rotation and audit logging",r"rotate.key|key.rotation|audit.log|audit_event"),
("crypto","Encryption / password hashing and salting",r"argon2|bcrypt|scrypt|pbkdf2|AESGCM|encrypt"),
],
"database":[
("index","Database indexing and query plans",r"CREATE\s+(UNIQUE\s+)?INDEX|db_index|@@index|EXPLAIN"),
("migration","Versioned migrations and normalization",r"alembic|migration|foreign key|references\s+\w+"),
("pool","Connection pooling / read replicas",r"pool_size|poolsize|connectionpool|read.replica|pgbouncer"),
("delete","Soft deletes / retention",r"deleted_at|soft.delete|retention"),
("backup","Backups / restore / disaster recovery",r"pg_dump|backup|restore|disaster.recovery"),
("health","Health checks / graceful shutdown",r"healthcheck|/health|readinessProbe|livenessProbe|SIGTERM|graceful.shutdown"),
],
"devops":[
("docker","Container build / Docker",r"^FROM\s|docker compose|kind: Deployment"),
("cicd","CI/CD, staging, release rollback / code review",r"workflow_dispatch|pull_request|staging|rollback|CODEOWNERS"),
("iac","Infrastructure as Code",r"terraform|resource\s+\"|cloudformation|pulumi|bicep"),
("flags","Feature flags and API versioning",r"feature.flag|launchdarkly|/api/v[0-9]+"),
("tests","Automated / load testing",r"pytest|describe\(|@Test|playwright|k6|unittest"),
("telemetry","Structured logging / monitoring / error tracking / traces / alerts",r"opentelemetry|prometheus|sentry|structlog|logging\.|alertmanager|trace_id"),
],
"quality":[
("errors","Error handling / HTTP status codes",r"try:|catch\s*\(|exception_handler|status_code|res\.status"),
("debug","Debugging / profiling / memory leak checks",r"profil|tracemalloc|heapdump|debugger"),
("time","Time zones / character encoding",r"timezone|zoneinfo|utc|utf-8|utf8"),
("concurrency","Concurrency / async-await",r"async\s+def|async\s+function|await\s|mutex|lock\("),
("a11y","Accessibility / mobile responsiveness",r"aria-|alt=|@media|viewport|accessibility"),
("cost","Cost monitoring / technical debt / documentation",r"budget|cost.alert|technical.debt|TODO|runbook|README"),
]}
# High-confidence unsafe constructs are still findings, not claims of exploitability.
PATTERNS = [
("SECRET_LITERAL","security","high",r"""(?:api[_-]?key|secret[_-]?key|client[_-]?secret|password|access[_-]?token)\s*[:=]\s*["']([^"']{12,})["']""",r"\.(py|js|jsx|ts|tsx|go|cs|java|json|yml|yaml|toml)$","Possible hard-coded credential; rotate if real and use injected secrets."),
("SHELL_TRUE","security","high",r"shell\s*=\s*True",r"\.py$","Avoid shell execution; use an argument vector and validate input."),
("EVAL","security","high",r"\b(eval|exec)\s*\(",r"\.(py|js|jsx|ts|tsx)$","Avoid dynamic code evaluation; replace with explicit parsing."),
("SQL_INTERPOLATION","security","high",r"execute\s*\(\s*(?:f['\"]|['\"].*\+|\x60)",r"\.(py|js|ts)$","Use parameterized SQL and review untrusted input."),
("XSS_SINK","security","medium",r"dangerouslySetInnerHTML|\.innerHTML\s*=",r"\.(js|jsx|ts|tsx|vue)$","Review output encoding and sanitize untrusted HTML."),
("TLS_DISABLED","security","high",r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false",r"\.(py|js|ts)$","Enable certificate validation."),
("DEBUG_ENABLED","security","medium",r"debug\s*=\s*True|DEBUG\s*=\s*true",r"\.(py|env|yml|yaml)$","Disable debug mode in production."),
("CORS_WILDCARD","security","medium",r"allow_origins\s*=\s*\[\s*['\"]\*|Access-Control-Allow-Origin.*\*",r".*","Restrict browser origins to approved domains."),
("UNBOUNDED_HTTP","architecture","medium",r"requests\.(get|post|put|patch|delete)\s*\((?!.*timeout\s*=)",r"\.py$","Review request timeout; multiline calls may already provide one."),
("BLOCKING_ASYNC","quality","medium",r"\btime\.sleep\(",r"\.py$","Review blocking calls in asynchronous execution paths."),
("DOCKER_LATEST","devops","medium",r"^FROM\s+\S+:latest\b",r"Dockerfile","Pin reviewed image versions/digests."),
("DOCKER_PRIVILEGED","devops","high",r"privileged:\s*true",r"\.(yml|yaml)$","Avoid privileged containers."),
("BROAD_SELECT","database","low",r"SELECT\s+\*\s+FROM",r"\.(sql|py|js|ts|cs)$","Review query projection and indexes."),
]

def audit(inv: Inventory, categories=None):
    selected=set(categories or CONTROLS)
    result=[]; code_paths=r"\.(py|js|jsx|ts|tsx|go|java|cs|rb|php|sql|yaml|yml|json|toml|tf|html|css|vue|rs|sh)$|Dockerfile$|Caddyfile$"
    for category, controls in CONTROLS.items():
        if category not in selected: continue
        for key,label,pattern in controls:
            hits=list(inv.matches(pattern,code_paths))
            path,line=hits[0] if hits else ("",0)
            result.append(F("CONTROL-"+key,category,"info","observed" if hits else "review_required",
                label,"Verify actual configuration, runtime behavior and evidence; a textual marker is not a pass.",path,line))
    for key,category,severity,pattern,paths,advice in PATTERNS:
        if category not in selected: continue
        for path,line in list(inv.matches(pattern,paths))[:100]:
            result.append(F(key,category,severity,"finding","Potential unsafe pattern",advice,path,line))
    if inv.truncated or inv.skipped:
        result.append(F("INVENTORY_LIMIT","quality","medium","review_required",f"Inventory incomplete: skipped={inv.skipped}, capped={inv.truncated}","Inspect omitted files separately."))
    return result
