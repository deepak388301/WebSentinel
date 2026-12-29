# Threat Model — WebSentinel

Last reviewed: 2026-12-28

This is a qualitative model of WebSentinel's own security boundaries. It is
not a penetration-test report or a guarantee that every vulnerability has
been found.

## System overview

WebSentinel is a Flask reverse proxy. It inspects incoming traffic, records
requests and findings, blocks selected requests, and forwards other requests
to an administrator-configured upstream. The authenticated dashboard and API
are hosted under `/websentinel/`. Data is stored in SQLite or PostgreSQL.

### Assets

| Asset | Sensitivity and handling |
|---|---|
| Request records | May contain client IPs, URLs, headers, cookies, user-agent strings, and request bodies. These can contain credentials or personal data; the application does not redact all such values before persistence. |
| Incidents | Include detector evidence, attack classifications, and recommendations. |
| Admin session | A signed Flask session cookie grants dashboard access. |
| Admin credentials and session key | The configured password is hashed in app configuration; `WEBSENTINEL_SECRET_KEY` signs session cookies and must remain private. |
| Target configuration | Upstream URLs may identify internal services. Target management is admin-only; private targets are permitted intentionally. |
| Alerting credentials | Gmail OAuth credential and token files can authorize sending mail and must be protected. |
| Database and environment | Contain operational records and secrets; protect the database, `.env`, and deployment environment from untrusted access. |

### Trust boundaries

1. **Client to proxy:** Treat paths, query strings, headers, cookies, and
   bodies as untrusted. Client-supplied forwarding headers are ignored unless
   `WEBSENTINEL_TRUST_PROXY=true`.
2. **Proxy to upstream:** The proxy rewrites client-IP forwarding headers and
   strips hop-by-hop headers. Upstream response bodies are forwarded. Backend
   `Location` headers are rewritten to the proxy; unrelated external
   destinations are left unchanged.
3. **Administrator to dashboard:** `/websentinel/login` is public and
   `/websentinel/logout` clears the current session; other dashboard pages and
   APIs require an authenticated session. CSRF protection is enabled by
   default and can be disabled with `WTF_CSRF_ENABLED=false`.
4. **Application to database and OAuth files:** These are trusted deployment
   resources. Anyone with database or filesystem access can read or alter
   sensitive state.

## STRIDE summary

| Threat | Current controls | Residual risk |
|---|---|---|
| **Spoofing — client IP** | `get_client_ip()` uses the socket peer by default. With `WEBSENTINEL_TRUST_PROXY=true`, it uses the right-most `X-Forwarded-For` value. | Trusted-proxy mode assumes the configured proxy appends a genuine client address and that untrusted clients cannot connect around it. Dashboard login throttling uses the socket peer directly. |
| **Spoofing — admin session** | Flask signs session cookies; the app fails to start without `WEBSENTINEL_SECRET_KEY`. Cookies are HTTP-only and `SameSite=Lax`; `Secure` is enabled only when `WEBSENTINEL_SSL=true`. | A leaked key permits session forgery. Without TLS termination and the secure-cookie setting, cookies may traverse an unencrypted network. |
| **Tampering — dashboard state** | Dashboard state-changing routes require login and CSRF protection by default. Target URLs are validated for scheme/host and reject embedded credentials. | CSRF can be disabled by configuration. An administrator may intentionally configure a private/internal upstream. Database or filesystem access bypasses application controls. |
| **Tampering — records and audit trail** | Application writes use the ORM and schema migrations. | There is no tamper-evident audit chain; a database administrator can alter or delete records. |
| **Repudiation** | Requests and incidents are persisted with timestamps and associated metadata. Target-management actions emit sanitized log messages. | There is no complete immutable audit trail for all administrator actions, and stored records or ordinary logs are not cryptographically tamper-evident. |
| **Information disclosure** | Dashboard routes require login; upstream connection failures return a generic 502 page while details are logged server-side. | Request headers and bodies may contain secrets or personal data and are stored without comprehensive redaction. Restrict database/log access and configure retention appropriately. |
| **Denial of service** | Flask's request-size limit defaults to 1 MiB (`WEBSENTINEL_MAX_BODY_SIZE`). Gzip bodies are decompressed with a 4 MiB output cap; larger bodies are forwarded compressed. Proxy request throttling is configurable and in-memory. | The decompressor allows at most one byte over the inspection cap to detect overflow. The in-memory rate limiter is process-local and IP rotation or multiple workers can weaken its effectiveness. Detector regexes and export/query workloads have not been exhaustively load-tested. |
| **Elevation of privilege** | Dashboard operations require the admin session; admin passwords are hashed with Werkzeug's password-hashing helper. | A compromised admin credential or session grants broad dashboard and target-management access. Use a strong password, protect the session key, and do not expose the database. |

## Important behavior and assumptions

- WebSentinel does not terminate TLS itself. Put it behind a correctly
  configured TLS-terminating proxy and set `WEBSENTINEL_SSL=true` when the
  client-facing connection is HTTPS.
- Login throttling and the proxy rate limiter are distinct controls. The
  proxy's in-memory limiter is a temporary throttle, not a distributed
  anti-DDoS system.
- Detection is heuristic, not exhaustive. For gzip bodies whose expanded
  content exceeds `MAX_BODY_BYTES`, the proxy forwards the original compressed
  body and rule detectors do not inspect the expanded content. Decompression
  is capped during processing rather than after fully expanding the body.
- An administrator-configured upstream is trusted as a destination choice,
  but its response is not trusted as browser navigation: backend redirects
  are rewritten where they match the configured target.
- The upstream application's own vulnerabilities are outside WebSentinel's
  control. WebSentinel also cannot provide protection when traffic bypasses
  the proxy.

## Operational mitigations

1. Use a strong, unique admin password and a high-entropy secret key.
2. Terminate TLS in front of WebSentinel and enable secure session cookies.
3. Keep the database, environment files, logs, and Gmail OAuth files private.
4. Configure retention to limit how long request data is stored.
5. Enable trusted-proxy mode only when the network path and proxy header
   behavior match its assumptions.
6. Test only deployments you own or are authorized to assess; report
   vulnerabilities privately as described in [SECURITY.md](../SECURITY.md).
