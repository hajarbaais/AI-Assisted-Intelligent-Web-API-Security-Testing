# Target vulnerability classes mapped to OWASP WSTG (Member A, Sprint 0)

Each WARDEN check is tagged with its WSTG v4.2 ID, so the report can show which
part of WSTG is covered (plan section 3.1). Status: **done** = implemented and
tested, otherwise the sprint where it is planned.

Legend: **Top 10** = OWASP Top 10 2021, **API** = OWASP API Security Top 10 2023.

## Information gathering and configuration (Sprint 1 - recon)

| Vulnerability class | WSTG | CWE | Top 10 / API | WARDEN plugin | Status |
|---|---|---|---|---|---|
| Live hosts, entry points | INFO-04, INFO-06 | - | - | `recon.http_probe`, `recon.js_harvest` | done |
| Subdomains of a wildcard scope | INFO-04 | - | API9 | `recon.subdomains` (subfinder) | done |
| Web server / framework fingerprint | INFO-02, INFO-08, INFO-09 | 200 | A05 | `recon.fingerprint` | done |
| Version banners in headers | INFO-02 | 200 | A05 | `recon.fingerprint` | done |
| WAF / CDN in front of the app | INFO-10 | - | - | `recon.waf` | done |
| Metafiles (robots, sitemap, security.txt) | INFO-03 | - | - | `recon.exposed_files` | done |
| Exposed API docs (Swagger/OpenAPI, GraphiQL) | INFO-03, CONF-05 | 200 | API9 | `recon.exposed_files`, `recon.fingerprint` | done |
| Secrets and endpoints in JavaScript | INFO-05 | 798, 540 | A07 | `recon.js_harvest` | done |
| Backup / unreferenced files (.git, .env, dumps) | CONF-04 | 527, 538 | A05 | `recon.exposed_files` | done |
| Directory listing | CONF-04 | 548 | A05 | `recon.exposed_files` | done |
| Admin / debug interfaces (actuator, server-status) | CONF-05 | 215 | A05 | `recon.exposed_files` | done |
| HSTS missing | CONF-07 | 319 | A05 | `recon.security_headers` | done |
| CSP / nosniff / referrer policy | CONF-12 | 693 | A05 | `recon.security_headers` | done |
| Weak TLS (old protocols, weak ciphers, bad cert) | CRYP-01 | 327, 295, 298 | A02 | `recon.tls` | done |
| Cookie attributes (HttpOnly, Secure, SameSite) | SESS-02 | 614, 1004 | A05 | `recon.security_headers` | done |
| CORS misconfiguration | CLNT-07 | 942 | A05 | `recon.security_headers` | done |
| Clickjacking | CLNT-09 | 1021 | A05 | `recon.security_headers` | done |
| HTTP methods (TRACE, PUT...) | CONF-06 | 650 | A05 | `recon.http_methods` | S2 |
| Error handling / stack traces | ERRH-01, ERRH-02 | 209 | A05 | `web.error_handling` | S3 |

## Input validation (Sprint 3)

| Vulnerability class | WSTG | CWE | Top 10 / API | Planned plugin |
|---|---|---|---|---|
| SQL injection (error, boolean, time, OOB) | INPV-05 | 89 | A03 / API8 | `web.sqli` + sqlmap wrapper |
| NoSQL injection | INPV-05 | 943 | A03 | `web.nosqli` |
| Reflected / stored XSS | INPV-01, INPV-02 | 79 | A03 | `web.xss` + dalfox wrapper |
| DOM XSS | CLNT-01 | 79 | A03 | `web.xss_dom` (Playwright) |
| Server-side template injection | INPV-18 | 1336 | A03 | `web.ssti` |
| OS command injection | INPV-12 | 78 | A03 | `web.cmdi` |
| Path traversal / file inclusion | ATHZ-01, INPV-11 | 22, 98 | A01 | `web.traversal` |
| SSRF | INPV-19 | 918 | A10 / API7 | `web.ssrf` (OAST proof) |
| XXE | INPV-07 | 611 | A05 | `web.xxe` (OAST proof) |
| Open redirect | CLNT-04 | 601 | A01 | `web.open_redirect` |
| Unrestricted file upload | BUSL-08, BUSL-09 | 434 | A04 | `web.file_upload` |
| HTTP request smuggling | INPV-15 | 444 | A05 | (could) |

## Authentication, sessions, authorization (Sprints 2 and 4)

| Vulnerability class | WSTG | CWE | Top 10 / API | Planned plugin |
|---|---|---|---|---|
| User enumeration | IDNT-04 | 204 | A07 / API2 | `auth.user_enum` |
| Missing brute-force protection | ATHN-03 | 307 | A07 / API4 | `auth.rate_limit` (budgeted) |
| Weak password reset | ATHN-09 | 640 | A07 | `auth.reset` |
| JWT attacks (alg none, weak key, kid/jku, key confusion) | SESS-10 | 347, 321 | A07 / API2 | `access.jwt` |
| Session fixation / logout not invalidating | SESS-03, SESS-06 | 384, 613 | A07 | `auth.session` |
| CSRF | SESS-05 | 352 | A01 | `web.csrf` |
| OAuth2 / OIDC flaws (redirect_uri, state, PKCE) | ATHZ-05 | 601, 352 | A07 | `auth.oauth` |
| BOLA / IDOR | ATHZ-04 | 639 | A01 / API1 | `access.differential` |
| BFLA (admin function as user) | ATHZ-02 | 285 | A01 / API5 | `access.differential` |
| BOPLA / mass assignment | ATHZ-03 | 915, 213 | A01 / API3 | `access.mass_assignment` |

## Business logic, APIs, GraphQL (Sprints 2, 4, 5)

| Vulnerability class | WSTG | CWE | Top 10 / API | Planned plugin |
|---|---|---|---|---|
| Workflow step skipping / replay | BUSL-06 | 841 | A04 / API6 | `logic.workflow` |
| Negative / boundary values | BUSL-01 | 840 | A04 | `logic.values` |
| Race conditions / limit overrun | BUSL-07 | 362 | A04 / API6 | `race.single_packet` |
| GraphQL introspection, batching, depth | APIT-01 | 200, 770, 674 | API4 / API8 | `api.graphql` |
| Improper inventory (old API versions, shadow endpoints) | INFO-06 | 1059 | API9 | `api.inventory` |
| Unsafe consumption of third-party APIs | - | 20 | API10 | (could) |

The LLM-app module (OWASP LLM Top 10 2025) is owned by Member B and mapped in the plan, section 4.1.
