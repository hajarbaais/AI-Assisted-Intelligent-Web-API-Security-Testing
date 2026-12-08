# ShopAI - vulnerable lab app: backend features (Member A, Sprint 0 design)

ShopAI is **our own** vulnerable e-shop. Because we seed every flaw, we have an exact
ground truth and can demo each WARDEN module live (plan section 6.1). Member A owns
the backend flaws below; Member B owns the AI assistant (RAG + tools) and its flaws.
Built in Sprints 5-6; this page fixes the design now so both members agree on it.

## Roles and data

- Roles: `anonymous`, `user` (alice, bob), `premium` (carol), `admin` (admin1); two tenants
  (`tenant-a`, `tenant-b`) to test cross-tenant access.
- Objects: products, baskets, orders, invoices (PDF), coupons, reviews, support tickets.
- Auth: JWT (HS256) in `Authorization: Bearer`; refresh token in a cookie.
- Every flaw has a **switch** (`SHOPAI_SECURE_<ID>=1`) so the same test can run on the fixed
  version: this is how we measure false positives.

## Seeded flaws (backend)

| ID | Feature | Seeded flaw | Category | WSTG / API | Expected WARDEN module |
|---|---|---|---|---|---|
| SA-BOLA-01 | `GET /api/orders/{id}` | no ownership check, sequential IDs | access_control | ATHZ-04 / API1 | multi-role differential (S4) |
| SA-BOLA-02 | `GET /api/invoices/{uuid}.pdf` | invoice of another tenant readable | access_control | ATHZ-04 / API1 | differential (S4) |
| SA-BFLA-01 | `POST /api/admin/refunds` | only hidden in UI, no role check | access_control | ATHZ-02 / API5 | differential (S4) |
| SA-MASS-01 | `PATCH /api/users/me` | accepts `role` and `tenant_id` fields | access_control | ATHZ-03 / API3 | mass assignment (S4) |
| SA-JWT-01 | login | HS256 secret is a dictionary word | access_control | SESS-10 / API2 | JWT plugin (S4) |
| SA-RACE-01 | `POST /api/coupons/redeem` | one-time coupon, check-then-update without lock | race | BUSL-07 / API6 | single-packet race (S5) |
| SA-LOGIC-01 | basket | negative quantity accepted, total goes down | web_vulns | BUSL-01 | logic module (S5) |
| SA-LOGIC-02 | checkout (3 steps) | step 3 "confirm" works without step 2 "pay" | web_vulns | BUSL-06 / API6 | workflow abuse (S5) |
| SA-SQLI-01 | `GET /api/products?sort=` | sort column concatenated in SQL | web_vulns | INPV-05 | SQLi plugin (S3) |
| SA-XSS-01 | product reviews | stored XSS in review text | web_vulns | INPV-02 | XSS plugin (S3) |
| SA-SSRF-01 | `POST /api/profile/avatar-url` | server fetches any URL (cloud metadata) | web_vulns | INPV-19 / API7 | SSRF + OAST (S3) |
| SA-RESET-01 | password reset | link built from the `Host` header (poisoning) | web_vulns | ATHN-09 | auth module (S4) |
| SA-RATE-01 | `POST /api/login` | no rate limit, no lockout | api_vulns | ATHN-03 / API4 | rate test (S3, budgeted) |
| SA-INV-01 | `/api/v1/*` | old API version still live without auth checks | api_vulns | INFO-06 / API9 | inventory diff (S2) |
| SA-CONF-01 | deployment | `/.env` and `/actuator/env`-like debug route exposed | recon | CONF-04 / CONF-05 | `recon.exposed_files` (S1, done) |
| SA-CONF-02 | headers | permissive CORS with credentials | recon | CLNT-07 | `recon.security_headers` (S1, done) |

## Chains to demo (Sprint 5)

1. SA-SSRF-01 -> internal admin API -> SA-BFLA-01 refund: SSRF to account takeover.
2. SA-MASS-01 (`tenant_id`) + SA-BOLA-02: read invoices of the other tenant.
3. SA-JWT-01 weak secret -> forge an admin token -> SA-BFLA-01.

## Ground truth

When ShopAI is built, this table becomes `lab/ground_truth/shopai.yaml` (same format as the other
targets), plus the AI assistant flaws written by Member B.
