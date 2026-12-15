# Design document

## Architecture

The service is a modular monolith. That shape keeps the assignment deployable as one small Go process while preserving boundaries that can later become services. Each business domain follows handler → service → repository. Handlers own HTTP decoding/encoding, services own validation and policy, and repositories own PostgreSQL statements. Dependency wiring lives in `cmd/api`; domain services depend on interfaces so core behavior can be tested without a database.

Go's standard `http.ServeMux` provides method-aware routes and path parameters without another routing dependency. `pgxpool` supplies bounded PostgreSQL pooling. A common middleware chain adds request IDs, structured access logs, security headers, panic recovery, JWT authentication, tenant boundary enforcement, and permission checks. Errors are deliberately stable and do not expose database details.

The schema separates global identity (`users`) from organization membership (`user_tenants`). Email/password therefore belongs to one human account, while display name, status, soft deletion, roles, and sessions are scoped to a tenant. This both supports one user in multiple organizations and avoids a tenant admin changing or deleting another tenant's profile.

## Tenant isolation

The signed access token contains `sub` (user ID) and `tid` (tenant ID). Tenant middleware compares `tid` with the route's `{tenantID}` before loading permissions; a mismatch returns `404`. Services repeat the comparison as defense in depth, and tenant repositories always predicate queries by `tenant_id`. No tenant ID is accepted from a body or query string as authorization context.

Database constraints provide a second boundary. `user_tenant_roles` references both `(tenant_id, user_id)` and `(tenant_id, role_id)`, so a role from tenant A cannot be assigned to a membership in tenant B. The same composite membership key scopes refresh tokens. Tenant-first indexes serve common lists and permission checks. Cross-tenant tests assert that the middleware never reaches authorization/repository work on a mismatched route and that repository reads return no rows.

The deliberate `404` response hides whether a foreign tenant or resource exists. `401` is reserved for absent, invalid, expired, or wrong-type tokens; `403` means a valid tenant-scoped identity lacks a required permission.

## RBAC and token design

Permissions use a small global `resource:action` catalog. Roles belong to a tenant, roles map many-to-many to permissions, and memberships map many-to-many to roles. Middleware resolves the union of permission codes for an active user in an active tenant. Results are cached by `tenant:user` for a short TTL. Assignment changes invalidate that user, while permission/role or tenant-status changes invalidate the tenant's cache entries.

Passwords use bcrypt cost 12 and a basic strength policy. Access tokens are HMAC-SHA256 JWTs with a short default life of 15 minutes. Refresh tokens are also tenant-scoped JWTs, defaulting to seven days. The database stores only a SHA-256 digest plus the JWT ID, not the bearer token. Refresh is one-time: a transaction revokes the current row, creates the replacement, and links them. Reuse, revocation, expiry, tenant suspension, user suspension, or membership deletion rejects rotation. Soft deletion also revokes active refresh tokens. Production deployments should add login rate limits and can add a token-family revocation column for automated theft detection.

## Audit and scaling

Successful login, tenant changes, user lifecycle operations, role changes, permission replacement, and assignment changes emit append-only audit rows containing tenant, actor, action, target, time, optional metadata, and IP. Tenant/time and actor/time indexes support review. Bootstrap creation is audited inside its transaction. Other events currently write immediately after the business operation. At larger scale, the next step is a transactional outbox so the mutation and audit intent commit atomically, followed by asynchronous delivery to immutable storage or a SIEM.

High-volume paths use tenant-leading partial or composite indexes, key constraints, paginated reads capped at 100, short transactions, and a configurable connection pool. Stateless API replicas can scale horizontally. The in-process permission cache avoids a database query on every protected request but is intentionally simple; a multi-replica deployment should use Redis or broadcast invalidations. Large audit tables should be time-partitioned, archived, and given a retention policy. Search beyond prefix matching could use PostgreSQL trigram indexes or a search service.

## Trade-offs and next steps

The public tenant-registration endpoint avoids inventing a platform-admin model not requested by the brief. Existing account emails require the account password before becoming the first administrator of another tenant. Adding existing users to an established tenant is admin-driven; a production system would normally create expiring email invitations instead.

This submission uses one shared schema because it is operationally simple and makes shared users natural. It relies on application predicates plus constraints rather than PostgreSQL row-level security; RLS would be a valuable extra defense once every connection reliably sets a transaction-local tenant variable. Other next steps are MFA, password reset/email verification, refresh-token family theft detection, rate limiting, an outbox, Redis-backed permissions, cursor pagination for very large tables, and CI that starts PostgreSQL and runs migrations plus integration tests on every change.
