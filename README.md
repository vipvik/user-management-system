# Multi-Tenant User Management System

A tenant-isolated user management API built with Go 1.22 and PostgreSQL 16. It supports users shared across organizations, tenant-local profiles and lifecycle, RBAC, short-lived JWT access tokens, rotating JWT refresh tokens, soft deletion, and audit logs.

## Run locally

The quickest path is Docker Compose:

```bash
docker compose up --build
```

PostgreSQL runs the schema migration and optional demo seed on the first startup. The API is available at `http://localhost:8080`; readiness is exposed at `/health/ready`, and the OpenAPI document is served at `/openapi.yaml`.

Demo credentials:

```text
tenant code: demo
email:       admin@example.com
password:    Admin12345!
```

If an old database volume already exists after a migration change, apply the migration manually or recreate the development volume with `docker compose down -v` (this deletes local container data).

### Run without Docker

Requirements: Go 1.22+, PostgreSQL 15+, and `psql`.

```bash
createdb ums
export DATABASE_URL='postgres://ums:ums@localhost:5432/ums?sslmode=disable'
export JWT_SECRET='replace-this-with-at-least-24-random-characters'
make migrate
make seed
make run
```

All settings and defaults are documented in [.env.example](.env.example). Environment files are intentionally not loaded by the binary; export them in the shell or supply them through the process manager.

## First request

Log in to the demo tenant:

```bash
curl -s http://localhost:8080/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"tenant_code":"demo","email":"admin@example.com","password":"Admin12345!"}'
```

Use the returned access token and its `tenant_id`:

```bash
curl -s "http://localhost:8080/api/v1/tenants/$TENANT_ID/users?page=1&page_size=20" \
  -H "Authorization: Bearer $ACCESS_TOKEN"
```

A new organization can be bootstrapped through `POST /api/v1/auth/register-tenant`. If the administrator email already identifies a global account, the existing account password must be supplied; this is how one account can join multiple tenants without duplicating credentials.

## API behavior

- Access tokens are JWTs scoped to exactly one tenant (`tid`) and expire after 15 minutes by default. `GET /tenants` therefore returns only the tenant selected by that token, not the account's other memberships.
- Refresh tokens are also signed JWTs. Only their SHA-256 hashes are stored, and every refresh rotates/revokes the old token so replay is rejected.
- The tenant is taken from the verified access token. A different `{tenantID}` in a URL returns `404`, before RBAC evaluation or repository access.
- Missing/invalid authentication returns `401`; valid authentication without the required permission returns `403`.
- Tenant user deletion soft-deletes only `user_tenants`, preserving memberships in other tenants, and revokes sessions for the deleted membership.
- List endpoints use `page` and `page_size` (maximum 100). Users support `q` prefix search and `status`; audit logs support `action` and `actor_id`.
- Errors have one shape: `{"error":{"code":"...","message":"...","request_id":"..."}}`.

The complete endpoint and schema definitions are in [docs/openapi.yaml](docs/openapi.yaml). Import it into Swagger Editor/Postman, or open the copy served by the running API.

## Architecture

Each domain is a small handler → service → repository slice:

```text
cmd/api             dependency wiring and graceful server lifecycle
internal/api        router, authentication, tenant boundary, RBAC middleware
internal/authn      password login, JWT issue/parse, refresh rotation
internal/tenant     tenant reads and lifecycle
internal/user       tenant membership create/update/list/soft-delete
internal/rbac       roles, permissions, assignments, permission cache
internal/audit      immutable event recording and tenant-scoped listing
internal/platform   PostgreSQL pool, HTTP helpers, validation, in-memory cache
migrations          reversible normalized schema
seeds               optional local demo data
docs                OpenAPI, ER diagram, and design document
```

Repositories include `tenant_id` in every tenant-owned lookup. Composite foreign keys prevent assigning a role from one tenant to a user membership in another. See [docs/er-diagram.md](docs/er-diagram.md) and [docs/design.md](docs/design.md) for the data model and trade-offs.

## Tests and quality checks

```bash
make test
make lint
```

Unit tests cover password hashing, JWT scope and type validation, cache invalidation, `401` vs `403`, and the cross-tenant `404` boundary. `make test` runs without PostgreSQL. On macOS, the Makefile uses external linking to avoid the `missing LC_UUID` error seen with Go 1.22.7.

With Docker Compose running, run the integration test from the project root:

```bash
make integration-test
```

This uses the migrated `ums` database on `127.0.0.1:5432`. The test creates and cleans up its own fixture rows. To use another database, apply the schema migration there and pass its connection string:

```bash
INTEGRATION_DATABASE_URL='<connection string for your migrated test database>' make integration-test
```

When invoking `go test` directly, set `INTEGRATION_DATABASE_URL` to enable the database integration test.

## Production notes

- Set a strong `JWT_SECRET`; startup rejects the development secret when `APP_ENV=production`.
- Terminate TLS at the load balancer, trust `X-Forwarded-For` only from that proxy, and store secrets in a secret manager.
- The included permission cache is per-process with a short TTL and explicit invalidation. For multiple API replicas, replace it with Redis or publish invalidation messages.
- Run migrations as a deployment job rather than relying on PostgreSQL's development-only init directory.
- Add rate limiting to login/refresh endpoints and move audit events to an outbox pipeline if strict atomic audit delivery and very high write throughput are required.
