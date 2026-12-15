package api

import (
	"context"
	"net/http"
	"time"

	"github.com/example/multitenant-ums/docs"
	"github.com/example/multitenant-ums/internal/audit"
	"github.com/example/multitenant-ums/internal/authn"
	"github.com/example/multitenant-ums/internal/rbac"
	"github.com/example/multitenant-ums/internal/tenant"
	"github.com/example/multitenant-ums/internal/user"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Handlers struct {
	Auth   *authn.Handler
	Tenant *tenant.Handler
	User   *user.Handler
	RBAC   *rbac.Handler
	Audit  *audit.Handler
}

func NewRouter(db *pgxpool.Pool, handlers Handlers, middleware *Middleware) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health/live", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("GET /health/ready", readiness(db))
	mux.HandleFunc("GET /openapi.yaml", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write(docs.OpenAPI)
	})

	mux.HandleFunc("POST /api/v1/auth/register-tenant", handlers.Auth.Register)
	mux.HandleFunc("POST /api/v1/auth/login", handlers.Auth.Login)
	mux.HandleFunc("POST /api/v1/auth/refresh", handlers.Auth.Refresh)
	mux.HandleFunc("POST /api/v1/auth/logout", handlers.Auth.Logout)

	mux.Handle("GET /api/v1/tenants", middleware.Authenticate(middleware.Require("tenant:read", http.HandlerFunc(handlers.Tenant.ListCurrent))))
	registerTenantRoutes(mux, handlers, middleware)
	return middleware.Common(mux)
}

func registerTenantRoutes(mux *http.ServeMux, handlers Handlers, middleware *Middleware) {
	protected := func(permission string, handler http.HandlerFunc) http.Handler {
		return middleware.Authenticate(middleware.TenantScope(middleware.Require(permission, handler)))
	}

	mux.Handle("GET /api/v1/tenants/{tenantID}", protected("tenant:read", handlers.Tenant.Get))
	mux.Handle("PATCH /api/v1/tenants/{tenantID}", protected("tenant:update", handlers.Tenant.Update))

	mux.Handle("POST /api/v1/tenants/{tenantID}/users", protected("user:create", handlers.User.Create))
	mux.Handle("GET /api/v1/tenants/{tenantID}/users", protected("user:read", handlers.User.List))
	mux.Handle("GET /api/v1/tenants/{tenantID}/users/{userID}", protected("user:read", handlers.User.Get))
	mux.Handle("PATCH /api/v1/tenants/{tenantID}/users/{userID}", protected("user:update", handlers.User.Update))
	mux.Handle("DELETE /api/v1/tenants/{tenantID}/users/{userID}", protected("user:delete", handlers.User.Delete))
	mux.Handle("PUT /api/v1/tenants/{tenantID}/users/{userID}/roles", protected("assignment:update", handlers.RBAC.AssignRoles))

	mux.Handle("POST /api/v1/tenants/{tenantID}/roles", protected("role:create", handlers.RBAC.CreateRole))
	mux.Handle("GET /api/v1/tenants/{tenantID}/roles", protected("role:read", handlers.RBAC.ListRoles))
	mux.Handle("GET /api/v1/tenants/{tenantID}/roles/{roleID}", protected("role:read", handlers.RBAC.GetRole))
	mux.Handle("PATCH /api/v1/tenants/{tenantID}/roles/{roleID}", protected("role:update", handlers.RBAC.UpdateRole))
	mux.Handle("DELETE /api/v1/tenants/{tenantID}/roles/{roleID}", protected("role:delete", handlers.RBAC.DeleteRole))
	mux.Handle("PUT /api/v1/tenants/{tenantID}/roles/{roleID}/permissions", protected("role:update", handlers.RBAC.SetPermissions))
	mux.Handle("GET /api/v1/tenants/{tenantID}/permissions", protected("role:read", handlers.RBAC.ListPermissions))
	mux.Handle("GET /api/v1/tenants/{tenantID}/audit-logs", protected("audit:read", handlers.Audit.List))
}

func readiness(db *pgxpool.Pool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := db.Ping(ctx); err != nil {
			w.Header().Set("Content-Type", "application/json")
			http.Error(w, `{"status":"unavailable"}`, http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ready"}`))
	}
}
