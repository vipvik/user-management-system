package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/example/multitenant-ums/internal/api"
	"github.com/example/multitenant-ums/internal/audit"
	"github.com/example/multitenant-ums/internal/authn"
	"github.com/example/multitenant-ums/internal/config"
	"github.com/example/multitenant-ums/internal/platform/cache"
	"github.com/example/multitenant-ums/internal/platform/database"
	"github.com/example/multitenant-ums/internal/rbac"
	"github.com/example/multitenant-ums/internal/tenant"
	"github.com/example/multitenant-ums/internal/user"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	cfg, err := config.Load()
	if err != nil {
		logger.Error("load configuration", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	db, err := database.Open(ctx, cfg.DatabaseURL, cfg.DBMaxConnections)
	if err != nil {
		logger.Error("open database", "error", err)
		os.Exit(1)
	}
	defer db.Close()

	auditRepository := audit.NewPostgresRepository(db)
	auditService := audit.NewService(auditRepository)
	permissionCache := cache.NewPermissionCache(cfg.PermissionCacheTTL)
	tokenManager := authn.NewTokenManager(cfg.JWTSecret, cfg.JWTIssuer, cfg.AccessTokenTTL, cfg.RefreshTokenTTL)

	authService := authn.NewService(authn.NewPostgresRepository(db), tokenManager, auditService)
	tenantService := tenant.NewService(tenant.NewPostgresRepository(db), auditService, permissionCache)
	userService := user.NewService(user.NewPostgresRepository(db), auditService, permissionCache)
	rbacService := rbac.NewService(rbac.NewPostgresRepository(db), auditService, permissionCache)
	middleware := api.NewMiddleware(tokenManager, rbacService, logger)

	router := api.NewRouter(db, api.Handlers{
		Auth: authn.NewHandler(authService), Tenant: tenant.NewHandler(tenantService),
		User: user.NewHandler(userService), RBAC: rbac.NewHandler(rbacService), Audit: audit.NewHandler(auditService),
	}, middleware)
	server := &http.Server{
		Addr: cfg.Address, Handler: router, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second,
	}

	go func() {
		logger.Info("api listening", "address", cfg.Address, "environment", cfg.Environment)
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("http server", "error", err)
			stop()
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		logger.Error("graceful shutdown", "error", err)
	}
}
