package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"github.com/example/multitenant-ums/internal/authn"
	"github.com/example/multitenant-ums/internal/platform/httpx"
)

type Authorizer interface {
	PermissionCodes(ctx context.Context, tenantID, userID string) ([]string, error)
}

type Middleware struct {
	tokens     *authn.TokenManager
	authorizer Authorizer
	logger     *slog.Logger
}

func NewMiddleware(tokens *authn.TokenManager, authorizer Authorizer, logger *slog.Logger) *Middleware {
	return &Middleware{tokens: tokens, authorizer: authorizer, logger: logger}
}

func (m *Middleware) Common(next http.Handler) http.Handler {
	return m.recoverPanic(m.requestID(m.securityHeaders(m.accessLog(next))))
}

func (m *Middleware) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		if !strings.HasPrefix(header, "Bearer ") || strings.TrimSpace(strings.TrimPrefix(header, "Bearer ")) == "" {
			httpx.WriteError(w, r, httpx.NewError(http.StatusUnauthorized, "unauthorized", "a bearer access token is required"))
			return
		}
		claims, err := m.tokens.Parse(strings.TrimSpace(strings.TrimPrefix(header, "Bearer ")), authn.AccessToken)
		if err != nil {
			httpx.WriteError(w, r, httpx.NewError(http.StatusUnauthorized, "invalid_token", "access token is invalid or expired"))
			return
		}
		principal := authn.Principal{UserID: claims.Subject, TenantID: claims.TenantID, Email: claims.Email, IP: requestIP(r)}
		next.ServeHTTP(w, r.WithContext(authn.WithPrincipal(r.Context(), principal)))
	})
}

func (m *Middleware) TenantScope(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := authn.PrincipalFromContext(r.Context())
		if !ok || r.PathValue("tenantID") == "" || principal.TenantID != r.PathValue("tenantID") {
			httpx.WriteError(w, r, httpx.ErrNotFound)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (m *Middleware) Require(permission string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := authn.PrincipalFromContext(r.Context())
		if !ok {
			httpx.WriteError(w, r, httpx.NewError(http.StatusUnauthorized, "unauthorized", "authentication is required"))
			return
		}
		permissions, err := m.authorizer.PermissionCodes(r.Context(), principal.TenantID, principal.UserID)
		if err != nil {
			m.logger.Error("load permissions", "error", err, "request_id", httpx.RequestID(r.Context()))
			httpx.WriteError(w, r, err)
			return
		}
		for _, granted := range permissions {
			if granted == permission {
				next.ServeHTTP(w, r)
				return
			}
		}
		httpx.WriteError(w, r, httpx.ErrForbidden)
	})
}

func (m *Middleware) requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Request-ID")
		if id == "" || len(id) > 100 {
			bytes := make([]byte, 12)
			if _, err := rand.Read(bytes); err == nil {
				id = hex.EncodeToString(bytes)
			} else {
				id = time.Now().UTC().Format("20060102150405.000000000")
			}
		}
		w.Header().Set("X-Request-ID", id)
		next.ServeHTTP(w, r.WithContext(httpx.WithRequestID(r.Context(), id)))
	})
}

func (m *Middleware) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (m *Middleware) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		writer := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(writer, r)
		m.logger.Info("http request", "method", r.Method, "path", r.URL.Path, "status", writer.status,
			"duration_ms", time.Since(started).Milliseconds(), "request_id", httpx.RequestID(r.Context()))
	})
}

func (m *Middleware) recoverPanic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				m.logger.Error("panic recovered", "panic", recovered, "stack", string(debug.Stack()),
					"request_id", httpx.RequestID(r.Context()))
				httpx.WriteError(w, r, httpx.NewError(http.StatusInternalServerError, "internal_error", "an unexpected error occurred"))
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func requestIP(r *http.Request) string {
	if forwarded := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-For"), ",")[0]); forwarded != "" {
		if net.ParseIP(forwarded) != nil {
			return forwarded
		}
		return ""
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		if net.ParseIP(host) != nil {
			return host
		}
	}
	return ""
}
