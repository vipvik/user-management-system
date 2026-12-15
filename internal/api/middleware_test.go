package api

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/example/multitenant-ums/internal/authn"
)

type fakeAuthorizer struct {
	permissions []string
	calls       int
}

func (f *fakeAuthorizer) PermissionCodes(context.Context, string, string) ([]string, error) {
	f.calls++
	return f.permissions, nil
}

func TestAuthenticationAuthorizationAndTenantIsolationStatusCodes(t *testing.T) {
	tokens := authn.NewTokenManager(strings.Repeat("s", 32), "test", time.Minute, time.Hour)
	raw, _, err := tokens.Access("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "11111111-1111-4111-8111-111111111111", "admin@example.com")
	if err != nil {
		t.Fatal(err)
	}
	authorizer := &fakeAuthorizer{permissions: []string{"user:read"}}
	middleware := NewMiddleware(tokens, authorizer, slog.New(slog.NewTextHandler(io.Discard, nil)))
	endpoint := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	handler := middleware.Authenticate(middleware.TenantScope(middleware.Require("user:read", endpoint)))

	tests := []struct {
		name       string
		token      string
		tenantID   string
		permission []string
		want       int
	}{
		{name: "missing token is 401", tenantID: "11111111-1111-4111-8111-111111111111", want: http.StatusUnauthorized},
		{name: "cross tenant is 404", token: raw, tenantID: "22222222-2222-4222-8222-222222222222", permission: []string{"user:read"}, want: http.StatusNotFound},
		{name: "missing permission is 403", token: raw, tenantID: "11111111-1111-4111-8111-111111111111", permission: []string{}, want: http.StatusForbidden},
		{name: "granted permission succeeds", token: raw, tenantID: "11111111-1111-4111-8111-111111111111", permission: []string{"user:read"}, want: http.StatusNoContent},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			authorizer.permissions = test.permission
			request := httptest.NewRequest(http.MethodGet, "/api/v1/tenants/"+test.tenantID+"/users", nil)
			request.SetPathValue("tenantID", test.tenantID)
			if test.token != "" {
				request.Header.Set("Authorization", "Bearer "+test.token)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.want {
				t.Fatalf("status = %d, want %d; body=%s", response.Code, test.want, response.Body.String())
			}
		})
	}
}
