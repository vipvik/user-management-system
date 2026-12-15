package tenant

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/example/multitenant-ums/internal/audit"
	"github.com/example/multitenant-ums/internal/platform/cache"
	"github.com/example/multitenant-ums/internal/platform/httpx"
	"github.com/jackc/pgx/v5"
)

type AuditRecorder interface {
	Record(context.Context, audit.Event) error
}

type Service struct {
	repository Repository
	audit      AuditRecorder
	cache      *cache.PermissionCache
}

func NewService(repository Repository, auditRecorder AuditRecorder, permissionCache *cache.PermissionCache) *Service {
	return &Service{repository: repository, audit: auditRecorder, cache: permissionCache}
}

func (s *Service) Get(ctx context.Context, scopedTenantID, requestedTenantID string) (Tenant, error) {
	if scopedTenantID != requestedTenantID {
		return Tenant{}, httpx.ErrNotFound
	}
	tenant, err := s.repository.Get(ctx, requestedTenantID)
	if errors.Is(err, pgx.ErrNoRows) {
		return Tenant{}, httpx.ErrNotFound
	}
	return tenant, err
}

func (s *Service) Update(ctx context.Context, scopedTenantID, requestedTenantID, actorID, ip string, request UpdateRequest) (Tenant, error) {
	if scopedTenantID != requestedTenantID {
		return Tenant{}, httpx.ErrNotFound
	}
	if request.Name == nil && request.Status == nil {
		return Tenant{}, httpx.NewError(http.StatusUnprocessableEntity, "validation_error", "at least one field is required")
	}
	if request.Name != nil {
		name := strings.TrimSpace(*request.Name)
		if len(name) < 2 || len(name) > 160 {
			return Tenant{}, httpx.NewError(http.StatusUnprocessableEntity, "validation_error", "name must contain 2 to 160 characters")
		}
		request.Name = &name
	}
	if request.Status != nil && *request.Status != "active" && *request.Status != "suspended" {
		return Tenant{}, httpx.NewError(http.StatusUnprocessableEntity, "validation_error", "status must be active or suspended")
	}
	tenant, err := s.repository.Update(ctx, requestedTenantID, request)
	if errors.Is(err, pgx.ErrNoRows) {
		return Tenant{}, httpx.ErrNotFound
	}
	if err != nil {
		return Tenant{}, err
	}
	if request.Status != nil && s.cache != nil {
		s.cache.DeleteTenant(requestedTenantID)
	}
	if s.audit != nil {
		if err := s.audit.Record(ctx, audit.Event{TenantID: requestedTenantID, ActorUserID: actorID,
			Action: "tenant.updated", TargetType: "tenant", TargetID: requestedTenantID,
			Metadata: map[string]any{"name": tenant.Name, "status": tenant.Status}, IPAddress: ip}); err != nil {
			return Tenant{}, err
		}
	}
	return tenant, nil
}
