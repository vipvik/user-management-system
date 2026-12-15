package rbac

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/example/multitenant-ums/internal/audit"
	"github.com/example/multitenant-ums/internal/platform/cache"
	"github.com/example/multitenant-ums/internal/platform/httpx"
	"github.com/example/multitenant-ums/internal/platform/validate"
	"github.com/jackc/pgx/v5"
)

var permissionPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,79}:[a-z][a-z0-9_-]{1,79}$`)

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

func (s *Service) CreateRole(ctx context.Context, scopedTenantID, requestedTenantID, actorID, ip string, request CreateRoleRequest) (Role, error) {
	if scopedTenantID != requestedTenantID {
		return Role{}, httpx.ErrNotFound
	}
	request.Name = strings.TrimSpace(request.Name)
	request.Description = strings.TrimSpace(request.Description)
	if len(request.Name) < 2 || len(request.Name) > 80 || len(request.Description) > 500 {
		return Role{}, httpx.NewError(http.StatusUnprocessableEntity, "validation_error", "name must contain 2 to 80 characters and description at most 500")
	}
	permissions, err := normalizePermissions(request.Permissions)
	if err != nil {
		return Role{}, err
	}
	if len(permissions) > 0 {
		catalog, err := s.repository.ListPermissions(ctx)
		if err != nil {
			return Role{}, err
		}
		known := make(map[string]struct{}, len(catalog))
		for _, permission := range catalog {
			known[permission.Code] = struct{}{}
		}
		for _, code := range permissions {
			if _, ok := known[code]; !ok {
				return Role{}, httpx.NewError(http.StatusUnprocessableEntity, "invalid_permission", "one or more permissions do not exist")
			}
		}
	}
	role, err := s.repository.CreateRole(ctx, requestedTenantID, request)
	if errors.Is(err, ErrDuplicate) {
		return Role{}, httpx.NewError(http.StatusConflict, "role_exists", "role name already exists")
	}
	if err != nil {
		return Role{}, err
	}
	if len(permissions) > 0 {
		role, err = s.repository.SetPermissions(ctx, requestedTenantID, role.ID, permissions)
		if errors.Is(err, ErrInvalidPermission) {
			return Role{}, httpx.NewError(http.StatusUnprocessableEntity, "invalid_permission", "one or more permissions do not exist")
		}
		if err != nil {
			return Role{}, err
		}
	}
	if err := s.record(ctx, requestedTenantID, actorID, "role.created", "role", role.ID,
		map[string]any{"name": role.Name, "permissions": role.Permissions}, ip); err != nil {
		return Role{}, err
	}
	return role, nil
}

func (s *Service) GetRole(ctx context.Context, scopedTenantID, requestedTenantID, roleID string) (Role, error) {
	if scopedTenantID != requestedTenantID {
		return Role{}, httpx.ErrNotFound
	}
	if !validate.UUID(roleID) {
		return Role{}, httpx.ErrNotFound
	}
	role, err := s.repository.GetRole(ctx, requestedTenantID, roleID)
	if errors.Is(err, pgx.ErrNoRows) {
		return Role{}, httpx.ErrNotFound
	}
	return role, err
}

func (s *Service) ListRoles(ctx context.Context, scopedTenantID, requestedTenantID string) ([]Role, error) {
	if scopedTenantID != requestedTenantID {
		return nil, httpx.ErrNotFound
	}
	return s.repository.ListRoles(ctx, requestedTenantID)
}

func (s *Service) UpdateRole(ctx context.Context, scopedTenantID, requestedTenantID, roleID, actorID, ip string, request UpdateRoleRequest) (Role, error) {
	if scopedTenantID != requestedTenantID {
		return Role{}, httpx.ErrNotFound
	}
	if !validate.UUID(roleID) {
		return Role{}, httpx.ErrNotFound
	}
	if request.Name == nil && request.Description == nil {
		return Role{}, httpx.NewError(http.StatusUnprocessableEntity, "validation_error", "at least one field is required")
	}
	if request.Name != nil {
		name := strings.TrimSpace(*request.Name)
		if len(name) < 2 || len(name) > 80 {
			return Role{}, httpx.NewError(http.StatusUnprocessableEntity, "validation_error", "name must contain 2 to 80 characters")
		}
		request.Name = &name
	}
	if request.Description != nil && len(*request.Description) > 500 {
		return Role{}, httpx.NewError(http.StatusUnprocessableEntity, "validation_error", "description must contain at most 500 characters")
	}
	role, err := s.repository.UpdateRole(ctx, requestedTenantID, roleID, request)
	if errors.Is(err, pgx.ErrNoRows) {
		return Role{}, httpx.ErrNotFound
	}
	if errors.Is(err, ErrDuplicate) {
		return Role{}, httpx.NewError(http.StatusConflict, "role_exists", "role name already exists")
	}
	if err != nil {
		return Role{}, err
	}
	if err := s.record(ctx, requestedTenantID, actorID, "role.updated", "role", roleID,
		map[string]any{"name": role.Name}, ip); err != nil {
		return Role{}, err
	}
	return role, nil
}

func (s *Service) DeleteRole(ctx context.Context, scopedTenantID, requestedTenantID, roleID, actorID, ip string) error {
	if scopedTenantID != requestedTenantID {
		return httpx.ErrNotFound
	}
	if !validate.UUID(roleID) {
		return httpx.ErrNotFound
	}
	err := s.repository.DeleteRole(ctx, requestedTenantID, roleID)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.ErrNotFound
	}
	if errors.Is(err, ErrSystemRole) {
		return httpx.NewError(http.StatusConflict, "system_role", "system roles cannot be deleted")
	}
	if err != nil {
		return err
	}
	if s.cache != nil {
		s.cache.DeleteTenant(requestedTenantID)
	}
	return s.record(ctx, requestedTenantID, actorID, "role.deleted", "role", roleID, nil, ip)
}

func (s *Service) SetPermissions(ctx context.Context, scopedTenantID, requestedTenantID, roleID, actorID, ip string, request SetPermissionsRequest) (Role, error) {
	if scopedTenantID != requestedTenantID {
		return Role{}, httpx.ErrNotFound
	}
	if !validate.UUID(roleID) {
		return Role{}, httpx.ErrNotFound
	}
	codes, err := normalizePermissions(request.Permissions)
	if err != nil {
		return Role{}, err
	}
	role, err := s.repository.SetPermissions(ctx, requestedTenantID, roleID, codes)
	if errors.Is(err, pgx.ErrNoRows) {
		return Role{}, httpx.ErrNotFound
	}
	if errors.Is(err, ErrInvalidPermission) {
		return Role{}, httpx.NewError(http.StatusUnprocessableEntity, "invalid_permission", "one or more permissions do not exist")
	}
	if err != nil {
		return Role{}, err
	}
	if s.cache != nil {
		s.cache.DeleteTenant(requestedTenantID)
	}
	if err := s.record(ctx, requestedTenantID, actorID, "role.permissions_updated", "role", roleID,
		map[string]any{"permissions": codes}, ip); err != nil {
		return Role{}, err
	}
	return role, nil
}

func (s *Service) ListPermissions(ctx context.Context, scopedTenantID, requestedTenantID string) ([]Permission, error) {
	if scopedTenantID != requestedTenantID {
		return nil, httpx.ErrNotFound
	}
	return s.repository.ListPermissions(ctx)
}

func (s *Service) AssignRoles(ctx context.Context, scopedTenantID, requestedTenantID, userID, actorID, ip string, request AssignRolesRequest) error {
	if scopedTenantID != requestedTenantID {
		return httpx.ErrNotFound
	}
	roleIDs := uniqueStrings(request.RoleIDs)
	for _, roleID := range roleIDs {
		if !validate.UUID(roleID) {
			return httpx.NewError(http.StatusUnprocessableEntity, "invalid_role", "role_ids must contain UUIDs")
		}
	}
	if !validate.UUID(userID) {
		return httpx.ErrNotFound
	}
	if err := s.repository.AssignRoles(ctx, requestedTenantID, userID, roleIDs); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.ErrNotFound
		}
		if errors.Is(err, ErrInvalidRole) {
			return httpx.NewError(http.StatusUnprocessableEntity, "invalid_role", "one or more roles do not belong to this tenant")
		}
		return err
	}
	if s.cache != nil {
		s.cache.Delete(cache.PermissionKey(requestedTenantID, userID))
	}
	return s.record(ctx, requestedTenantID, actorID, "assignment.roles_updated", "user", userID,
		map[string]any{"role_ids": roleIDs}, ip)
}

func (s *Service) PermissionCodes(ctx context.Context, tenantID, userID string) ([]string, error) {
	key := cache.PermissionKey(tenantID, userID)
	if s.cache != nil {
		if cached, ok := s.cache.Get(key); ok {
			codes := make([]string, 0, len(cached))
			for code := range cached {
				codes = append(codes, code)
			}
			return codes, nil
		}
	}
	codes, err := s.repository.PermissionCodes(ctx, tenantID, userID)
	if err == nil && s.cache != nil {
		s.cache.Set(key, codes)
	}
	return codes, err
}

func (s *Service) record(ctx context.Context, tenantID, actorID, action, targetType, targetID string, metadata map[string]any, ip string) error {
	if s.audit == nil {
		return nil
	}
	return s.audit.Record(ctx, audit.Event{TenantID: tenantID, ActorUserID: actorID, Action: action,
		TargetType: targetType, TargetID: targetID, Metadata: metadata, IPAddress: ip})
}

func normalizePermissions(codes []string) ([]string, error) {
	codes = uniqueStrings(codes)
	for _, code := range codes {
		if !permissionPattern.MatchString(code) {
			return nil, httpx.NewError(http.StatusUnprocessableEntity, "validation_error", "permissions must use resource:action format")
		}
	}
	return codes, nil
}

func uniqueStrings(values []string) []string {
	set := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			set[value] = struct{}{}
		}
	}
	result := make([]string, 0, len(set))
	for value := range set {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}
