package user

import (
	"context"
	"errors"
	"net/http"
	"net/mail"
	"strings"

	"github.com/example/multitenant-ums/internal/audit"
	"github.com/example/multitenant-ums/internal/authn"
	"github.com/example/multitenant-ums/internal/platform/cache"
	"github.com/example/multitenant-ums/internal/platform/httpx"
	"github.com/example/multitenant-ums/internal/platform/validate"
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

func (s *Service) Create(ctx context.Context, scopedTenantID, requestedTenantID, actorID, ip string, request CreateRequest) (User, error) {
	if scopedTenantID != requestedTenantID {
		return User{}, httpx.ErrNotFound
	}
	request.Email = strings.ToLower(strings.TrimSpace(request.Email))
	request.DisplayName = strings.TrimSpace(request.DisplayName)
	if !isValidEmail(request.Email) {
		return User{}, httpx.NewError(http.StatusUnprocessableEntity, "validation_error", "email must be valid")
	}
	if len(request.DisplayName) < 2 || len(request.DisplayName) > 160 {
		return User{}, httpx.NewError(http.StatusUnprocessableEntity, "validation_error", "display_name must contain 2 to 160 characters")
	}
	var passwordHash string
	var err error
	if request.Password != "" {
		passwordHash, err = authn.HashPassword(request.Password)
		if err != nil {
			return User{}, httpx.NewError(http.StatusUnprocessableEntity, "validation_error", err.Error())
		}
	}
	created, err := s.repository.CreateOrAttach(ctx, requestedTenantID, CreateParams{
		Email: request.Email, DisplayName: request.DisplayName, PasswordHash: passwordHash,
	})
	switch {
	case errors.Is(err, ErrMembershipExists):
		return User{}, httpx.NewError(http.StatusConflict, "membership_exists", "user already belongs to this tenant")
	case errors.Is(err, ErrPasswordRequired):
		return User{}, httpx.NewError(http.StatusUnprocessableEntity, "password_required", "password is required when creating a new account")
	case err != nil:
		return User{}, err
	}
	if s.audit != nil {
		if err := s.audit.Record(ctx, audit.Event{TenantID: requestedTenantID, ActorUserID: actorID,
			Action: "user.created", TargetType: "user", TargetID: created.ID,
			Metadata: map[string]any{"email": created.Email}, IPAddress: ip}); err != nil {
			return User{}, err
		}
	}
	return created, nil
}

func (s *Service) Get(ctx context.Context, scopedTenantID, requestedTenantID, userID string) (User, error) {
	if scopedTenantID != requestedTenantID {
		return User{}, httpx.ErrNotFound
	}
	if !validate.UUID(userID) {
		return User{}, httpx.ErrNotFound
	}
	result, err := s.repository.Get(ctx, requestedTenantID, userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, httpx.ErrNotFound
	}
	return result, err
}

func (s *Service) List(ctx context.Context, scopedTenantID, requestedTenantID string, filter Filter) ([]User, int64, error) {
	if scopedTenantID != requestedTenantID {
		return nil, 0, httpx.ErrNotFound
	}
	if filter.Status != "" && filter.Status != "active" && filter.Status != "suspended" {
		return nil, 0, httpx.NewError(http.StatusUnprocessableEntity, "validation_error", "status must be active or suspended")
	}
	return s.repository.List(ctx, requestedTenantID, filter)
}

func (s *Service) Update(ctx context.Context, scopedTenantID, requestedTenantID, userID, actorID, ip string, request UpdateRequest) (User, error) {
	if scopedTenantID != requestedTenantID {
		return User{}, httpx.ErrNotFound
	}
	if !validate.UUID(userID) {
		return User{}, httpx.ErrNotFound
	}
	if request.DisplayName == nil && request.Status == nil {
		return User{}, httpx.NewError(http.StatusUnprocessableEntity, "validation_error", "at least one field is required")
	}
	if request.DisplayName != nil {
		name := strings.TrimSpace(*request.DisplayName)
		if len(name) < 2 || len(name) > 160 {
			return User{}, httpx.NewError(http.StatusUnprocessableEntity, "validation_error", "display_name must contain 2 to 160 characters")
		}
		request.DisplayName = &name
	}
	if request.Status != nil && *request.Status != "active" && *request.Status != "suspended" {
		return User{}, httpx.NewError(http.StatusUnprocessableEntity, "validation_error", "status must be active or suspended")
	}
	updated, err := s.repository.Update(ctx, requestedTenantID, userID, request)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, httpx.ErrNotFound
	}
	if err != nil {
		return User{}, err
	}
	if request.Status != nil && *request.Status == "suspended" && s.cache != nil {
		s.cache.Delete(cache.PermissionKey(requestedTenantID, userID))
	}
	if s.audit != nil {
		if err := s.audit.Record(ctx, audit.Event{TenantID: requestedTenantID, ActorUserID: actorID,
			Action: "user.updated", TargetType: "user", TargetID: userID,
			Metadata: map[string]any{"display_name": updated.DisplayName, "status": updated.Status}, IPAddress: ip}); err != nil {
			return User{}, err
		}
	}
	return updated, nil
}

func (s *Service) Delete(ctx context.Context, scopedTenantID, requestedTenantID, userID, actorID, ip string) error {
	if scopedTenantID != requestedTenantID {
		return httpx.ErrNotFound
	}
	if !validate.UUID(userID) {
		return httpx.ErrNotFound
	}
	if userID == actorID {
		return httpx.NewError(http.StatusConflict, "self_delete", "you cannot delete your own active membership")
	}
	err := s.repository.SoftDelete(ctx, requestedTenantID, userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.ErrNotFound
	}
	if err != nil {
		return err
	}
	if s.cache != nil {
		s.cache.Delete(cache.PermissionKey(requestedTenantID, userID))
	}
	if s.audit != nil {
		return s.audit.Record(ctx, audit.Event{TenantID: requestedTenantID, ActorUserID: actorID,
			Action: "user.deleted", TargetType: "user", TargetID: userID, IPAddress: ip})
	}
	return nil
}

func isValidEmail(value string) bool {
	address, err := mail.ParseAddress(value)
	return err == nil && strings.EqualFold(address.Address, value) && len(value) <= 254
}
