package authn

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/mail"
	"regexp"
	"strings"
	"time"

	"github.com/example/multitenant-ums/internal/audit"
	"github.com/example/multitenant-ums/internal/platform/httpx"
)

var tenantCodePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,39}$`)

type RegisterRequest struct {
	TenantName string `json:"tenant_name"`
	TenantCode string `json:"tenant_code"`
	AdminName  string `json:"admin_name"`
	Email      string `json:"email"`
	Password   string `json:"password"`
}

type LoginRequest struct {
	Email      string `json:"email"`
	Password   string `json:"password"`
	TenantCode string `json:"tenant_code"`
}

type RefreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type Session struct {
	AccessToken     string    `json:"access_token"`
	RefreshToken    string    `json:"refresh_token"`
	TokenType       string    `json:"token_type"`
	AccessExpiresAt time.Time `json:"access_expires_at"`
	UserID          string    `json:"user_id"`
	TenantID        string    `json:"tenant_id"`
}

type AuditRecorder interface {
	Record(context.Context, audit.Event) error
}

type Service struct {
	repository Repository
	tokens     *TokenManager
	audit      AuditRecorder
}

func NewService(repository Repository, tokens *TokenManager, auditRecorder AuditRecorder) *Service {
	return &Service{repository: repository, tokens: tokens, audit: auditRecorder}
}

func (s *Service) Register(ctx context.Context, request RegisterRequest) (Session, error) {
	request.TenantName = strings.TrimSpace(request.TenantName)
	request.TenantCode = strings.ToLower(strings.TrimSpace(request.TenantCode))
	request.AdminName = strings.TrimSpace(request.AdminName)
	request.Email = strings.ToLower(strings.TrimSpace(request.Email))
	if len(request.TenantName) < 2 || len(request.TenantName) > 160 {
		return Session{}, httpx.NewError(http.StatusUnprocessableEntity, "validation_error", "tenant_name must contain 2 to 160 characters")
	}
	if !tenantCodePattern.MatchString(request.TenantCode) {
		return Session{}, httpx.NewError(http.StatusUnprocessableEntity, "validation_error", "tenant_code must contain 3 to 40 lower-case letters, numbers, or hyphens")
	}
	if len(request.AdminName) < 2 || len(request.AdminName) > 160 {
		return Session{}, httpx.NewError(http.StatusUnprocessableEntity, "validation_error", "admin_name must contain 2 to 160 characters")
	}
	if !validEmail(request.Email) {
		return Session{}, httpx.NewError(http.StatusUnprocessableEntity, "validation_error", "email must be valid")
	}
	if err := ValidatePassword(request.Password); err != nil {
		return Session{}, httpx.NewError(http.StatusUnprocessableEntity, "validation_error", err.Error())
	}

	registration := Registration{TenantName: request.TenantName, TenantCode: request.TenantCode,
		AdminName: request.AdminName, Email: request.Email}
	existing, err := s.repository.FindGlobalUser(ctx, request.Email)
	if err != nil {
		return Session{}, err
	}
	if existing != nil {
		if !CheckPassword(existing.PasswordHash, request.Password) {
			return Session{}, httpx.NewError(http.StatusConflict, "email_in_use", "email already belongs to an account; provide that account's password")
		}
		registration.ExistingUserID = existing.ID
	} else {
		registration.PasswordHash, err = HashPassword(request.Password)
		if err != nil {
			return Session{}, err
		}
	}
	identity, err := s.repository.RegisterTenant(ctx, registration)
	if errors.Is(err, ErrDuplicate) {
		return Session{}, httpx.NewError(http.StatusConflict, "conflict", "tenant code or email already exists")
	}
	if err != nil {
		return Session{}, err
	}
	return s.newSession(ctx, identity, false, RefreshRecord{})
}

func (s *Service) Login(ctx context.Context, request LoginRequest, ip string) (Session, error) {
	request.Email = strings.ToLower(strings.TrimSpace(request.Email))
	request.TenantCode = strings.ToLower(strings.TrimSpace(request.TenantCode))
	identity, err := s.repository.FindIdentity(ctx, request.Email, request.TenantCode)
	if errors.Is(err, ErrInvalidLogin) || (err == nil && !CheckPassword(identity.PasswordHash, request.Password)) {
		return Session{}, httpx.NewError(http.StatusUnauthorized, "invalid_credentials", "email, password, or tenant code is invalid")
	}
	if err != nil {
		return Session{}, err
	}
	if identity.TenantStatus != "active" || identity.UserStatus != "active" {
		return Session{}, httpx.NewError(http.StatusForbidden, "account_suspended", "tenant or user is suspended")
	}
	session, err := s.newSession(ctx, identity, false, RefreshRecord{})
	if err != nil {
		return Session{}, err
	}
	if s.audit != nil {
		if err := s.audit.Record(ctx, audit.Event{TenantID: identity.TenantID, ActorUserID: identity.UserID,
			Action: "auth.login", TargetType: "user", TargetID: identity.UserID, IPAddress: ip}); err != nil {
			return Session{}, err
		}
	}
	return session, nil
}

func (s *Service) Refresh(ctx context.Context, rawRefresh string) (Session, error) {
	claims, err := s.tokens.Parse(rawRefresh, RefreshToken)
	if err != nil {
		return Session{}, httpx.NewError(http.StatusUnauthorized, "invalid_token", "refresh token is invalid or expired")
	}
	oldRecord := refreshRecord(rawRefresh, claims)
	identity := Identity{UserID: claims.Subject, TenantID: claims.TenantID, Email: claims.Email}
	session, err := s.newSession(ctx, identity, true, oldRecord)
	if errors.Is(err, ErrInvalidToken) {
		return Session{}, httpx.NewError(http.StatusUnauthorized, "invalid_token", "refresh token is invalid, expired, or already used")
	}
	return session, err
}

func (s *Service) Logout(ctx context.Context, rawRefresh string) error {
	claims, err := s.tokens.Parse(rawRefresh, RefreshToken)
	if err != nil {
		return httpx.NewError(http.StatusUnauthorized, "invalid_token", "refresh token is invalid or expired")
	}
	if err := s.repository.RevokeRefresh(ctx, refreshRecord(rawRefresh, claims)); err != nil {
		if errors.Is(err, ErrInvalidToken) {
			return httpx.NewError(http.StatusUnauthorized, "invalid_token", "refresh token is invalid or already revoked")
		}
		return err
	}
	return nil
}

func (s *Service) newSession(ctx context.Context, identity Identity, rotate bool, old RefreshRecord) (Session, error) {
	access, accessExpiry, err := s.tokens.Access(identity.UserID, identity.TenantID, identity.Email)
	if err != nil {
		return Session{}, err
	}
	refresh, refreshExpiry, err := s.tokens.Refresh(identity.UserID, identity.TenantID, identity.Email)
	if err != nil {
		return Session{}, err
	}
	claims, err := s.tokens.Parse(refresh, RefreshToken)
	if err != nil {
		return Session{}, err
	}
	newRecord := refreshRecord(refresh, claims)
	newRecord.ExpiresAt = refreshExpiry
	if rotate {
		err = s.repository.RotateRefresh(ctx, old, newRecord)
	} else {
		err = s.repository.SaveRefresh(ctx, newRecord)
	}
	if err != nil {
		return Session{}, err
	}
	return Session{AccessToken: access, RefreshToken: refresh, TokenType: "Bearer",
		AccessExpiresAt: accessExpiry, UserID: identity.UserID, TenantID: identity.TenantID}, nil
}

func refreshRecord(raw string, claims *Claims) RefreshRecord {
	hash := sha256.Sum256([]byte(raw))
	return RefreshRecord{JTI: claims.ID, TenantID: claims.TenantID, UserID: claims.Subject,
		TokenHash: hex.EncodeToString(hash[:]), ExpiresAt: claims.ExpiresAt.Time}
}

func validEmail(value string) bool {
	address, err := mail.ParseAddress(value)
	return err == nil && strings.EqualFold(address.Address, value) && len(value) <= 254
}
