package authn

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrDuplicate    = errors.New("duplicate resource")
	ErrInvalidLogin = errors.New("invalid login")
	ErrInvalidToken = errors.New("invalid refresh token")
)

type GlobalUser struct {
	ID           string
	Email        string
	PasswordHash string
}

type Registration struct {
	TenantName     string
	TenantCode     string
	AdminName      string
	Email          string
	PasswordHash   string
	ExistingUserID string
}

type Identity struct {
	UserID       string
	TenantID     string
	Email        string
	DisplayName  string
	PasswordHash string
	TenantStatus string
	UserStatus   string
}

type RefreshRecord struct {
	JTI       string
	TenantID  string
	UserID    string
	TokenHash string
	ExpiresAt time.Time
}

type Repository interface {
	FindGlobalUser(context.Context, string) (*GlobalUser, error)
	RegisterTenant(context.Context, Registration) (Identity, error)
	FindIdentity(context.Context, string, string) (Identity, error)
	SaveRefresh(context.Context, RefreshRecord) error
	RotateRefresh(context.Context, RefreshRecord, RefreshRecord) error
	RevokeRefresh(context.Context, RefreshRecord) error
}

type PostgresRepository struct{ db *pgxpool.Pool }

func NewPostgresRepository(db *pgxpool.Pool) *PostgresRepository {
	return &PostgresRepository{db: db}
}

func (r *PostgresRepository) FindGlobalUser(ctx context.Context, email string) (*GlobalUser, error) {
	var user GlobalUser
	err := r.db.QueryRow(ctx, `SELECT id, email, password_hash FROM users WHERE email = $1`, email).
		Scan(&user.ID, &user.Email, &user.PasswordHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("find global user: %w", err)
	}
	return &user, nil
}

func (r *PostgresRepository) RegisterTenant(ctx context.Context, registration Registration) (identity Identity, err error) {
	tx, err := r.db.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return identity, fmt.Errorf("begin registration: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	err = tx.QueryRow(ctx, `
		INSERT INTO tenants (name, code) VALUES ($1, $2)
		RETURNING id, status`, registration.TenantName, registration.TenantCode).
		Scan(&identity.TenantID, &identity.TenantStatus)
	if err != nil {
		if isUniqueViolation(err) {
			return identity, ErrDuplicate
		}
		return identity, fmt.Errorf("create tenant: %w", err)
	}

	if registration.ExistingUserID != "" {
		identity.UserID = registration.ExistingUserID
		identity.Email = registration.Email
	} else {
		err = tx.QueryRow(ctx, `
			INSERT INTO users (email, password_hash) VALUES ($1, $2)
			RETURNING id, email`, registration.Email, registration.PasswordHash).
			Scan(&identity.UserID, &identity.Email)
		if err != nil {
			if isUniqueViolation(err) {
				return identity, ErrDuplicate
			}
			return identity, fmt.Errorf("create administrator: %w", err)
		}
	}

	identity.DisplayName = registration.AdminName
	identity.UserStatus = "active"
	if _, err = tx.Exec(ctx, `
		INSERT INTO user_tenants (tenant_id, user_id, display_name)
		VALUES ($1, $2, $3)`, identity.TenantID, identity.UserID, identity.DisplayName); err != nil {
		return identity, fmt.Errorf("create administrator membership: %w", err)
	}

	var roleID string
	if err = tx.QueryRow(ctx, `
		INSERT INTO roles (tenant_id, name, description, is_system)
		VALUES ($1, 'Admin', 'Full tenant administrator', true)
		RETURNING id`, identity.TenantID).Scan(&roleID); err != nil {
		return identity, fmt.Errorf("create administrator role: %w", err)
	}
	if _, err = tx.Exec(ctx, `
		INSERT INTO role_permissions (tenant_id, role_id, permission_id)
		SELECT $1, $2, id FROM permissions`, identity.TenantID, roleID); err != nil {
		return identity, fmt.Errorf("grant administrator permissions: %w", err)
	}
	if _, err = tx.Exec(ctx, `
		INSERT INTO user_tenant_roles (tenant_id, user_id, role_id)
		VALUES ($1, $2, $3)`, identity.TenantID, identity.UserID, roleID); err != nil {
		return identity, fmt.Errorf("assign administrator role: %w", err)
	}
	if _, err = tx.Exec(ctx, `
		INSERT INTO audit_logs (tenant_id, actor_user_id, action, target_type, target_id, metadata)
		VALUES ($1, $2, 'tenant.created', 'tenant', $1::text, jsonb_build_object('code', $3))`,
		identity.TenantID, identity.UserID, registration.TenantCode); err != nil {
		return identity, fmt.Errorf("record tenant creation: %w", err)
	}
	if err = tx.Commit(ctx); err != nil {
		return identity, fmt.Errorf("commit registration: %w", err)
	}
	return identity, nil
}

func (r *PostgresRepository) FindIdentity(ctx context.Context, email, tenantCode string) (Identity, error) {
	var identity Identity
	err := r.db.QueryRow(ctx, `
		SELECT u.id, t.id, u.email, ut.display_name, u.password_hash, t.status, ut.status
		FROM users u
		JOIN user_tenants ut ON ut.user_id = u.id AND ut.deleted_at IS NULL
		JOIN tenants t ON t.id = ut.tenant_id
		WHERE u.email = $1 AND t.code = $2`, email, tenantCode).
		Scan(&identity.UserID, &identity.TenantID, &identity.Email, &identity.DisplayName,
			&identity.PasswordHash, &identity.TenantStatus, &identity.UserStatus)
	if errors.Is(err, pgx.ErrNoRows) {
		return Identity{}, ErrInvalidLogin
	}
	if err != nil {
		return Identity{}, fmt.Errorf("find login identity: %w", err)
	}
	return identity, nil
}

func (r *PostgresRepository) SaveRefresh(ctx context.Context, token RefreshRecord) error {
	_, err := r.db.Exec(ctx, `
		INSERT INTO refresh_tokens (jti, tenant_id, user_id, token_hash, expires_at)
		VALUES ($1, $2, $3, $4, $5)`, token.JTI, token.TenantID, token.UserID, token.TokenHash, token.ExpiresAt)
	if err != nil {
		return fmt.Errorf("save refresh token: %w", err)
	}
	return nil
}

func (r *PostgresRepository) RotateRefresh(ctx context.Context, oldToken, newToken RefreshRecord) error {
	tx, err := r.db.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("begin refresh rotation: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var oldID string
	err = tx.QueryRow(ctx, `
		UPDATE refresh_tokens rt
		SET revoked_at = now()
		WHERE rt.jti = $1 AND rt.token_hash = $2 AND rt.user_id = $3 AND rt.tenant_id = $4
		  AND rt.revoked_at IS NULL AND rt.expires_at > now()
		  AND EXISTS (
		      SELECT 1 FROM user_tenants ut JOIN tenants t ON t.id = ut.tenant_id
		      WHERE ut.tenant_id = rt.tenant_id AND ut.user_id = rt.user_id
		        AND ut.deleted_at IS NULL AND ut.status = 'active' AND t.status = 'active'
		  )
		RETURNING rt.id`, oldToken.JTI, oldToken.TokenHash, oldToken.UserID, oldToken.TenantID).Scan(&oldID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInvalidToken
	}
	if err != nil {
		return fmt.Errorf("revoke rotated token: %w", err)
	}
	var newID string
	err = tx.QueryRow(ctx, `
		INSERT INTO refresh_tokens (jti, tenant_id, user_id, token_hash, expires_at)
		VALUES ($1, $2, $3, $4, $5) RETURNING id`, newToken.JTI, newToken.TenantID,
		newToken.UserID, newToken.TokenHash, newToken.ExpiresAt).Scan(&newID)
	if err != nil {
		return fmt.Errorf("save rotated token: %w", err)
	}
	if _, err = tx.Exec(ctx, `UPDATE refresh_tokens SET replaced_by = $1 WHERE id = $2`, newID, oldID); err != nil {
		return fmt.Errorf("link rotated token: %w", err)
	}
	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit refresh rotation: %w", err)
	}
	return nil
}

func (r *PostgresRepository) RevokeRefresh(ctx context.Context, token RefreshRecord) error {
	command, err := r.db.Exec(ctx, `
		UPDATE refresh_tokens SET revoked_at = now()
		WHERE jti = $1 AND token_hash = $2 AND user_id = $3 AND tenant_id = $4 AND revoked_at IS NULL`,
		token.JTI, token.TokenHash, token.UserID, token.TenantID)
	if err != nil {
		return fmt.Errorf("revoke refresh token: %w", err)
	}
	if command.RowsAffected() == 0 {
		return ErrInvalidToken
	}
	return nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
