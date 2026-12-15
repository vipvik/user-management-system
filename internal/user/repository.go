package user

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrMembershipExists = errors.New("user already belongs to tenant")
	ErrPasswordRequired = errors.New("password required for new user")
)

type CreateParams struct {
	Email        string
	DisplayName  string
	PasswordHash string
}

type Repository interface {
	CreateOrAttach(context.Context, string, CreateParams) (User, error)
	Get(context.Context, string, string) (User, error)
	List(context.Context, string, Filter) ([]User, int64, error)
	Update(context.Context, string, string, UpdateRequest) (User, error)
	SoftDelete(context.Context, string, string) error
}

type PostgresRepository struct{ db *pgxpool.Pool }

func NewPostgresRepository(db *pgxpool.Pool) *PostgresRepository {
	return &PostgresRepository{db: db}
}

func (r *PostgresRepository) CreateOrAttach(ctx context.Context, tenantID string, params CreateParams) (User, error) {
	tx, err := r.db.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return User{}, fmt.Errorf("begin user creation: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var userID string
	err = tx.QueryRow(ctx, `SELECT id FROM users WHERE email = $1`, params.Email).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		if params.PasswordHash == "" {
			return User{}, ErrPasswordRequired
		}
		err = tx.QueryRow(ctx, `
			INSERT INTO users (email, password_hash) VALUES ($1, $2)
			ON CONFLICT (email) DO NOTHING RETURNING id`,
			params.Email, params.PasswordHash).Scan(&userID)
		if errors.Is(err, pgx.ErrNoRows) {
			err = tx.QueryRow(ctx, `SELECT id FROM users WHERE email = $1`, params.Email).Scan(&userID)
		}
		if err != nil {
			return User{}, fmt.Errorf("create global user: %w", err)
		}
	} else if err != nil {
		return User{}, fmt.Errorf("find global user: %w", err)
	}

	var deletedAt *time.Time
	err = tx.QueryRow(ctx, `
		SELECT deleted_at FROM user_tenants WHERE tenant_id = $1 AND user_id = $2 FOR UPDATE`,
		tenantID, userID).Scan(&deletedAt)
	switch {
	case err == nil && deletedAt == nil:
		return User{}, ErrMembershipExists
	case err == nil:
		_, err = tx.Exec(ctx, `
			UPDATE user_tenants
			SET display_name = $3, status = 'active', deleted_at = NULL, updated_at = now()
			WHERE tenant_id = $1 AND user_id = $2`, tenantID, userID, params.DisplayName)
	case errors.Is(err, pgx.ErrNoRows):
		_, err = tx.Exec(ctx, `
			INSERT INTO user_tenants (tenant_id, user_id, display_name)
			VALUES ($1, $2, $3)`, tenantID, userID, params.DisplayName)
	}
	if err != nil {
		return User{}, fmt.Errorf("create tenant membership: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return User{}, fmt.Errorf("commit user creation: %w", err)
	}
	return r.Get(ctx, tenantID, userID)
}

func (r *PostgresRepository) Get(ctx context.Context, tenantID, userID string) (User, error) {
	var user User
	err := r.db.QueryRow(ctx, `
		SELECT u.id, u.email, ut.display_name, ut.status, ut.created_at, ut.updated_at,
		       COALESCE(array_agg(r.name::text ORDER BY r.name) FILTER (WHERE r.id IS NOT NULL), ARRAY[]::text[])
		FROM user_tenants ut
		JOIN users u ON u.id = ut.user_id
		LEFT JOIN user_tenant_roles utr ON utr.tenant_id = ut.tenant_id AND utr.user_id = ut.user_id
		LEFT JOIN roles r ON r.tenant_id = utr.tenant_id AND r.id = utr.role_id
		WHERE ut.tenant_id = $1 AND ut.user_id = $2 AND ut.deleted_at IS NULL
		GROUP BY u.id, u.email, ut.display_name, ut.status, ut.created_at, ut.updated_at`, tenantID, userID).
		Scan(&user.ID, &user.Email, &user.DisplayName, &user.Status, &user.CreatedAt, &user.UpdatedAt, &user.Roles)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, pgx.ErrNoRows
	}
	if err != nil {
		return User{}, fmt.Errorf("get user: %w", err)
	}
	return user, nil
}

func (r *PostgresRepository) List(ctx context.Context, tenantID string, filter Filter) ([]User, int64, error) {
	rows, err := r.db.Query(ctx, `
		SELECT u.id, u.email, ut.display_name, ut.status, ut.created_at, ut.updated_at,
		       COALESCE(role_names.names, ARRAY[]::text[]), count(*) OVER()
		FROM user_tenants ut
		JOIN users u ON u.id = ut.user_id
		LEFT JOIN LATERAL (
		    SELECT array_agg(r.name::text ORDER BY r.name) AS names
		    FROM user_tenant_roles utr
		    JOIN roles r ON r.tenant_id = utr.tenant_id AND r.id = utr.role_id
		    WHERE utr.tenant_id = ut.tenant_id AND utr.user_id = ut.user_id
		) role_names ON true
		WHERE ut.tenant_id = $1 AND ut.deleted_at IS NULL
		  AND ($2 = '' OR lower(ut.display_name) LIKE lower($2) || '%' OR lower(u.email::text) LIKE lower($2) || '%')
		  AND ($3 = '' OR ut.status = $3)
		ORDER BY ut.created_at DESC, u.id
		LIMIT $4 OFFSET $5`, tenantID, filter.Query, filter.Status, filter.Limit, filter.Offset)
	if err != nil {
		return nil, 0, fmt.Errorf("list users: %w", err)
	}
	defer rows.Close()
	users := make([]User, 0)
	var total int64
	for rows.Next() {
		var user User
		if err := rows.Scan(&user.ID, &user.Email, &user.DisplayName, &user.Status,
			&user.CreatedAt, &user.UpdatedAt, &user.Roles, &total); err != nil {
			return nil, 0, fmt.Errorf("scan user: %w", err)
		}
		users = append(users, user)
	}
	return users, total, rows.Err()
}

func (r *PostgresRepository) Update(ctx context.Context, tenantID, userID string, request UpdateRequest) (User, error) {
	command, err := r.db.Exec(ctx, `
		UPDATE user_tenants
		SET display_name = COALESCE($3, display_name), status = COALESCE($4, status), updated_at = now()
		WHERE tenant_id = $1 AND user_id = $2 AND deleted_at IS NULL`, tenantID, userID, request.DisplayName, request.Status)
	if err != nil {
		return User{}, fmt.Errorf("update user: %w", err)
	}
	if command.RowsAffected() == 0 {
		return User{}, pgx.ErrNoRows
	}
	return r.Get(ctx, tenantID, userID)
}

func (r *PostgresRepository) SoftDelete(ctx context.Context, tenantID, userID string) error {
	tx, err := r.db.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("begin user deletion: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	command, err := tx.Exec(ctx, `
		UPDATE user_tenants SET deleted_at = now(), updated_at = now()
		WHERE tenant_id = $1 AND user_id = $2 AND deleted_at IS NULL`, tenantID, userID)
	if err != nil {
		return fmt.Errorf("soft-delete user: %w", err)
	}
	if command.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	if _, err = tx.Exec(ctx, `
		DELETE FROM user_tenant_roles WHERE tenant_id = $1 AND user_id = $2`, tenantID, userID); err != nil {
		return fmt.Errorf("clear deleted user roles: %w", err)
	}
	if _, err = tx.Exec(ctx, `
		UPDATE refresh_tokens SET revoked_at = now()
		WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL`, tenantID, userID); err != nil {
		return fmt.Errorf("revoke deleted user sessions: %w", err)
	}
	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit user deletion: %w", err)
	}
	return nil
}
