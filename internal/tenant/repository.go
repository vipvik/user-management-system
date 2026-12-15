package tenant

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Repository interface {
	Get(context.Context, string) (Tenant, error)
	Update(context.Context, string, UpdateRequest) (Tenant, error)
}

type PostgresRepository struct{ db *pgxpool.Pool }

func NewPostgresRepository(db *pgxpool.Pool) *PostgresRepository {
	return &PostgresRepository{db: db}
}

func (r *PostgresRepository) Get(ctx context.Context, tenantID string) (Tenant, error) {
	var tenant Tenant
	err := r.db.QueryRow(ctx, `
		SELECT id, name, code, status, created_at, updated_at
		FROM tenants WHERE id = $1`, tenantID).
		Scan(&tenant.ID, &tenant.Name, &tenant.Code, &tenant.Status, &tenant.CreatedAt, &tenant.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Tenant{}, pgx.ErrNoRows
	}
	if err != nil {
		return Tenant{}, fmt.Errorf("get tenant: %w", err)
	}
	return tenant, nil
}

func (r *PostgresRepository) Update(ctx context.Context, tenantID string, request UpdateRequest) (Tenant, error) {
	var tenant Tenant
	err := r.db.QueryRow(ctx, `
		UPDATE tenants
		SET name = COALESCE($2, name), status = COALESCE($3, status), updated_at = now()
		WHERE id = $1
		RETURNING id, name, code, status, created_at, updated_at`, tenantID, request.Name, request.Status).
		Scan(&tenant.ID, &tenant.Name, &tenant.Code, &tenant.Status, &tenant.CreatedAt, &tenant.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Tenant{}, pgx.ErrNoRows
	}
	if err != nil {
		return Tenant{}, fmt.Errorf("update tenant: %w", err)
	}
	return tenant, nil
}
