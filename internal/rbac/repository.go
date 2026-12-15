package rbac

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrDuplicate         = errors.New("role name already exists")
	ErrSystemRole        = errors.New("system role cannot be deleted")
	ErrInvalidPermission = errors.New("one or more permissions are invalid")
	ErrInvalidRole       = errors.New("one or more roles are invalid")
)

type Repository interface {
	CreateRole(context.Context, string, CreateRoleRequest) (Role, error)
	GetRole(context.Context, string, string) (Role, error)
	ListRoles(context.Context, string) ([]Role, error)
	UpdateRole(context.Context, string, string, UpdateRoleRequest) (Role, error)
	DeleteRole(context.Context, string, string) error
	SetPermissions(context.Context, string, string, []string) (Role, error)
	ListPermissions(context.Context) ([]Permission, error)
	AssignRoles(context.Context, string, string, []string) error
	PermissionCodes(context.Context, string, string) ([]string, error)
}

type PostgresRepository struct{ db *pgxpool.Pool }

func NewPostgresRepository(db *pgxpool.Pool) *PostgresRepository {
	return &PostgresRepository{db: db}
}

func (r *PostgresRepository) CreateRole(ctx context.Context, tenantID string, request CreateRoleRequest) (Role, error) {
	var role Role
	err := r.db.QueryRow(ctx, `
		INSERT INTO roles (tenant_id, name, description)
		VALUES ($1, $2, $3)
		RETURNING id, tenant_id, name, description, is_system, created_at, updated_at`,
		tenantID, request.Name, request.Description).
		Scan(&role.ID, &role.TenantID, &role.Name, &role.Description, &role.IsSystem, &role.CreatedAt, &role.UpdatedAt)
	if isUnique(err) {
		return Role{}, ErrDuplicate
	}
	if err != nil {
		return Role{}, fmt.Errorf("create role: %w", err)
	}
	role.Permissions = []string{}
	return role, nil
}

func (r *PostgresRepository) GetRole(ctx context.Context, tenantID, roleID string) (Role, error) {
	var role Role
	err := r.db.QueryRow(ctx, `
		SELECT r.id, r.tenant_id, r.name, r.description, r.is_system, r.created_at, r.updated_at,
		       COALESCE(array_agg(p.code ORDER BY p.code) FILTER (WHERE p.id IS NOT NULL), ARRAY[]::varchar[])
		FROM roles r
		LEFT JOIN role_permissions rp ON rp.tenant_id = r.tenant_id AND rp.role_id = r.id
		LEFT JOIN permissions p ON p.id = rp.permission_id
		WHERE r.tenant_id = $1 AND r.id = $2
		GROUP BY r.id`, tenantID, roleID).
		Scan(&role.ID, &role.TenantID, &role.Name, &role.Description, &role.IsSystem,
			&role.CreatedAt, &role.UpdatedAt, &role.Permissions)
	if errors.Is(err, pgx.ErrNoRows) {
		return Role{}, pgx.ErrNoRows
	}
	if err != nil {
		return Role{}, fmt.Errorf("get role: %w", err)
	}
	return role, nil
}

func (r *PostgresRepository) ListRoles(ctx context.Context, tenantID string) ([]Role, error) {
	rows, err := r.db.Query(ctx, `
		SELECT r.id, r.tenant_id, r.name, r.description, r.is_system, r.created_at, r.updated_at,
		       COALESCE(array_agg(p.code ORDER BY p.code) FILTER (WHERE p.id IS NOT NULL), ARRAY[]::varchar[])
		FROM roles r
		LEFT JOIN role_permissions rp ON rp.tenant_id = r.tenant_id AND rp.role_id = r.id
		LEFT JOIN permissions p ON p.id = rp.permission_id
		WHERE r.tenant_id = $1
		GROUP BY r.id ORDER BY r.name, r.id`, tenantID)
	if err != nil {
		return nil, fmt.Errorf("list roles: %w", err)
	}
	defer rows.Close()
	roles := make([]Role, 0)
	for rows.Next() {
		var role Role
		if err := rows.Scan(&role.ID, &role.TenantID, &role.Name, &role.Description, &role.IsSystem,
			&role.CreatedAt, &role.UpdatedAt, &role.Permissions); err != nil {
			return nil, fmt.Errorf("scan role: %w", err)
		}
		roles = append(roles, role)
	}
	return roles, rows.Err()
}

func (r *PostgresRepository) UpdateRole(ctx context.Context, tenantID, roleID string, request UpdateRoleRequest) (Role, error) {
	command, err := r.db.Exec(ctx, `
		UPDATE roles SET name = COALESCE($3, name), description = COALESCE($4, description), updated_at = now()
		WHERE tenant_id = $1 AND id = $2`, tenantID, roleID, request.Name, request.Description)
	if isUnique(err) {
		return Role{}, ErrDuplicate
	}
	if err != nil {
		return Role{}, fmt.Errorf("update role: %w", err)
	}
	if command.RowsAffected() == 0 {
		return Role{}, pgx.ErrNoRows
	}
	return r.GetRole(ctx, tenantID, roleID)
}

func (r *PostgresRepository) DeleteRole(ctx context.Context, tenantID, roleID string) error {
	var system bool
	err := r.db.QueryRow(ctx, `SELECT is_system FROM roles WHERE tenant_id = $1 AND id = $2`, tenantID, roleID).Scan(&system)
	if errors.Is(err, pgx.ErrNoRows) {
		return pgx.ErrNoRows
	}
	if err != nil {
		return fmt.Errorf("find role for deletion: %w", err)
	}
	if system {
		return ErrSystemRole
	}
	if _, err := r.db.Exec(ctx, `DELETE FROM roles WHERE tenant_id = $1 AND id = $2`, tenantID, roleID); err != nil {
		return fmt.Errorf("delete role: %w", err)
	}
	return nil
}

func (r *PostgresRepository) SetPermissions(ctx context.Context, tenantID, roleID string, codes []string) (Role, error) {
	tx, err := r.db.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return Role{}, fmt.Errorf("begin permission update: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var exists bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM roles WHERE tenant_id = $1 AND id = $2)`, tenantID, roleID).Scan(&exists); err != nil {
		return Role{}, fmt.Errorf("check role: %w", err)
	}
	if !exists {
		return Role{}, pgx.ErrNoRows
	}
	var count int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM permissions WHERE code = ANY($1::varchar[])`, codes).Scan(&count); err != nil {
		return Role{}, fmt.Errorf("validate permissions: %w", err)
	}
	if count != len(codes) {
		return Role{}, ErrInvalidPermission
	}
	if _, err = tx.Exec(ctx, `DELETE FROM role_permissions WHERE tenant_id = $1 AND role_id = $2`, tenantID, roleID); err != nil {
		return Role{}, fmt.Errorf("clear permissions: %w", err)
	}
	if len(codes) > 0 {
		if _, err = tx.Exec(ctx, `
			INSERT INTO role_permissions (tenant_id, role_id, permission_id)
			SELECT $1, $2, id FROM permissions WHERE code = ANY($3::varchar[])`, tenantID, roleID, codes); err != nil {
			return Role{}, fmt.Errorf("set permissions: %w", err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return Role{}, fmt.Errorf("commit permission update: %w", err)
	}
	return r.GetRole(ctx, tenantID, roleID)
}

func (r *PostgresRepository) ListPermissions(ctx context.Context) ([]Permission, error) {
	rows, err := r.db.Query(ctx, `SELECT id, code, resource, action, description FROM permissions ORDER BY code`)
	if err != nil {
		return nil, fmt.Errorf("list permissions: %w", err)
	}
	defer rows.Close()
	permissions := make([]Permission, 0)
	for rows.Next() {
		var permission Permission
		if err := rows.Scan(&permission.ID, &permission.Code, &permission.Resource, &permission.Action, &permission.Description); err != nil {
			return nil, fmt.Errorf("scan permission: %w", err)
		}
		permissions = append(permissions, permission)
	}
	return permissions, rows.Err()
}

func (r *PostgresRepository) AssignRoles(ctx context.Context, tenantID, userID string, roleIDs []string) error {
	tx, err := r.db.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("begin role assignment: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var exists bool
	err = tx.QueryRow(ctx, `
		SELECT EXISTS(SELECT 1 FROM user_tenants WHERE tenant_id = $1 AND user_id = $2 AND deleted_at IS NULL)`,
		tenantID, userID).Scan(&exists)
	if err != nil {
		return fmt.Errorf("check user membership: %w", err)
	}
	if !exists {
		return pgx.ErrNoRows
	}
	var count int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM roles WHERE tenant_id = $1 AND id::text = ANY($2::text[])`, tenantID, roleIDs).Scan(&count); err != nil {
		return fmt.Errorf("validate roles: %w", err)
	}
	if count != len(roleIDs) {
		return ErrInvalidRole
	}
	if _, err = tx.Exec(ctx, `DELETE FROM user_tenant_roles WHERE tenant_id = $1 AND user_id = $2`, tenantID, userID); err != nil {
		return fmt.Errorf("clear role assignments: %w", err)
	}
	if len(roleIDs) > 0 {
		if _, err = tx.Exec(ctx, `
			INSERT INTO user_tenant_roles (tenant_id, user_id, role_id)
			SELECT $1, $2, id FROM roles WHERE tenant_id = $1 AND id::text = ANY($3::text[])`, tenantID, userID, roleIDs); err != nil {
			return fmt.Errorf("assign roles: %w", err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit role assignment: %w", err)
	}
	return nil
}

func (r *PostgresRepository) PermissionCodes(ctx context.Context, tenantID, userID string) ([]string, error) {
	rows, err := r.db.Query(ctx, `
		SELECT DISTINCT p.code
		FROM user_tenants ut
		JOIN tenants t ON t.id = ut.tenant_id AND t.status = 'active'
		JOIN user_tenant_roles utr ON utr.tenant_id = ut.tenant_id AND utr.user_id = ut.user_id
		JOIN role_permissions rp ON rp.tenant_id = utr.tenant_id AND rp.role_id = utr.role_id
		JOIN permissions p ON p.id = rp.permission_id
		WHERE ut.tenant_id = $1 AND ut.user_id = $2
		  AND ut.deleted_at IS NULL AND ut.status = 'active'`, tenantID, userID)
	if err != nil {
		return nil, fmt.Errorf("load permissions: %w", err)
	}
	defer rows.Close()
	codes := make([]string, 0)
	for rows.Next() {
		var code string
		if err := rows.Scan(&code); err != nil {
			return nil, fmt.Errorf("scan permission code: %w", err)
		}
		codes = append(codes, code)
	}
	return codes, rows.Err()
}

func isUnique(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
