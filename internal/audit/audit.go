package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/example/multitenant-ums/internal/platform/httpx"
	"github.com/example/multitenant-ums/internal/platform/validate"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Event struct {
	ID          int64          `json:"id"`
	TenantID    string         `json:"tenant_id"`
	ActorUserID string         `json:"actor_user_id,omitempty"`
	Action      string         `json:"action"`
	TargetType  string         `json:"target_type"`
	TargetID    string         `json:"target_id"`
	Metadata    map[string]any `json:"metadata"`
	IPAddress   string         `json:"ip_address,omitempty"`
	CreatedAt   time.Time      `json:"created_at"`
}

type Filter struct {
	Action  string
	ActorID string
	Limit   int
	Offset  int
}

type Repository interface {
	Record(context.Context, Event) error
	List(context.Context, string, Filter) ([]Event, int64, error)
}

type PostgresRepository struct{ db *pgxpool.Pool }

func NewPostgresRepository(db *pgxpool.Pool) *PostgresRepository {
	return &PostgresRepository{db: db}
}

func (r *PostgresRepository) Record(ctx context.Context, event Event) error {
	metadata, err := json.Marshal(event.Metadata)
	if err != nil {
		return fmt.Errorf("marshal audit metadata: %w", err)
	}
	_, err = r.db.Exec(ctx, `
		INSERT INTO audit_logs
			(tenant_id, actor_user_id, action, target_type, target_id, metadata, ip_address)
		VALUES ($1, NULLIF($2, '')::uuid, $3, $4, $5, $6, NULLIF($7, '')::inet)`,
		event.TenantID, event.ActorUserID, event.Action, event.TargetType, event.TargetID, metadata, event.IPAddress)
	if err != nil {
		return fmt.Errorf("record audit event: %w", err)
	}
	return nil
}

func (r *PostgresRepository) List(ctx context.Context, tenantID string, filter Filter) ([]Event, int64, error) {
	rows, err := r.db.Query(ctx, `
		SELECT id, tenant_id, COALESCE(actor_user_id::text, ''), action, target_type,
		       target_id, metadata, COALESCE(host(ip_address), ''), created_at,
		       count(*) OVER()
		FROM audit_logs
		WHERE tenant_id = $1
		  AND ($2 = '' OR action = $2)
		  AND ($3 = '' OR actor_user_id = NULLIF($3, '')::uuid)
		ORDER BY created_at DESC, id DESC
		LIMIT $4 OFFSET $5`, tenantID, filter.Action, filter.ActorID, filter.Limit, filter.Offset)
	if err != nil {
		return nil, 0, fmt.Errorf("list audit events: %w", err)
	}
	defer rows.Close()
	events := make([]Event, 0)
	var total int64
	for rows.Next() {
		var event Event
		var metadata []byte
		if err := rows.Scan(&event.ID, &event.TenantID, &event.ActorUserID, &event.Action,
			&event.TargetType, &event.TargetID, &metadata, &event.IPAddress, &event.CreatedAt, &total); err != nil {
			return nil, 0, fmt.Errorf("scan audit event: %w", err)
		}
		_ = json.Unmarshal(metadata, &event.Metadata)
		events = append(events, event)
	}
	return events, total, rows.Err()
}

type Service struct{ repository Repository }

func NewService(repository Repository) *Service { return &Service{repository: repository} }

func (s *Service) Record(ctx context.Context, event Event) error {
	return s.repository.Record(ctx, event)
}

func (s *Service) List(ctx context.Context, tenantID, requestedTenantID string, filter Filter) ([]Event, int64, error) {
	if tenantID != requestedTenantID {
		return nil, 0, httpx.ErrNotFound
	}
	if filter.ActorID != "" && !validate.UUID(filter.ActorID) {
		return nil, 0, httpx.NewError(422, "validation_error", "actor_id must be a UUID")
	}
	return s.repository.List(ctx, tenantID, filter)
}
