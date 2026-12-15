package integration

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/example/multitenant-ums/internal/platform/database"
	userdomain "github.com/example/multitenant-ums/internal/user"
	"github.com/jackc/pgx/v5"
)

func TestRepositoryCannotReadUserAcrossTenant(t *testing.T) {
	databaseURL := os.Getenv("INTEGRATION_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set INTEGRATION_DATABASE_URL to run PostgreSQL integration tests")
	}
	ctx := context.Background()
	db, err := database.Open(ctx, databaseURL, 4)
	if err != nil {
		t.Fatalf("connect to integration database: %v", err)
	}
	t.Cleanup(db.Close)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	var tenantA, tenantB, userA, userB string
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := db.Exec(cleanupCtx, `DELETE FROM tenants WHERE id::text = ANY($1::text[])`, []string{tenantA, tenantB}); err != nil {
			t.Errorf("clean up test tenants: %v", err)
		}
		if _, err := db.Exec(cleanupCtx, `DELETE FROM users WHERE id::text = ANY($1::text[])`, []string{userA, userB}); err != nil {
			t.Errorf("clean up test users: %v", err)
		}
	})
	if err := db.QueryRow(ctx, `INSERT INTO tenants (name, code) VALUES ('Test A', $1) RETURNING id`, "test-a-"+suffix).Scan(&tenantA); err != nil {
		t.Fatalf("create tenant A (are migrations applied?): %v", err)
	}
	if err := db.QueryRow(ctx, `INSERT INTO tenants (name, code) VALUES ('Test B', $1) RETURNING id`, "test-b-"+suffix).Scan(&tenantB); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `INSERT INTO users (email, password_hash) VALUES ($1, 'test') RETURNING id`, "a-"+suffix+"@example.com").Scan(&userA); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `INSERT INTO users (email, password_hash) VALUES ($1, 'test') RETURNING id`, "b-"+suffix+"@example.com").Scan(&userB); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO user_tenants (tenant_id, user_id, display_name) VALUES ($1, $2, 'User A'), ($3, $4, 'User B')`, tenantA, userA, tenantB, userB); err != nil {
		t.Fatal(err)
	}

	repository := userdomain.NewPostgresRepository(db)
	if _, err := repository.Get(ctx, tenantA, userA); err != nil {
		t.Fatalf("same-tenant read failed: %v", err)
	}
	if _, err := repository.Get(ctx, tenantA, userB); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant read error = %v, want pgx.ErrNoRows", err)
	}
}
