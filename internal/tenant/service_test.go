package tenant

import (
	"context"
	"errors"
	"testing"
)

type fakeRepository struct{ calls int }

func (f *fakeRepository) Get(context.Context, string) (Tenant, error) {
	f.calls++
	return Tenant{}, errors.New("unexpected repository call")
}
func (f *fakeRepository) Update(context.Context, string, UpdateRequest) (Tenant, error) {
	f.calls++
	return Tenant{}, errors.New("unexpected repository call")
}

func TestCrossTenantGetReturnsNotFoundWithoutRepositoryAccess(t *testing.T) {
	repository := &fakeRepository{}
	service := NewService(repository, nil, nil)
	_, err := service.Get(context.Background(), "tenant-from-token", "tenant-from-path")
	if err == nil || err.Error() != "resource not found" {
		t.Fatalf("expected not found, got %v", err)
	}
	if repository.calls != 0 {
		t.Fatalf("repository called %d times for a cross-tenant request", repository.calls)
	}
}
