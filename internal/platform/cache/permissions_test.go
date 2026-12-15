package cache

import (
	"testing"
	"time"
)

func TestPermissionCacheTenantInvalidationAndExpiry(t *testing.T) {
	cache := NewPermissionCache(20 * time.Millisecond)
	cache.Set(PermissionKey("tenant-a", "user-a"), []string{"user:read"})
	cache.Set(PermissionKey("tenant-b", "user-b"), []string{"role:read"})
	cache.DeleteTenant("tenant-a")
	if _, ok := cache.Get(PermissionKey("tenant-a", "user-a")); ok {
		t.Fatal("tenant-a cache entry was not invalidated")
	}
	if _, ok := cache.Get(PermissionKey("tenant-b", "user-b")); !ok {
		t.Fatal("tenant-b cache entry was incorrectly invalidated")
	}
	time.Sleep(25 * time.Millisecond)
	if _, ok := cache.Get(PermissionKey("tenant-b", "user-b")); ok {
		t.Fatal("expired cache entry was returned")
	}
}
