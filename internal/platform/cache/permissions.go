package cache

import (
	"strings"
	"sync"
	"time"
)

type permissionEntry struct {
	permissions map[string]struct{}
	expiresAt   time.Time
}

type PermissionCache struct {
	mu      sync.RWMutex
	ttl     time.Duration
	maxSize int
	entries map[string]permissionEntry
}

func NewPermissionCache(ttl time.Duration) *PermissionCache {
	return &PermissionCache{ttl: ttl, maxSize: 10_000, entries: make(map[string]permissionEntry)}
}

func (c *PermissionCache) Get(key string) (map[string]struct{}, bool) {
	c.mu.RLock()
	entry, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok || time.Now().After(entry.expiresAt) {
		if ok {
			c.Delete(key)
		}
		return nil, false
	}
	return entry.permissions, true
}

func (c *PermissionCache) Set(key string, permissions []string) {
	set := make(map[string]struct{}, len(permissions))
	for _, permission := range permissions {
		set[permission] = struct{}{}
	}
	c.mu.Lock()
	if len(c.entries) >= c.maxSize {
		now := time.Now()
		for key, entry := range c.entries {
			if now.After(entry.expiresAt) {
				delete(c.entries, key)
			}
		}
		if len(c.entries) >= c.maxSize {
			for key := range c.entries {
				delete(c.entries, key)
				break
			}
		}
	}
	c.entries[key] = permissionEntry{permissions: set, expiresAt: time.Now().Add(c.ttl)}
	c.mu.Unlock()
}

func (c *PermissionCache) Delete(key string) {
	c.mu.Lock()
	delete(c.entries, key)
	c.mu.Unlock()
}

func (c *PermissionCache) DeleteTenant(tenantID string) {
	prefix := tenantID + ":"
	c.mu.Lock()
	for key := range c.entries {
		if strings.HasPrefix(key, prefix) {
			delete(c.entries, key)
		}
	}
	c.mu.Unlock()
}

func PermissionKey(tenantID, userID string) string { return tenantID + ":" + userID }
