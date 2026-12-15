package authn

import (
	"strings"
	"testing"
	"time"
)

func TestTokenManagerScopesAndTypesTokens(t *testing.T) {
	manager := NewTokenManager(strings.Repeat("s", 32), "test-suite", time.Minute, time.Hour)
	raw, expiresAt, err := manager.Access("user-1", "tenant-1", "person@example.com")
	if err != nil {
		t.Fatalf("issue access token: %v", err)
	}
	if time.Until(expiresAt) <= 0 {
		t.Fatal("expected a future expiry")
	}
	claims, err := manager.Parse(raw, AccessToken)
	if err != nil {
		t.Fatalf("parse access token: %v", err)
	}
	if claims.Subject != "user-1" || claims.TenantID != "tenant-1" || claims.Email != "person@example.com" {
		t.Fatalf("unexpected claims: %#v", claims)
	}
	if _, err := manager.Parse(raw, RefreshToken); err == nil {
		t.Fatal("access token must not be accepted as a refresh token")
	}
}

func TestTokenManagerRejectsTampering(t *testing.T) {
	manager := NewTokenManager(strings.Repeat("s", 32), "test-suite", time.Minute, time.Hour)
	raw, _, err := manager.Access("user-1", "tenant-1", "person@example.com")
	if err != nil {
		t.Fatal(err)
	}
	// Change a signature byte by replacing its first Base64URL character.
	signatureStart := strings.LastIndexByte(raw, '.') + 1
	replacement := "A"
	if raw[signatureStart] == 'A' {
		replacement = "B"
	}
	tampered := raw[:signatureStart] + replacement + raw[signatureStart+1:]
	if _, err := manager.Parse(tampered, AccessToken); err == nil {
		t.Fatal("tampered token was accepted")
	}
}
