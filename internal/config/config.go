package config

import (
	"fmt"
	"os"
	"strconv"
	"time"
)

type Config struct {
	Environment        string
	Address            string
	DatabaseURL        string
	JWTSecret          string
	JWTIssuer          string
	AccessTokenTTL     time.Duration
	RefreshTokenTTL    time.Duration
	PermissionCacheTTL time.Duration
	DBMaxConnections   int32
}

func Load() (Config, error) {
	cfg := Config{
		Environment:        value("APP_ENV", "development"),
		Address:            value("HTTP_ADDR", ":8080"),
		DatabaseURL:        value("DATABASE_URL", "postgres://ums:ums@localhost:5432/ums?sslmode=disable"),
		JWTSecret:          value("JWT_SECRET", "development-secret-change-me"),
		JWTIssuer:          value("JWT_ISSUER", "multi-tenant-ums"),
		AccessTokenTTL:     duration("ACCESS_TOKEN_TTL", 15*time.Minute),
		RefreshTokenTTL:    duration("REFRESH_TOKEN_TTL", 7*24*time.Hour),
		PermissionCacheTTL: duration("PERMISSION_CACHE_TTL", 2*time.Minute),
		DBMaxConnections:   int32(integer("DB_MAX_CONNECTIONS", 20)),
	}
	if cfg.Environment == "production" && cfg.JWTSecret == "development-secret-change-me" {
		return Config{}, fmt.Errorf("JWT_SECRET must be set in production")
	}
	if len(cfg.JWTSecret) < 24 {
		return Config{}, fmt.Errorf("JWT_SECRET must contain at least 24 characters")
	}
	return cfg, nil
}

func value(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func duration(key string, fallback time.Duration) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return fallback
	}
	return d
}

func integer(key string, fallback int) int {
	v, err := strconv.Atoi(os.Getenv(key))
	if err != nil || v <= 0 {
		return fallback
	}
	return v
}
