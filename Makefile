.PHONY: run test integration-test lint migrate seed down

GO_LINK_FLAGS :=
ifeq ($(shell uname -s),Darwin)
GO_LINK_FLAGS := -ldflags=-linkmode=external
endif

run:
	go run $(GO_LINK_FLAGS) ./cmd/api

test:
	INTEGRATION_DATABASE_URL= go test $(GO_LINK_FLAGS) ./...

integration-test:
	INTEGRATION_DATABASE_URL="$${INTEGRATION_DATABASE_URL:-postgres://ums:ums@127.0.0.1:5432/ums?sslmode=disable}" \
		go test $(GO_LINK_FLAGS) -count=1 -v ./internal/integration/...

lint:
	go vet ./...

migrate:
	psql "$${DATABASE_URL}" -v ON_ERROR_STOP=1 -f migrations/000001_initial.up.sql

seed:
	psql "$${DATABASE_URL}" -v ON_ERROR_STOP=1 -f seeds/001_seed.sql

down:
	psql "$${DATABASE_URL}" -v ON_ERROR_STOP=1 -f migrations/000001_initial.down.sql
