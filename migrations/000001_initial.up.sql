CREATE EXTENSION IF NOT EXISTS citext;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE tenants (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name        varchar(160) NOT NULL,
    code        citext NOT NULL UNIQUE CHECK (
        code::text ~ '^[a-z0-9][a-z0-9-]{2,39}$' AND code::text = lower(code::text)
    ),
    status      varchar(16) NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE users (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    email          citext NOT NULL UNIQUE,
    password_hash  text NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);

-- Profile and lifecycle data live on the membership so changing or deleting a
-- user in one tenant cannot mutate that user's presence in another tenant.
CREATE TABLE user_tenants (
    tenant_id    uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id      uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    display_name varchar(160) NOT NULL,
    status       varchar(16) NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    deleted_at   timestamptz,
    PRIMARY KEY (tenant_id, user_id)
);

CREATE TABLE roles (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        citext NOT NULL,
    description varchar(500) NOT NULL DEFAULT '',
    is_system   boolean NOT NULL DEFAULT false,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name),
    UNIQUE (tenant_id, id)
);

CREATE TABLE permissions (
    id          smallserial PRIMARY KEY,
    resource    varchar(80) NOT NULL,
    action      varchar(80) NOT NULL,
    description varchar(500) NOT NULL DEFAULT '',
    code        varchar(161) GENERATED ALWAYS AS (resource || ':' || action) STORED,
    UNIQUE (resource, action),
    UNIQUE (code)
);

-- The permission catalog is application reference data, so it belongs in the
-- migration. The seed file only adds a local demo tenant and remains optional.
INSERT INTO permissions (resource, action, description) VALUES
    ('tenant', 'read', 'View the current tenant'),
    ('tenant', 'update', 'Update or suspend the current tenant'),
    ('user', 'create', 'Create users or add an existing user to the tenant'),
    ('user', 'read', 'View and list tenant users'),
    ('user', 'update', 'Update tenant user profiles'),
    ('user', 'delete', 'Soft-delete tenant memberships'),
    ('role', 'create', 'Create tenant roles'),
    ('role', 'read', 'View tenant roles and permissions'),
    ('role', 'update', 'Update roles and their permissions'),
    ('role', 'delete', 'Delete non-system roles'),
    ('assignment', 'update', 'Assign or remove user roles'),
    ('audit', 'read', 'View tenant audit events');

CREATE TABLE role_permissions (
    tenant_id    uuid NOT NULL,
    role_id      uuid NOT NULL,
    permission_id smallint NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (role_id, permission_id),
    FOREIGN KEY (tenant_id, role_id) REFERENCES roles(tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE user_tenant_roles (
    tenant_id uuid NOT NULL,
    user_id   uuid NOT NULL,
    role_id   uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, user_id, role_id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES user_tenants(tenant_id, user_id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, role_id) REFERENCES roles(tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE refresh_tokens (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    jti         varchar(64) NOT NULL UNIQUE,
    tenant_id   uuid NOT NULL,
    user_id     uuid NOT NULL,
    token_hash  char(64) NOT NULL UNIQUE,
    expires_at  timestamptz NOT NULL,
    revoked_at  timestamptz,
    replaced_by uuid REFERENCES refresh_tokens(id),
    created_at  timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, user_id) REFERENCES user_tenants(tenant_id, user_id) ON DELETE CASCADE
);

CREATE TABLE audit_logs (
    id            bigserial PRIMARY KEY,
    tenant_id     uuid REFERENCES tenants(id) ON DELETE SET NULL,
    actor_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
    action        varchar(120) NOT NULL,
    target_type   varchar(80) NOT NULL,
    target_id     varchar(120) NOT NULL,
    metadata      jsonb NOT NULL DEFAULT '{}'::jsonb,
    ip_address    inet,
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_user_tenants_active_list
    ON user_tenants (tenant_id, created_at DESC, user_id)
    WHERE deleted_at IS NULL;
CREATE INDEX idx_user_tenants_search
    ON user_tenants (tenant_id, lower(display_name) text_pattern_ops)
    WHERE deleted_at IS NULL;
CREATE INDEX idx_users_email_prefix ON users (lower(email::text) text_pattern_ops);
CREATE INDEX idx_roles_tenant ON roles (tenant_id, name);
CREATE INDEX idx_role_permissions_tenant_role ON role_permissions (tenant_id, role_id);
CREATE INDEX idx_user_roles_lookup ON user_tenant_roles (tenant_id, user_id, role_id);
CREATE INDEX idx_refresh_tokens_active ON refresh_tokens (tenant_id, user_id, expires_at)
    WHERE revoked_at IS NULL;
CREATE INDEX idx_audit_tenant_time ON audit_logs (tenant_id, created_at DESC, id DESC);
CREATE INDEX idx_audit_actor_time ON audit_logs (actor_user_id, created_at DESC);
