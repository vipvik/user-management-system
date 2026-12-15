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
    ('audit', 'read', 'View tenant audit events')
ON CONFLICT (resource, action) DO UPDATE SET description = EXCLUDED.description;

INSERT INTO tenants (id, name, code, status)
VALUES ('11111111-1111-4111-8111-111111111111', 'Demo Organization', 'demo', 'active')
ON CONFLICT (id) DO NOTHING;

INSERT INTO users (id, email, password_hash)
VALUES (
    '22222222-2222-4222-8222-222222222222',
    'admin@example.com',
    crypt('Admin12345!', gen_salt('bf', 12))
)
ON CONFLICT (id) DO NOTHING;

INSERT INTO user_tenants (tenant_id, user_id, display_name)
VALUES (
    '11111111-1111-4111-8111-111111111111',
    '22222222-2222-4222-8222-222222222222',
    'Demo Administrator'
)
ON CONFLICT (tenant_id, user_id) DO UPDATE SET deleted_at = NULL, status = 'active';

INSERT INTO roles (id, tenant_id, name, description, is_system)
VALUES
    ('33333333-3333-4333-8333-333333333333', '11111111-1111-4111-8111-111111111111', 'Admin', 'Full tenant administrator', true),
    ('44444444-4444-4444-8444-444444444444', '11111111-1111-4111-8111-111111111111', 'Member', 'Basic tenant member', true)
ON CONFLICT (id) DO NOTHING;

INSERT INTO role_permissions (tenant_id, role_id, permission_id)
SELECT '11111111-1111-4111-8111-111111111111', '33333333-3333-4333-8333-333333333333', id
FROM permissions
ON CONFLICT DO NOTHING;

INSERT INTO role_permissions (tenant_id, role_id, permission_id)
SELECT '11111111-1111-4111-8111-111111111111', '44444444-4444-4444-8444-444444444444', id
FROM permissions
WHERE code IN ('tenant:read', 'user:read', 'role:read')
ON CONFLICT DO NOTHING;

INSERT INTO user_tenant_roles (tenant_id, user_id, role_id)
VALUES (
    '11111111-1111-4111-8111-111111111111',
    '22222222-2222-4222-8222-222222222222',
    '33333333-3333-4333-8333-333333333333'
)
ON CONFLICT DO NOTHING;
