# Database ER diagram

```mermaid
erDiagram
    TENANTS ||--o{ USER_TENANTS : contains
    USERS ||--o{ USER_TENANTS : joins
    TENANTS ||--o{ ROLES : owns
    ROLES ||--o{ ROLE_PERMISSIONS : grants
    PERMISSIONS ||--o{ ROLE_PERMISSIONS : included_in
    USER_TENANTS ||--o{ USER_TENANT_ROLES : receives
    ROLES ||--o{ USER_TENANT_ROLES : assigned_as
    USER_TENANTS ||--o{ REFRESH_TOKENS : authenticates_with
    TENANTS ||--o{ AUDIT_LOGS : records
    USERS ||--o{ AUDIT_LOGS : acts

    TENANTS {
        uuid id PK
        citext code UK
        varchar name
        varchar status
        timestamptz created_at
        timestamptz updated_at
    }
    USERS {
        uuid id PK
        citext email UK
        text password_hash
        timestamptz created_at
        timestamptz updated_at
    }
    USER_TENANTS {
        uuid tenant_id PK,FK
        uuid user_id PK,FK
        varchar display_name
        varchar status
        timestamptz deleted_at
    }
    ROLES {
        uuid id PK
        uuid tenant_id FK
        citext name
        boolean is_system
    }
    PERMISSIONS {
        smallint id PK
        varchar resource
        varchar action
        varchar code UK
    }
    ROLE_PERMISSIONS {
        uuid tenant_id FK
        uuid role_id PK,FK
        smallint permission_id PK,FK
    }
    USER_TENANT_ROLES {
        uuid tenant_id PK,FK
        uuid user_id PK,FK
        uuid role_id PK,FK
    }
    REFRESH_TOKENS {
        uuid id PK
        varchar jti UK
        uuid tenant_id FK
        uuid user_id FK
        char token_hash UK
        timestamptz expires_at
        timestamptz revoked_at
        uuid replaced_by FK
    }
    AUDIT_LOGS {
        bigint id PK
        uuid tenant_id FK
        uuid actor_user_id FK
        varchar action
        varchar target_type
        varchar target_id
        jsonb metadata
        inet ip_address
        timestamptz created_at
    }
```

`user_tenants` is the tenant-owned user record. Its composite primary key is repeated in role assignments and refresh tokens. Roles have a unique `(tenant_id, id)` key so the database can enforce that assignments and permission mappings stay inside the same tenant, even if application checks regress.
