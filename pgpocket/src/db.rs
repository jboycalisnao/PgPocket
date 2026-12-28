use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};
use sqlx::{postgres::PgPoolOptions, PgPool, Row};
use uuid::Uuid;

use crate::auth::{hash_password, verify_password};
use crate::models::{
    AdminInfo, ApiLogEntry, AppSettings, Collection, CreateCollectionRequest, CronJob, FieldType,
    PaginatedRecords, RateLimitRule, SchemaField, SqlConsoleResult, UpdateCollectionRequest,
    UpsertCronJobRequest,
};

pub async fn connect_pool(database_url: &str) -> Result<PgPool, sqlx::Error> {
    PgPoolOptions::new()
        .max_connections(20)
        .connect(database_url)
        .await
}

pub async fn run_migrations(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS _pgpocket_admins (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            email text UNIQUE NOT NULL,
            password_hash text NOT NULL,
            created timestamptz NOT NULL DEFAULT now(),
            updated timestamptz NOT NULL DEFAULT now()
        );
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS _pgpocket_collections (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            name text UNIQUE NOT NULL,
            collection_type text NOT NULL DEFAULT 'base',
            schema jsonb NOT NULL DEFAULT '[]'::jsonb,
            view_query text,
            list_rule text,
            view_rule text,
            create_rule text,
            update_rule text,
            delete_rule text,
            login_alert boolean NOT NULL DEFAULT false,
            created timestamptz NOT NULL DEFAULT now(),
            updated timestamptz NOT NULL DEFAULT now()
        );
        "#,
    )
    .execute(pool)
    .await?;

    // Backfill columns if upgrading an existing _pgpocket_collections table
    for col_ddl in [
        "ALTER TABLE _pgpocket_admins ADD COLUMN IF NOT EXISTS token_version integer NOT NULL DEFAULT 1",
        "ALTER TABLE _pgpocket_collections ADD COLUMN IF NOT EXISTS view_query text",
        "ALTER TABLE _pgpocket_collections ADD COLUMN IF NOT EXISTS list_rule text",
        "ALTER TABLE _pgpocket_collections ADD COLUMN IF NOT EXISTS view_rule text",
        "ALTER TABLE _pgpocket_collections ADD COLUMN IF NOT EXISTS create_rule text",
        "ALTER TABLE _pgpocket_collections ADD COLUMN IF NOT EXISTS update_rule text",
        "ALTER TABLE _pgpocket_collections ADD COLUMN IF NOT EXISTS delete_rule text",
        "ALTER TABLE _pgpocket_collections ADD COLUMN IF NOT EXISTS login_alert boolean NOT NULL DEFAULT false",
    ] {
        sqlx::query(col_ddl).execute(pool).await?;
    }

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS _pgpocket_settings (
            id integer PRIMARY KEY DEFAULT 1,
            app_name text NOT NULL DEFAULT 'PgPocket',
            app_url text NOT NULL DEFAULT 'http://127.0.0.1:8090',
            token_duration_hours integer NOT NULL DEFAULT 24,
            updated timestamptz NOT NULL DEFAULT now()
        );
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        INSERT INTO _pgpocket_settings (id, app_name, app_url, token_duration_hours)
        VALUES (1, 'PgPocket', 'http://127.0.0.1:8090', 24)
        ON CONFLICT (id) DO NOTHING;
        "#,
    )
    .execute(pool)
    .await?;

    for s_ddl in [
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS smtp_host text NOT NULL DEFAULT ''",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS smtp_port integer NOT NULL DEFAULT 587",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS smtp_username text NOT NULL DEFAULT ''",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS smtp_password text NOT NULL DEFAULT ''",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS sender_name text NOT NULL DEFAULT 'PgPocket'",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS sender_address text NOT NULL DEFAULT 'noreply@example.com'",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS s3_enabled boolean NOT NULL DEFAULT false",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS s3_endpoint text NOT NULL DEFAULT ''",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS s3_bucket text NOT NULL DEFAULT ''",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS s3_region text NOT NULL DEFAULT ''",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS s3_access_key text NOT NULL DEFAULT ''",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS s3_secret_key text NOT NULL DEFAULT ''",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS backups_s3_enabled boolean NOT NULL DEFAULT false",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS accent_color text NOT NULL DEFAULT '#606E8C'",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS batch_enabled boolean NOT NULL DEFAULT true",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS batch_max_requests integer NOT NULL DEFAULT 50",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS ip_proxy_enabled boolean NOT NULL DEFAULT false",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS trusted_proxy_headers text NOT NULL DEFAULT 'X-Forwarded-For'",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS rate_limit_enabled boolean NOT NULL DEFAULT false",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS rate_limit_max_requests integer NOT NULL DEFAULT 100",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS rate_limit_interval_sec integer NOT NULL DEFAULT 60",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS superuser_ips_enabled boolean NOT NULL DEFAULT false",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS superuser_ips text NOT NULL DEFAULT ''",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS hide_controls boolean NOT NULL DEFAULT false",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS batch_timeout_sec integer NOT NULL DEFAULT 3",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS batch_max_body_size bigint",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS ip_priority text NOT NULL DEFAULT 'Use rightmost IP'",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS rate_limit_rules jsonb NOT NULL DEFAULT '[{\"label\":\"*:auth\",\"max_requests\":10,\"interval_sec\":3,\"audience\":\"All\"},{\"label\":\"*:create\",\"max_requests\":20,\"interval_sec\":5,\"audience\":\"All\"},{\"label\":\"/api/batch\",\"max_requests\":3,\"interval_sec\":1,\"audience\":\"All\"},{\"label\":\"/api/\",\"max_requests\":300,\"interval_sec\":10,\"audience\":\"All\"},{\"label\":\"/\",\"max_requests\":300,\"interval_sec\":5,\"audience\":\"All\"}]'::jsonb",
        "ALTER TABLE _pgpocket_settings ADD COLUMN IF NOT EXISTS rate_limit_excluded_ips text NOT NULL DEFAULT ''",
    ] {
        sqlx::query(s_ddl).execute(pool).await?;
    }

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS _pgpocket_api_keys (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            name text NOT NULL,
            key_prefix text NOT NULL,
            key_hash text UNIQUE NOT NULL,
            last_used_at timestamptz,
            created timestamptz NOT NULL DEFAULT now()
        );
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS _pgpocket_oauth_providers (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            collection_name text NOT NULL DEFAULT 'users',
            provider text NOT NULL,
            enabled boolean NOT NULL DEFAULT false,
            client_id text NOT NULL DEFAULT '',
            client_secret text NOT NULL DEFAULT '',
            auth_url text NOT NULL DEFAULT '',
            token_url text NOT NULL DEFAULT '',
            user_info_url text NOT NULL DEFAULT '',
            scopes text NOT NULL DEFAULT '',
            created timestamptz NOT NULL DEFAULT now(),
            updated timestamptz NOT NULL DEFAULT now(),
            UNIQUE(collection_name, provider)
        );
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS _pgpocket_external_auths (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            collection_name text NOT NULL,
            record_id uuid NOT NULL,
            provider text NOT NULL,
            provider_id text NOT NULL,
            created timestamptz NOT NULL DEFAULT now(),
            UNIQUE(collection_name, provider, provider_id)
        );
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS _pgpocket_logs (
            id bigserial PRIMARY KEY,
            method text NOT NULL,
            path text NOT NULL,
            status integer NOT NULL,
            duration_ms integer NOT NULL,
            created timestamptz NOT NULL DEFAULT now()
        );
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        CREATE INDEX IF NOT EXISTS idx_pgpocket_logs_created
        ON _pgpocket_logs (created DESC);
        "#,
    )
    .execute(pool)
    .await?;

    for log_ddl in [
        "ALTER TABLE _pgpocket_logs ADD COLUMN IF NOT EXISTS log_id text NOT NULL DEFAULT ''",
        "ALTER TABLE _pgpocket_logs ADD COLUMN IF NOT EXISTS auth text NOT NULL DEFAULT ''",
        "ALTER TABLE _pgpocket_logs ADD COLUMN IF NOT EXISTS referer text NOT NULL DEFAULT ''",
        "ALTER TABLE _pgpocket_logs ADD COLUMN IF NOT EXISTS remote_ip text NOT NULL DEFAULT ''",
        "ALTER TABLE _pgpocket_logs ADD COLUMN IF NOT EXISTS user_ip text NOT NULL DEFAULT ''",
        "ALTER TABLE _pgpocket_logs ADD COLUMN IF NOT EXISTS user_agent text NOT NULL DEFAULT ''",
    ] {
        sqlx::query(log_ddl).execute(pool).await?;
    }

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS _pgpocket_crons (
            id text PRIMARY KEY,
            expression text NOT NULL,
            job_type text NOT NULL DEFAULT 'sql',
            target text NOT NULL DEFAULT '',
            description text NOT NULL DEFAULT '',
            enabled boolean NOT NULL DEFAULT true,
            last_run timestamptz,
            last_status text NOT NULL DEFAULT '',
            created timestamptz NOT NULL DEFAULT now(),
            updated timestamptz NOT NULL DEFAULT now()
        );
        "#,
    )
    .execute(pool)
    .await?;

    // Seed default 'users' auth collection if no collections exist yet
    let count_row = sqlx::query("SELECT COUNT(*)::bigint AS cnt FROM _pgpocket_collections")
        .fetch_one(pool)
        .await?;
    let col_count: i64 = count_row.get("cnt");
    if col_count == 0 {
        let default_users = CreateCollectionRequest {
            name: "users".to_string(),
            collection_type: "auth".to_string(),
            schema: vec![SchemaField {
                name: "name".to_string(),
                field_type: FieldType::Text,
                required: false,
                target_collection: None,
            }],
            view_query: None,
            list_rule: Some("@request.auth.id != \"\"".to_string()),
            view_rule: Some("@request.auth.id != \"\"".to_string()),
            create_rule: Some("".to_string()),
            update_rule: Some("@request.auth.id = id".to_string()),
            delete_rule: None,
            login_alert: false,
        };
        let _ = create_collection(pool, default_users).await;
    }

    Ok(())
}

pub fn is_valid_ident(name: &str) -> bool {
    if name.is_empty() || name.len() > 63 || name.starts_with("_pgpocket_") {
        return false;
    }
    let reserved = ["id", "created", "updated", "password_hash"];
    if reserved.contains(&name.to_lowercase().as_str()) {
        return false;
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub fn is_valid_table_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 63 || name.starts_with("_pgpocket_") {
        return false;
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub async fn upsert_admin(
    pool: &PgPool,
    email: &str,
    password: &str,
) -> Result<AdminInfo, String> {
    let clean_email = email.trim().to_lowercase();
    if clean_email.is_empty() || password.is_empty() {
        return Err("Email and password are required".to_string());
    }
    let pw_hash = hash_password(password)?;
    let row = sqlx::query(
        r#"
        INSERT INTO _pgpocket_admins (email, password_hash)
        VALUES ($1, $2)
        ON CONFLICT (email) DO UPDATE
        SET password_hash = EXCLUDED.password_hash, updated = now()
        RETURNING id, email, created, updated
        "#,
    )
    .bind(&clean_email)
    .bind(&pw_hash)
    .fetch_one(pool)
    .await
    .map_err(|e| format!("Database error: {e}"))?;

    Ok(AdminInfo {
        id: row.get("id"),
        email: row.get("email"),
        created: row.get("created"),
        updated: row.get("updated"),
    })
}

pub async fn count_admins(pool: &PgPool) -> Result<i64, sqlx::Error> {
    let row = sqlx::query("SELECT COUNT(*)::bigint AS cnt FROM _pgpocket_admins")
        .fetch_one(pool)
        .await?;
    Ok(row.get("cnt"))
}

pub async fn list_admins(pool: &PgPool) -> Result<Vec<AdminInfo>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, email, created, updated FROM _pgpocket_admins ORDER BY created DESC",
    )
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|r| AdminInfo {
            id: r.get("id"),
            email: r.get("email"),
            created: r.get("created"),
            updated: r.get("updated"),
        })
        .collect())
}

pub async fn find_admin_for_auth(
    pool: &PgPool,
    email: &str,
) -> Result<Option<(AdminInfo, String)>, sqlx::Error> {
    let clean_email = email.trim().to_lowercase();
    let row = sqlx::query(
        "SELECT id, email, password_hash, created, updated FROM _pgpocket_admins WHERE email = $1",
    )
    .bind(clean_email)
    .fetch_optional(pool)
    .await?;

    Ok(row.map(|r| {
        (
            AdminInfo {
                id: r.get("id"),
                email: r.get("email"),
                created: r.get("created"),
                updated: r.get("updated"),
            },
            r.get("password_hash"),
        )
    }))
}

fn row_to_collection(r: &sqlx::postgres::PgRow) -> Collection {
    let schema_val: Value = r.get("schema");
    let schema: Vec<SchemaField> = serde_json::from_value(schema_val).unwrap_or_default();
    Collection {
        id: r.get("id"),
        name: r.get("name"),
        collection_type: r.get("collection_type"),
        schema,
        view_query: r.get("view_query"),
        list_rule: r.get("list_rule"),
        view_rule: r.get("view_rule"),
        create_rule: r.get("create_rule"),
        update_rule: r.get("update_rule"),
        delete_rule: r.get("delete_rule"),
        login_alert: r.get("login_alert"),
        created: r.get("created"),
        updated: r.get("updated"),
    }
}

pub async fn list_collections(pool: &PgPool) -> Result<Vec<Collection>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, name, collection_type, schema, view_query, list_rule, view_rule, create_rule, update_rule, delete_rule, login_alert, created, updated FROM _pgpocket_collections ORDER BY created ASC",
    )
    .fetch_all(pool)
    .await?;

    Ok(rows.iter().map(row_to_collection).collect())
}

pub async fn get_collection_by_name(
    pool: &PgPool,
    name: &str,
) -> Result<Option<Collection>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT id, name, collection_type, schema, view_query, list_rule, view_rule, create_rule, update_rule, delete_rule, login_alert, created, updated FROM _pgpocket_collections WHERE name = $1",
    )
    .bind(name)
    .fetch_optional(pool)
    .await?;

    Ok(row.as_ref().map(row_to_collection))
}

pub async fn create_collection(
    pool: &PgPool,
    req: CreateCollectionRequest,
) -> Result<Collection, String> {
    let table_name = req.name.trim().to_lowercase();
    if !is_valid_table_name(&table_name) {
        return Err("Invalid collection name. Use letters, numbers, and underscores.".to_string());
    }

    let ctype = match req.collection_type.as_str() {
        "auth" | "view" => req.collection_type.clone(),
        _ => "base".to_string(),
    };

    if ctype != "view" {
        for field in &req.schema {
            if !is_valid_ident(&field.name) {
                return Err(format!("Invalid field name: {}", field.name));
            }
            if field.field_type == FieldType::Relation {
                let target = field
                    .target_collection
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .to_lowercase();
                if !is_valid_table_name(&target) {
                    return Err(format!("Invalid target_collection for relation {}", field.name));
                }
            }
        }
    }

    let mut tx = pool.begin().await.map_err(|e| format!("Tx error: {e}"))?;

    if ctype == "view" {
        let query_sql = req
            .view_query
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "view_query SQL is required for view collections".to_string())?;
        let ddl = format!("CREATE OR REPLACE VIEW \"{}\" AS {};", table_name, query_sql);
        sqlx::query(&ddl)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("Failed to create view: {e}"))?;
    } else {
        let mut columns_sql = vec![
            "id uuid PRIMARY KEY DEFAULT gen_random_uuid()".to_string(),
            "created timestamptz NOT NULL DEFAULT now()".to_string(),
            "updated timestamptz NOT NULL DEFAULT now()".to_string(),
        ];

        if ctype == "auth" {
            columns_sql.push("email text UNIQUE NOT NULL".to_string());
            columns_sql.push("password_hash text NOT NULL".to_string());
            columns_sql.push("verified boolean NOT NULL DEFAULT false".to_string());
        }

        for field in &req.schema {
            let not_null = if field.required { " NOT NULL" } else { "" };
            if field.field_type == FieldType::Relation {
                let target = field
                    .target_collection
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .to_lowercase();
                columns_sql.push(format!(
                    "\"{}\" uuid{} REFERENCES \"{}\"(id) ON DELETE SET NULL",
                    field.name, not_null, target
                ));
            } else {
                columns_sql.push(format!(
                    "\"{}\" {}{}",
                    field.name,
                    field.field_type.pg_type(),
                    not_null
                ));
            }
        }

        let ddl = format!(
            "CREATE TABLE IF NOT EXISTS \"{}\" ({});",
            table_name,
            columns_sql.join(", ")
        );
        sqlx::query(&ddl)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("Failed to create table: {e}"))?;
    }

    let schema_json = serde_json::to_value(&req.schema).map_err(|e| e.to_string())?;
    let row = sqlx::query(
        r#"
        INSERT INTO _pgpocket_collections (name, collection_type, schema, view_query, list_rule, view_rule, create_rule, update_rule, delete_rule, login_alert)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
        RETURNING id, name, collection_type, schema, view_query, list_rule, view_rule, create_rule, update_rule, delete_rule, login_alert, created, updated
        "#,
    )
    .bind(&table_name)
    .bind(&ctype)
    .bind(&schema_json)
    .bind(&req.view_query)
    .bind(&req.list_rule)
    .bind(&req.view_rule)
    .bind(&req.create_rule)
    .bind(&req.update_rule)
    .bind(&req.delete_rule)
    .bind(req.login_alert)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| format!("Failed to register collection: {e}"))?;

    tx.commit().await.map_err(|e| format!("Commit error: {e}"))?;

    Ok(row_to_collection(&row))
}

pub async fn update_collection(
    pool: &PgPool,
    name: &str,
    req: UpdateCollectionRequest,
) -> Result<Option<Collection>, String> {
    let Some(existing) = get_collection_by_name(pool, name)
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };

    let mut tx = pool.begin().await.map_err(|e| format!("Tx error: {e}"))?;

    let next_schema = if let Some(new_schema) = req.schema {
        if existing.collection_type != "view" {
            for field in &new_schema {
                if !is_valid_ident(&field.name) {
                    return Err(format!("Invalid field name: {}", field.name));
                }
                let exists = existing.schema.iter().any(|f| f.name == field.name);
                if !exists {
                    let ddl = if field.field_type == FieldType::Relation {
                        let target = field
                            .target_collection
                            .as_deref()
                            .unwrap_or("")
                            .trim()
                            .to_lowercase();
                        if !is_valid_table_name(&target) {
                            return Err(format!(
                                "Invalid target_collection for relation {}",
                                field.name
                            ));
                        }
                        format!(
                            "ALTER TABLE \"{}\" ADD COLUMN IF NOT EXISTS \"{}\" uuid REFERENCES \"{}\"(id) ON DELETE SET NULL;",
                            existing.name, field.name, target
                        )
                    } else {
                        format!(
                            "ALTER TABLE \"{}\" ADD COLUMN IF NOT EXISTS \"{}\" {};",
                            existing.name,
                            field.name,
                            field.field_type.pg_type()
                        )
                    };
                    sqlx::query(&ddl)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| format!("Failed to alter table: {e}"))?;
                }
            }
        }
        new_schema
    } else {
        existing.schema.clone()
    };

    let next_view_query = if existing.collection_type == "view" {
        if let Some(vq) = req.view_query {
            let ddl = format!("CREATE OR REPLACE VIEW \"{}\" AS {};", existing.name, vq.trim());
            sqlx::query(&ddl)
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("Failed to update view: {e}"))?;
            Some(vq)
        } else {
            existing.view_query
        }
    } else {
        existing.view_query
    };

    let list_rule = req.list_rule.unwrap_or(existing.list_rule);
    let view_rule = req.view_rule.unwrap_or(existing.view_rule);
    let create_rule = req.create_rule.unwrap_or(existing.create_rule);
    let update_rule = req.update_rule.unwrap_or(existing.update_rule);
    let delete_rule = req.delete_rule.unwrap_or(existing.delete_rule);
    let login_alert = req.login_alert.unwrap_or(existing.login_alert);
    let schema_json = serde_json::to_value(&next_schema).map_err(|e| e.to_string())?;

    let row = sqlx::query(
        r#"
        UPDATE _pgpocket_collections
        SET schema = $1, view_query = $2, list_rule = $3, view_rule = $4, create_rule = $5, update_rule = $6, delete_rule = $7, login_alert = $8, updated = now()
        WHERE name = $9
        RETURNING id, name, collection_type, schema, view_query, list_rule, view_rule, create_rule, update_rule, delete_rule, login_alert, created, updated
        "#,
    )
    .bind(&schema_json)
    .bind(&next_view_query)
    .bind(&list_rule)
    .bind(&view_rule)
    .bind(&create_rule)
    .bind(&update_rule)
    .bind(&delete_rule)
    .bind(login_alert)
    .bind(&existing.name)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| format!("Failed to update collection: {e}"))?;

    tx.commit().await.map_err(|e| format!("Commit error: {e}"))?;
    Ok(Some(row_to_collection(&row)))
}

pub async fn delete_collection(pool: &PgPool, name: &str) -> Result<bool, String> {
    if !is_valid_table_name(name) {
        return Err("Invalid collection name".to_string());
    }
    let Some(col) = get_collection_by_name(pool, name)
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(false);
    };

    let mut tx = pool.begin().await.map_err(|e| format!("Tx error: {e}"))?;
    sqlx::query("DELETE FROM _pgpocket_collections WHERE name = $1")
        .bind(name)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("Delete error: {e}"))?;

    let drop_sql = if col.collection_type == "view" {
        format!("DROP VIEW IF EXISTS \"{}\" CASCADE;", name)
    } else {
        format!("DROP TABLE IF EXISTS \"{}\" CASCADE;", name)
    };
    sqlx::query(&drop_sql)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("Drop error: {e}"))?;

    tx.commit().await.map_err(|e| format!("Commit error: {e}"))?;
    Ok(true)
}

fn sanitize_record_json(mut val: Value) -> Value {
    if let Some(obj) = val.as_object_mut() {
        obj.remove("password_hash");
    }
    val
}

pub async fn list_records(
    pool: &PgPool,
    collection: &Collection,
    page: i64,
    per_page: i64,
    sort: Option<&str>,
    search: Option<&str>,
    expand: Option<&str>,
) -> Result<PaginatedRecords, String> {
    let page = page.max(1);
    let per_page = per_page.clamp(1, 200);
    let offset = (page - 1) * per_page;

    let mut order_col = if collection.collection_type == "view" {
        "id".to_string()
    } else {
        "created".to_string()
    };
    let mut order_dir = "DESC";
    if let Some(s) = sort {
        let trimmed = s.trim();
        let (dir, col) = if let Some(rest) = trimmed.strip_prefix('-') {
            ("DESC", rest)
        } else if let Some(rest) = trimmed.strip_prefix('+') {
            ("ASC", rest)
        } else {
            ("ASC", trimmed)
        };
        if col == "id"
            || col == "created"
            || col == "updated"
            || col == "email"
            || collection.schema.iter().any(|f| f.name == col)
        {
            order_col = col.to_string();
            order_dir = dir;
        }
    }

    let search_term = search.map(str::trim).filter(|s| !s.is_empty());
    let where_clause = if search_term.is_some() {
        "WHERE to_jsonb(t)::text ILIKE $1"
    } else {
        ""
    };

    let count_sql = format!(
        "SELECT COUNT(*)::bigint AS cnt FROM \"{}\" t {}",
        collection.name, where_clause
    );
    let count_row = if let Some(term) = search_term {
        let pat = format!("%{term}%");
        sqlx::query(&count_sql).bind(pat).fetch_one(pool).await
    } else {
        sqlx::query(&count_sql).fetch_one(pool).await
    }
    .map_err(|e| format!("Count error: {e}"))?;

    let total_items: i64 = count_row.get("cnt");
    let total_pages = ((total_items as f64) / (per_page as f64)).ceil() as i64;

    let query_sql = if search_term.is_some() {
        format!(
            "SELECT to_jsonb(t) AS row_json FROM \"{}\" t {} ORDER BY \"{}\" {} LIMIT $2 OFFSET $3",
            collection.name, where_clause, order_col, order_dir
        )
    } else {
        format!(
            "SELECT to_jsonb(t) AS row_json FROM \"{}\" t ORDER BY \"{}\" {} LIMIT $1 OFFSET $2",
            collection.name, order_col, order_dir
        )
    };

    let rows = if let Some(term) = search_term {
        let pat = format!("%{term}%");
        sqlx::query(&query_sql)
            .bind(pat)
            .bind(per_page)
            .bind(offset)
            .fetch_all(pool)
            .await
    } else {
        sqlx::query(&query_sql)
            .bind(per_page)
            .bind(offset)
            .fetch_all(pool)
            .await
    }
    .map_err(|e| format!("Query error: {e}"))?;

    let mut items: Vec<Value> = rows
        .into_iter()
        .map(|r| sanitize_record_json(r.get::<Value, _>("row_json")))
        .collect();

    if let Some(exp) = expand {
        apply_expand(pool, collection, &mut items, exp).await;
    }

    Ok(PaginatedRecords {
        page,
        per_page,
        total_items,
        total_pages: total_pages.max(1),
        items,
    })
}

async fn apply_expand(pool: &PgPool, collection: &Collection, items: &mut [Value], expand: &str) {
    let fields: Vec<&str> = expand.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    for field_name in fields {
        let Some(field) = collection
            .schema
            .iter()
            .find(|f| f.name == field_name && f.field_type == FieldType::Relation)
        else {
            continue;
        };
        let Some(target) = field.target_collection.as_deref() else {
            continue;
        };
        if !is_valid_table_name(target) {
            continue;
        }
        for item in items.iter_mut() {
            let rel_id = item
                .get(field_name)
                .and_then(|v| v.as_str())
                .and_then(|s| Uuid::parse_str(s).ok());
            if let Some(uid) = rel_id {
                let sql = format!("SELECT to_jsonb(t) AS row_json FROM \"{}\" t WHERE id = $1", target);
                if let Ok(Some(row)) = sqlx::query(&sql).bind(uid).fetch_optional(pool).await {
                    let target_json = sanitize_record_json(row.get::<Value, _>("row_json"));
                    if let Some(obj) = item.as_object_mut() {
                        let expand_obj = obj
                            .entry("expand")
                            .or_insert_with(|| Value::Object(Map::new()));
                        if let Some(exp_map) = expand_obj.as_object_mut() {
                            exp_map.insert(field_name.to_string(), target_json);
                        }
                    }
                }
            }
        }
    }
}

pub async fn get_record(
    pool: &PgPool,
    collection: &Collection,
    id: Uuid,
    expand: Option<&str>,
) -> Result<Option<Value>, String> {
    let sql = format!(
        "SELECT to_jsonb(t) AS row_json FROM \"{}\" t WHERE id = $1",
        collection.name
    );
    let row = sqlx::query(&sql)
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|e| format!("Query error: {e}"))?;
    let Some(r) = row else {
        return Ok(None);
    };
    let mut item = sanitize_record_json(r.get("row_json"));
    if let Some(exp) = expand {
        let mut slice = [item];
        apply_expand(pool, collection, &mut slice, exp).await;
        item = slice.into_iter().next().unwrap();
    }
    Ok(Some(item))
}

pub async fn insert_record(
    pool: &PgPool,
    collection: &Collection,
    payload: Map<String, Value>,
) -> Result<Value, String> {
    if collection.collection_type == "view" {
        return Err("Cannot insert into a view collection".to_string());
    }

    let mut cols = Vec::new();
    let mut placeholders = Vec::new();
    let mut values: Vec<(SchemaField, Value)> = Vec::new();

    if collection.collection_type == "auth" {
        let email = payload
            .get("email")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "email is required for auth collection".to_string())?;
        let password = payload
            .get("password")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "password is required for auth collection".to_string())?;
        let pw_hash = hash_password(password)?;
        let verified = payload
            .get("verified")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        cols.push("\"email\"".to_string());
        placeholders.push(format!("${}::text", cols.len()));
        values.push((
            SchemaField {
                name: "email".to_string(),
                field_type: FieldType::Email,
                required: true,
                target_collection: None,
            },
            Value::String(email),
        ));

        cols.push("\"password_hash\"".to_string());
        placeholders.push(format!("${}::text", cols.len()));
        values.push((
            SchemaField {
                name: "password_hash".to_string(),
                field_type: FieldType::Text,
                required: true,
                target_collection: None,
            },
            Value::String(pw_hash),
        ));

        cols.push("\"verified\"".to_string());
        placeholders.push(format!("${}::boolean", cols.len()));
        values.push((
            SchemaField {
                name: "verified".to_string(),
                field_type: FieldType::Bool,
                required: true,
                target_collection: None,
            },
            Value::Bool(verified),
        ));
    }

    for field in &collection.schema {
        if let Some(val) = payload.get(&field.name) {
            cols.push(format!("\"{}\"", field.name));
            let idx = cols.len();
            let cast = match field.field_type {
                FieldType::Text | FieldType::Email | FieldType::Url | FieldType::File => "::text",
                FieldType::Number => "::double precision",
                FieldType::Bool => "::boolean",
                FieldType::Date => "::timestamptz",
                FieldType::Json => "::jsonb",
                FieldType::Relation => "::uuid",
            };
            placeholders.push(format!("${}{}", idx, cast));
            values.push((field.clone(), val.clone()));
        } else if field.required {
            return Err(format!("Missing required field: {}", field.name));
        }
    }

    let sql = if cols.is_empty() {
        format!(
            "INSERT INTO \"{}\" DEFAULT VALUES RETURNING to_jsonb(\"{}\") AS row_json",
            collection.name, collection.name
        )
    } else {
        format!(
            "INSERT INTO \"{}\" ({}) VALUES ({}) RETURNING to_jsonb(\"{}\") AS row_json",
            collection.name,
            cols.join(", "),
            placeholders.join(", "),
            collection.name
        )
    };

    let mut q = sqlx::query(&sql);
    for (field, val) in &values {
        q = bind_dynamic_value(q, field, val.clone())?;
    }

    let row = q
        .fetch_one(pool)
        .await
        .map_err(|e| format!("Insert failed: {e}"))?;

    Ok(sanitize_record_json(row.get("row_json")))
}

pub async fn update_record(
    pool: &PgPool,
    collection: &Collection,
    id: Uuid,
    payload: Map<String, Value>,
) -> Result<Option<Value>, String> {
    if collection.collection_type == "view" {
        return Err("Cannot update a view collection".to_string());
    }

    let mut sets = vec!["updated = now()".to_string()];
    let mut values: Vec<(SchemaField, Value)> = Vec::new();

    if collection.collection_type == "auth" {
        if let Some(email) = payload.get("email").and_then(|v| v.as_str()) {
            let idx = values.len() + 2;
            sets.push(format!("\"email\" = ${}::text", idx));
            values.push((
                SchemaField {
                    name: "email".to_string(),
                    field_type: FieldType::Email,
                    required: true,
                    target_collection: None,
                },
                Value::String(email.trim().to_lowercase()),
            ));
        }
        if let Some(pw) = payload.get("password").and_then(|v| v.as_str()) {
            if !pw.is_empty() {
                let idx = values.len() + 2;
                let pw_hash = hash_password(pw)?;
                sets.push(format!("\"password_hash\" = ${}::text", idx));
                values.push((
                    SchemaField {
                        name: "password_hash".to_string(),
                        field_type: FieldType::Text,
                        required: true,
                        target_collection: None,
                    },
                    Value::String(pw_hash),
                ));
            }
        }
        if let Some(verified) = payload.get("verified").and_then(|v| v.as_bool()) {
            let idx = values.len() + 2;
            sets.push(format!("\"verified\" = ${}::boolean", idx));
            values.push((
                SchemaField {
                    name: "verified".to_string(),
                    field_type: FieldType::Bool,
                    required: true,
                    target_collection: None,
                },
                Value::Bool(verified),
            ));
        }
    }

    for field in &collection.schema {
        if let Some(val) = payload.get(&field.name) {
            let idx = values.len() + 2; // $1 is id
            let cast = match field.field_type {
                FieldType::Text | FieldType::Email | FieldType::Url | FieldType::File => "::text",
                FieldType::Number => "::double precision",
                FieldType::Bool => "::boolean",
                FieldType::Date => "::timestamptz",
                FieldType::Json => "::jsonb",
                FieldType::Relation => "::uuid",
            };
            sets.push(format!("\"{}\" = ${}{}", field.name, idx, cast));
            values.push((field.clone(), val.clone()));
        }
    }

    let sql = format!(
        "UPDATE \"{}\" SET {} WHERE id = $1 RETURNING to_jsonb(\"{}\") AS row_json",
        collection.name,
        sets.join(", "),
        collection.name
    );

    let mut q = sqlx::query(&sql).bind(id);
    for (field, val) in &values {
        q = bind_dynamic_value(q, field, val.clone())?;
    }

    let row = q
        .fetch_optional(pool)
        .await
        .map_err(|e| format!("Update failed: {e}"))?;

    Ok(row.map(|r| sanitize_record_json(r.get("row_json"))))
}

pub async fn authenticate_auth_record(
    pool: &PgPool,
    collection: &Collection,
    identity: &str,
    password: &str,
) -> Result<Option<(Uuid, String, Value)>, String> {
    if collection.collection_type != "auth" {
        return Err("Collection is not an auth collection".to_string());
    }
    let clean = identity.trim().to_lowercase();
    let sql = format!(
        "SELECT id, email, password_hash, to_jsonb(t) AS row_json FROM \"{}\" t WHERE email = $1",
        collection.name
    );
    let row = sqlx::query(&sql)
        .bind(&clean)
        .fetch_optional(pool)
        .await
        .map_err(|e| format!("Auth query failed: {e}"))?;

    let Some(r) = row else {
        return Ok(None);
    };
    let hash: String = r.get("password_hash");
    if !verify_password(password, &hash) {
        return Ok(None);
    }
    let id: Uuid = r.get("id");
    let email: String = r.get("email");
    let record = sanitize_record_json(r.get("row_json"));
    Ok(Some((id, email, record)))
}

pub async fn delete_record(
    pool: &PgPool,
    collection: &Collection,
    id: Uuid,
) -> Result<bool, String> {
    if collection.collection_type == "view" {
        return Err("Cannot delete from a view collection".to_string());
    }
    let sql = format!("DELETE FROM \"{}\" WHERE id = $1", collection.name);
    let res = sqlx::query(&sql)
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| format!("Delete failed: {e}"))?;
    Ok(res.rows_affected() > 0)
}

fn bind_dynamic_value<'q>(
    q: sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments>,
    field: &SchemaField,
    val: Value,
) -> Result<sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments>, String> {
    if val.is_null() {
        return match field.field_type {
            FieldType::Text | FieldType::Email | FieldType::Url | FieldType::File => {
                Ok(q.bind(None::<String>))
            }
            FieldType::Number => Ok(q.bind(None::<f64>)),
            FieldType::Bool => Ok(q.bind(None::<bool>)),
            FieldType::Date => Ok(q.bind(None::<DateTime<Utc>>)),
            FieldType::Json => Ok(q.bind(None::<Value>)),
            FieldType::Relation => Ok(q.bind(None::<Uuid>)),
        };
    }

    match field.field_type {
        FieldType::Text | FieldType::Email | FieldType::Url | FieldType::File => {
            let s = match val {
                Value::String(s) => s,
                other => other.to_string(),
            };
            Ok(q.bind(Some(s)))
        }
        FieldType::Number => {
            let n = val
                .as_f64()
                .or_else(|| val.as_str().and_then(|s| s.parse::<f64>().ok()))
                .ok_or_else(|| format!("Invalid number for field {}", field.name))?;
            Ok(q.bind(Some(n)))
        }
        FieldType::Bool => {
            let b = val
                .as_bool()
                .or_else(|| val.as_str().and_then(|s| s.parse::<bool>().ok()))
                .ok_or_else(|| format!("Invalid boolean for field {}", field.name))?;
            Ok(q.bind(Some(b)))
        }
        FieldType::Date => {
            let s = val
                .as_str()
                .ok_or_else(|| format!("Invalid ISO date string for field {}", field.name))?;
            let dt = DateTime::parse_from_rfc3339(s)
                .map(|d| d.with_timezone(&Utc))
                .map_err(|_| format!("Invalid RFC3339 date for field {}", field.name))?;
            Ok(q.bind(Some(dt)))
        }
        FieldType::Json => Ok(q.bind(Some(val))),
        FieldType::Relation => {
            let s = val
                .as_str()
                .ok_or_else(|| format!("Invalid UUID string for relation {}", field.name))?;
            if s.is_empty() {
                return Ok(q.bind(None::<Uuid>));
            }
            let uid = Uuid::parse_str(s)
                .map_err(|_| format!("Invalid UUID for relation {}", field.name))?;
            Ok(q.bind(Some(uid)))
        }
    }
}

pub async fn get_settings(pool: &PgPool) -> Result<AppSettings, sqlx::Error> {
    let row = sqlx::query(
        "SELECT app_name, app_url, token_duration_hours, accent_color, batch_enabled, batch_max_requests, batch_timeout_sec, batch_max_body_size, ip_proxy_enabled, trusted_proxy_headers, ip_priority, rate_limit_enabled, rate_limit_max_requests, rate_limit_interval_sec, rate_limit_rules, rate_limit_excluded_ips, superuser_ips_enabled, superuser_ips, hide_controls, smtp_host, smtp_port, smtp_username, smtp_password, sender_name, sender_address, s3_enabled, s3_endpoint, s3_bucket, s3_region, s3_access_key, s3_secret_key, backups_s3_enabled FROM _pgpocket_settings WHERE id = 1",
    )
    .fetch_one(pool)
    .await?;

    let dur: i32 = row.get("token_duration_hours");
    let rules_val: Value = row.get("rate_limit_rules");
    let rate_limit_rules: Vec<RateLimitRule> =
        serde_json::from_value(rules_val).unwrap_or_default();

    Ok(AppSettings {
        app_name: row.get("app_name"),
        app_url: row.get("app_url"),
        token_duration_hours: dur as i64,
        accent_color: row.get("accent_color"),
        batch_enabled: row.get("batch_enabled"),
        batch_max_requests: row.get("batch_max_requests"),
        batch_timeout_sec: row.get("batch_timeout_sec"),
        batch_max_body_size: row.get("batch_max_body_size"),
        ip_proxy_enabled: row.get("ip_proxy_enabled"),
        trusted_proxy_headers: row.get("trusted_proxy_headers"),
        ip_priority: row.get("ip_priority"),
        rate_limit_enabled: row.get("rate_limit_enabled"),
        rate_limit_max_requests: row.get("rate_limit_max_requests"),
        rate_limit_interval_sec: row.get("rate_limit_interval_sec"),
        rate_limit_rules,
        rate_limit_excluded_ips: row.get("rate_limit_excluded_ips"),
        superuser_ips_enabled: row.get("superuser_ips_enabled"),
        superuser_ips: row.get("superuser_ips"),
        hide_controls: row.get("hide_controls"),
        smtp_host: row.get("smtp_host"),
        smtp_port: row.get("smtp_port"),
        smtp_username: row.get("smtp_username"),
        smtp_password: row.get("smtp_password"),
        sender_name: row.get("sender_name"),
        sender_address: row.get("sender_address"),
        s3_enabled: row.get("s3_enabled"),
        s3_endpoint: row.get("s3_endpoint"),
        s3_bucket: row.get("s3_bucket"),
        s3_region: row.get("s3_region"),
        s3_access_key: row.get("s3_access_key"),
        s3_secret_key: row.get("s3_secret_key"),
        backups_s3_enabled: row.get("backups_s3_enabled"),
    })
}

pub async fn update_settings(
    pool: &PgPool,
    settings: AppSettings,
) -> Result<AppSettings, sqlx::Error> {
    let rules_json = serde_json::to_value(&settings.rate_limit_rules).unwrap_or(json!([]));
    let row = sqlx::query(
        r#"
        UPDATE _pgpocket_settings
        SET app_name = $1, app_url = $2, token_duration_hours = $3,
            smtp_host = $4, smtp_port = $5, smtp_username = $6, smtp_password = $7,
            sender_name = $8, sender_address = $9,
            s3_enabled = $10, s3_endpoint = $11, s3_bucket = $12, s3_region = $13,
            accent_color = $14, batch_enabled = $15, batch_max_requests = $16,
            ip_proxy_enabled = $17, trusted_proxy_headers = $18,
            rate_limit_enabled = $19, rate_limit_max_requests = $20, rate_limit_interval_sec = $21,
            superuser_ips_enabled = $22, superuser_ips = $23, hide_controls = $24,
            batch_timeout_sec = $25, batch_max_body_size = $26, ip_priority = $27,
            rate_limit_rules = $28, rate_limit_excluded_ips = $29,
            s3_access_key = $30, s3_secret_key = $31, backups_s3_enabled = $32,
            updated = now()
        WHERE id = 1
        RETURNING app_name, app_url, token_duration_hours, accent_color, batch_enabled, batch_max_requests, batch_timeout_sec, batch_max_body_size, ip_proxy_enabled, trusted_proxy_headers, ip_priority, rate_limit_enabled, rate_limit_max_requests, rate_limit_interval_sec, rate_limit_rules, rate_limit_excluded_ips, superuser_ips_enabled, superuser_ips, hide_controls, smtp_host, smtp_port, smtp_username, smtp_password, sender_name, sender_address, s3_enabled, s3_endpoint, s3_bucket, s3_region, s3_access_key, s3_secret_key, backups_s3_enabled
        "#,
    )
    .bind(&settings.app_name)
    .bind(&settings.app_url)
    .bind(settings.token_duration_hours as i32)
    .bind(&settings.smtp_host)
    .bind(settings.smtp_port)
    .bind(&settings.smtp_username)
    .bind(&settings.smtp_password)
    .bind(&settings.sender_name)
    .bind(&settings.sender_address)
    .bind(settings.s3_enabled)
    .bind(&settings.s3_endpoint)
    .bind(&settings.s3_bucket)
    .bind(&settings.s3_region)
    .bind(&settings.accent_color)
    .bind(settings.batch_enabled)
    .bind(settings.batch_max_requests)
    .bind(settings.ip_proxy_enabled)
    .bind(&settings.trusted_proxy_headers)
    .bind(settings.rate_limit_enabled)
    .bind(settings.rate_limit_max_requests)
    .bind(settings.rate_limit_interval_sec)
    .bind(settings.superuser_ips_enabled)
    .bind(&settings.superuser_ips)
    .bind(settings.hide_controls)
    .bind(settings.batch_timeout_sec)
    .bind(settings.batch_max_body_size)
    .bind(&settings.ip_priority)
    .bind(&rules_json)
    .bind(&settings.rate_limit_excluded_ips)
    .bind(&settings.s3_access_key)
    .bind(&settings.s3_secret_key)
    .bind(settings.backups_s3_enabled)
    .fetch_one(pool)
    .await?;

    let dur: i32 = row.get("token_duration_hours");
    let rules_val: Value = row.get("rate_limit_rules");
    let rate_limit_rules: Vec<RateLimitRule> =
        serde_json::from_value(rules_val).unwrap_or_default();

    Ok(AppSettings {
        app_name: row.get("app_name"),
        app_url: row.get("app_url"),
        token_duration_hours: dur as i64,
        accent_color: row.get("accent_color"),
        batch_enabled: row.get("batch_enabled"),
        batch_max_requests: row.get("batch_max_requests"),
        batch_timeout_sec: row.get("batch_timeout_sec"),
        batch_max_body_size: row.get("batch_max_body_size"),
        ip_proxy_enabled: row.get("ip_proxy_enabled"),
        trusted_proxy_headers: row.get("trusted_proxy_headers"),
        ip_priority: row.get("ip_priority"),
        rate_limit_enabled: row.get("rate_limit_enabled"),
        rate_limit_max_requests: row.get("rate_limit_max_requests"),
        rate_limit_interval_sec: row.get("rate_limit_interval_sec"),
        rate_limit_rules,
        rate_limit_excluded_ips: row.get("rate_limit_excluded_ips"),
        superuser_ips_enabled: row.get("superuser_ips_enabled"),
        superuser_ips: row.get("superuser_ips"),
        hide_controls: row.get("hide_controls"),
        smtp_host: row.get("smtp_host"),
        smtp_port: row.get("smtp_port"),
        smtp_username: row.get("smtp_username"),
        smtp_password: row.get("smtp_password"),
        sender_name: row.get("sender_name"),
        sender_address: row.get("sender_address"),
        s3_enabled: row.get("s3_enabled"),
        s3_endpoint: row.get("s3_endpoint"),
        s3_bucket: row.get("s3_bucket"),
        s3_region: row.get("s3_region"),
        s3_access_key: row.get("s3_access_key"),
        s3_secret_key: row.get("s3_secret_key"),
        backups_s3_enabled: row.get("backups_s3_enabled"),
    })
}

fn sha256_hex(input: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

pub async fn list_api_keys(pool: &PgPool) -> Result<Vec<crate::models::ApiKeyInfo>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, name, key_prefix, last_used_at, created FROM _pgpocket_api_keys ORDER BY created DESC",
    )
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|r| crate::models::ApiKeyInfo {
            id: r.get("id"),
            name: r.get("name"),
            key_prefix: r.get("key_prefix"),
            last_used_at: r.get("last_used_at"),
            created: r.get("created"),
        })
        .collect())
}

pub async fn create_api_key(
    pool: &PgPool,
    name: &str,
) -> Result<(crate::models::ApiKeyInfo, String), String> {
    let clean_name = name.trim();
    if clean_name.is_empty() {
        return Err("API key name is required".to_string());
    }
    let raw_secret = format!(
        "pgp_sk_{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    );
    let prefix = format!("{}...", &raw_secret[..14]);
    let hash = sha256_hex(&raw_secret);

    let row = sqlx::query(
        r#"
        INSERT INTO _pgpocket_api_keys (name, key_prefix, key_hash)
        VALUES ($1, $2, $3)
        RETURNING id, name, key_prefix, last_used_at, created
        "#,
    )
    .bind(clean_name)
    .bind(&prefix)
    .bind(&hash)
    .fetch_one(pool)
    .await
    .map_err(|e| format!("Failed creating API key: {e}"))?;

    let info = crate::models::ApiKeyInfo {
        id: row.get("id"),
        name: row.get("name"),
        key_prefix: row.get("key_prefix"),
        last_used_at: row.get("last_used_at"),
        created: row.get("created"),
    };
    Ok((info, raw_secret))
}

pub async fn delete_api_key(pool: &PgPool, id: Uuid) -> Result<bool, sqlx::Error> {
    let res = sqlx::query("DELETE FROM _pgpocket_api_keys WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected() > 0)
}

pub async fn verify_api_key(pool: &PgPool, raw_secret: &str) -> bool {
    let trimmed = raw_secret.trim();
    if !trimmed.starts_with("pgp_sk_") {
        return false;
    }
    let hash = sha256_hex(trimmed);
    sqlx::query(
        "UPDATE _pgpocket_api_keys SET last_used_at = now() WHERE key_hash = $1 RETURNING id",
    )
    .bind(&hash)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .is_some()
}

pub async fn get_admin_token_version(pool: &PgPool, email: &str) -> i32 {
    let clean = email.trim().to_lowercase();
    sqlx::query("SELECT COALESCE(token_version, 1) AS tv FROM _pgpocket_admins WHERE email = $1")
        .bind(&clean)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .map(|r| r.get::<i32, _>("tv"))
        .unwrap_or(1)
}

pub async fn bump_admin_token_version(pool: &PgPool, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE _pgpocket_admins SET token_version = COALESCE(token_version, 1) + 1, updated = now() WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn get_record_token_version(pool: &PgPool, col_name: &str, id: Uuid) -> i32 {
    if !is_valid_table_name(col_name) {
        return 1;
    }
    let alter = format!("ALTER TABLE \"{col_name}\" ADD COLUMN IF NOT EXISTS token_version integer NOT NULL DEFAULT 1");
    let _ = sqlx::query(&alter).execute(pool).await;
    let sql = format!("SELECT COALESCE(token_version, 1) AS tv FROM \"{col_name}\" WHERE id = $1");
    sqlx::query(&sql)
        .bind(id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .map(|r| r.get::<i32, _>("tv"))
        .unwrap_or(1)
}

pub async fn bump_record_token_version(pool: &PgPool, col_name: &str, id: Uuid) -> Result<(), String> {
    if !is_valid_table_name(col_name) {
        return Err("Invalid collection name".to_string());
    }
    let alter = format!("ALTER TABLE \"{col_name}\" ADD COLUMN IF NOT EXISTS token_version integer NOT NULL DEFAULT 1");
    let _ = sqlx::query(&alter).execute(pool).await;
    let sql = format!("UPDATE \"{col_name}\" SET token_version = COALESCE(token_version, 1) + 1, updated = now() WHERE id = $1");
    sqlx::query(&sql)
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub async fn list_oauth_providers(
    pool: &PgPool,
    collection_name: Option<&str>,
) -> Result<Vec<crate::models::OAuthProviderConfig>, sqlx::Error> {
    let rows = if let Some(col) = collection_name {
        sqlx::query(
            "SELECT id, collection_name, provider, enabled, client_id, (client_secret <> '') AS has_secret, auth_url, token_url, user_info_url, scopes FROM _pgpocket_oauth_providers WHERE collection_name = $1 ORDER BY provider ASC",
        )
        .bind(col)
        .fetch_all(pool)
        .await?
    } else {
        sqlx::query(
            "SELECT id, collection_name, provider, enabled, client_id, (client_secret <> '') AS has_secret, auth_url, token_url, user_info_url, scopes FROM _pgpocket_oauth_providers ORDER BY collection_name ASC, provider ASC",
        )
        .fetch_all(pool)
        .await?
    };

    Ok(rows
        .into_iter()
        .map(|r| crate::models::OAuthProviderConfig {
            id: Some(r.get("id")),
            collection_name: r.get("collection_name"),
            provider: r.get("provider"),
            enabled: r.get("enabled"),
            client_id: r.get("client_id"),
            client_secret: String::new(),
            has_secret: r.get("has_secret"),
            auth_url: r.get("auth_url"),
            token_url: r.get("token_url"),
            user_info_url: r.get("user_info_url"),
            scopes: r.get("scopes"),
        })
        .collect())
}

pub async fn get_oauth_provider_secret(
    pool: &PgPool,
    collection_name: &str,
    provider: &str,
) -> Result<Option<crate::models::OAuthProviderConfig>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT id, collection_name, provider, enabled, client_id, client_secret, auth_url, token_url, user_info_url, scopes FROM _pgpocket_oauth_providers WHERE collection_name = $1 AND provider = $2",
    )
    .bind(collection_name)
    .bind(provider.trim().to_lowercase())
    .fetch_optional(pool)
    .await?;

    Ok(row.map(|r| {
        let secret: String = r.get("client_secret");
        let has_secret = !secret.is_empty();
        crate::models::OAuthProviderConfig {
            id: Some(r.get("id")),
            collection_name: r.get("collection_name"),
            provider: r.get("provider"),
            enabled: r.get("enabled"),
            client_id: r.get("client_id"),
            client_secret: secret,
            has_secret,
            auth_url: r.get("auth_url"),
            token_url: r.get("token_url"),
            user_info_url: r.get("user_info_url"),
            scopes: r.get("scopes"),
        }
    }))
}

pub async fn upsert_oauth_provider(
    pool: &PgPool,
    cfg: crate::models::OAuthProviderConfig,
) -> Result<crate::models::OAuthProviderConfig, String> {
    let col = cfg.collection_name.trim().to_string();
    let prov = cfg.provider.trim().to_lowercase();
    if col.is_empty() || prov.is_empty() {
        return Err("collection_name and provider are required".to_string());
    }
    let row = sqlx::query(
        r#"
        INSERT INTO _pgpocket_oauth_providers (collection_name, provider, enabled, client_id, client_secret, auth_url, token_url, user_info_url, scopes)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        ON CONFLICT (collection_name, provider) DO UPDATE
        SET enabled = EXCLUDED.enabled,
            client_id = EXCLUDED.client_id,
            client_secret = CASE WHEN EXCLUDED.client_secret <> '' THEN EXCLUDED.client_secret ELSE _pgpocket_oauth_providers.client_secret END,
            auth_url = EXCLUDED.auth_url,
            token_url = EXCLUDED.token_url,
            user_info_url = EXCLUDED.user_info_url,
            scopes = EXCLUDED.scopes,
            updated = now()
        RETURNING id, collection_name, provider, enabled, client_id, (client_secret <> '') AS has_secret, auth_url, token_url, user_info_url, scopes
        "#,
    )
    .bind(&col)
    .bind(&prov)
    .bind(cfg.enabled)
    .bind(cfg.client_id.trim())
    .bind(cfg.client_secret.trim())
    .bind(cfg.auth_url.trim())
    .bind(cfg.token_url.trim())
    .bind(cfg.user_info_url.trim())
    .bind(cfg.scopes.trim())
    .fetch_one(pool)
    .await
    .map_err(|e| format!("Failed saving OAuth provider: {e}"))?;

    Ok(crate::models::OAuthProviderConfig {
        id: Some(row.get("id")),
        collection_name: row.get("collection_name"),
        provider: row.get("provider"),
        enabled: row.get("enabled"),
        client_id: row.get("client_id"),
        client_secret: String::new(),
        has_secret: row.get("has_secret"),
        auth_url: row.get("auth_url"),
        token_url: row.get("token_url"),
        user_info_url: row.get("user_info_url"),
        scopes: row.get("scopes"),
    })
}

pub async fn delete_oauth_provider(pool: &PgPool, id: Uuid) -> Result<bool, sqlx::Error> {
    let res = sqlx::query("DELETE FROM _pgpocket_oauth_providers WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected() > 0)
}

pub async fn find_or_create_oauth_record(
    pool: &PgPool,
    col: &Collection,
    provider: &str,
    provider_id: &str,
    email: &str,
    display_name: Option<&str>,
) -> Result<(Uuid, String, Value), String> {
    if col.collection_type != "auth" || !is_valid_table_name(&col.name) {
        return Err("Target collection is not an auth collection".to_string());
    }
    let clean_prov = provider.trim().to_lowercase();
    let clean_email = email.trim().to_lowercase();
    if clean_email.is_empty() {
        return Err("OAuth provider did not return an email address".to_string());
    }

    // 1. Check _pgpocket_external_auths first
    let linked = sqlx::query(
        "SELECT record_id FROM _pgpocket_external_auths WHERE collection_name = $1 AND provider = $2 AND provider_id = $3",
    )
    .bind(&col.name)
    .bind(&clean_prov)
    .bind(provider_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| e.to_string())?;

    let mut record_id: Option<Uuid> = linked.map(|r| r.get("record_id"));

    // 2. Fallback to matching email in the auth collection
    if record_id.is_none() {
        let find_sql = format!("SELECT id FROM \"{}\" WHERE lower(email) = $1 LIMIT 1", col.name);
        if let Ok(Some(r)) = sqlx::query(&find_sql).bind(&clean_email).fetch_optional(pool).await {
            record_id = Some(r.get("id"));
        }
    }

    // 3. Create record if still not found
    let final_id = if let Some(id) = record_id {
        let upd = format!("UPDATE \"{}\" SET verified = true, updated = now() WHERE id = $1", col.name);
        let _ = sqlx::query(&upd).bind(id).execute(pool).await;
        id
    } else {
        let random_pw = format!("{}{}", Uuid::new_v4(), Uuid::new_v4());
        let mut payload = Map::new();
        payload.insert("email".to_string(), Value::String(clean_email.clone()));
        payload.insert("password".to_string(), Value::String(random_pw));
        payload.insert("verified".to_string(), Value::Bool(true));
        if let Some(name) = display_name.map(str::trim).filter(|s| !s.is_empty()) {
            if col.schema.iter().any(|f| f.name == "name") {
                payload.insert("name".to_string(), Value::String(name.to_string()));
            }
        }
        let created = insert_record(pool, col, payload).await?;
        let id_str = created
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Created OAuth user missing id".to_string())?;
        Uuid::parse_str(id_str).map_err(|e| e.to_string())?
    };

    // 4. Link external auth
    sqlx::query(
        r#"
        INSERT INTO _pgpocket_external_auths (collection_name, record_id, provider, provider_id)
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (collection_name, provider, provider_id) DO UPDATE
        SET record_id = EXCLUDED.record_id
        "#,
    )
    .bind(&col.name)
    .bind(final_id)
    .bind(&clean_prov)
    .bind(provider_id)
    .execute(pool)
    .await
    .map_err(|e| e.to_string())?;

    let rec = get_record(pool, col, final_id, None)
        .await?
        .ok_or_else(|| "OAuth record not found after link".to_string())?;
    let rec_email = rec
        .get("email")
        .and_then(|v| v.as_str())
        .unwrap_or(&clean_email)
        .to_string();

    Ok((final_id, rec_email, rec))
}

pub async fn execute_sql_console(pool: &PgPool, sql: &str) -> Result<SqlConsoleResult, String> {
    let trimmed = sql.trim().trim_end_matches(';');
    if trimmed.is_empty() {
        return Err("SQL query is empty".to_string());
    }
    let start = std::time::Instant::now();
    let lower = trimmed.to_lowercase();
    if lower.starts_with("select") || lower.starts_with("with") || lower.starts_with("explain") {
        let wrapped = format!(
            "SELECT COALESCE(jsonb_agg(to_jsonb(q)), '[]'::jsonb) AS result FROM ({}) q",
            trimmed
        );
        let row = sqlx::query(&wrapped)
            .fetch_one(pool)
            .await
            .map_err(|e| format!("SQL error: {e}"))?;
        let arr: Value = row.get("result");
        let rows = arr.as_array().cloned().unwrap_or_default();
        let columns = rows
            .first()
            .and_then(|v| v.as_object())
            .map(|o| o.keys().cloned().collect())
            .unwrap_or_default();
        let row_count = rows.len();
        Ok(SqlConsoleResult {
            columns,
            rows,
            row_count,
            duration_ms: start.elapsed().as_millis(),
        })
    } else {
        let res = sqlx::raw_sql(sql.trim())
            .execute(pool)
            .await
            .map_err(|e| format!("SQL error: {e}"))?;
        let _ = sync_public_tables_to_collections(pool).await;
        Ok(SqlConsoleResult {
            columns: vec!["status".to_string(), "rows_affected".to_string()],
            rows: vec![json!({ "status": "Executed successfully", "rows_affected": res.rows_affected() })],
            row_count: 1,
            duration_ms: start.elapsed().as_millis(),
        })
    }
}

pub async fn sync_public_tables_to_collections(pool: &PgPool) -> Result<(), sqlx::Error> {
    // Remove collections whose underlying table/view was dropped via SQL
    sqlx::query(
        r#"
        DELETE FROM _pgpocket_collections c
        WHERE NOT EXISTS (
            SELECT 1 FROM information_schema.tables t
            WHERE t.table_schema = 'public' AND t.table_name = c.name
        );
        "#,
    )
    .execute(pool)
    .await?;

    let table_rows = sqlx::query(
        r#"
        SELECT table_name, table_type
        FROM information_schema.tables
        WHERE table_schema = 'public'
          AND table_name NOT LIKE '_pgpocket_%'
        ORDER BY table_name;
        "#,
    )
    .fetch_all(pool)
    .await?;

    for trow in table_rows {
        let tname: String = trow.get("table_name");
        let ttype: String = trow.get("table_type");
        if get_collection_by_name(pool, &tname).await?.is_some() {
            continue;
        }

        let col_type = if ttype == "VIEW" { "view" } else { "base" };

        let fk_rows = sqlx::query(
            r#"
            SELECT kcu.column_name, ccu.table_name AS target_table
            FROM information_schema.table_constraints tc
            JOIN information_schema.key_column_usage kcu
              ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema
            JOIN information_schema.constraint_column_usage ccu
              ON ccu.constraint_name = tc.constraint_name AND ccu.table_schema = tc.table_schema
            WHERE tc.constraint_type = 'FOREIGN KEY'
              AND tc.table_schema = 'public'
              AND tc.table_name = $1;
            "#,
        )
        .bind(&tname)
        .fetch_all(pool)
        .await?;

        let mut fk_map = std::collections::HashMap::new();
        for fk in fk_rows {
            let col_n: String = fk.get("column_name");
            let tgt: String = fk.get("target_table");
            fk_map.insert(col_n, tgt);
        }

        let cols = sqlx::query(
            r#"
            SELECT column_name, data_type, is_nullable
            FROM information_schema.columns
            WHERE table_schema = 'public' AND table_name = $1
            ORDER BY ordinal_position;
            "#,
        )
        .bind(&tname)
        .fetch_all(pool)
        .await?;

        let mut fields = Vec::new();
        for c in cols {
            let cname: String = c.get("column_name");
            if ["id", "created", "updated"].contains(&cname.as_str()) {
                continue;
            }
            let dtype: String = c.get("data_type");
            let nullable: String = c.get("is_nullable");
            let (ftype, target) = if let Some(tgt) = fk_map.get(&cname) {
                (FieldType::Relation, Some(tgt.clone()))
            } else if dtype.contains("double") || dtype.contains("numeric") || dtype.contains("int") {
                (FieldType::Number, None)
            } else if dtype == "boolean" {
                (FieldType::Bool, None)
            } else if dtype.contains("timestamp") || dtype == "date" {
                (FieldType::Date, None)
            } else if dtype.contains("json") {
                (FieldType::Json, None)
            } else {
                (FieldType::Text, None)
            };

            fields.push(SchemaField {
                name: cname,
                field_type: ftype,
                required: nullable == "NO",
                target_collection: target,
            });
        }

        let schema_json = serde_json::to_value(&fields).unwrap_or(json!([]));
        let _ = sqlx::query(
            r#"
            INSERT INTO _pgpocket_collections (name, collection_type, schema, list_rule, view_rule, create_rule, update_rule, delete_rule)
            VALUES ($1, $2, $3, '', '', '', '', '')
            ON CONFLICT (name) DO NOTHING;
            "#,
        )
        .bind(&tname)
        .bind(col_type)
        .bind(&schema_json)
        .execute(pool)
        .await;
    }

    Ok(())
}

pub async fn insert_log(
    pool: &PgPool,
    method: &str,
    path: &str,
    status: i32,
    duration_ms: i32,
    auth: &str,
    referer: &str,
    remote_ip: &str,
    user_ip: &str,
    user_agent: &str,
) {
    let log_id: String = Uuid::new_v4().simple().to_string().chars().take(15).collect();
    let _ = sqlx::query(
        "INSERT INTO _pgpocket_logs (log_id, method, path, status, duration_ms, auth, referer, remote_ip, user_ip, user_agent) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(&log_id)
    .bind(method)
    .bind(path)
    .bind(status)
    .bind(duration_ms)
    .bind(auth)
    .bind(referer)
    .bind(remote_ip)
    .bind(user_ip)
    .bind(user_agent)
    .execute(pool)
    .await;
}

pub async fn list_logs(pool: &PgPool, limit: Option<i64>) -> Result<Vec<ApiLogEntry>, sqlx::Error> {
    let rows = match limit {
        Some(lim) => {
            sqlx::query(
                "SELECT id, log_id, method, path, status, duration_ms, auth, referer, remote_ip, user_ip, user_agent, created FROM _pgpocket_logs ORDER BY id DESC LIMIT $1",
            )
            .bind(lim.max(1))
            .fetch_all(pool)
            .await?
        }
        None => {
            sqlx::query(
                "SELECT id, log_id, method, path, status, duration_ms, auth, referer, remote_ip, user_ip, user_agent, created FROM _pgpocket_logs ORDER BY id DESC",
            )
            .fetch_all(pool)
            .await?
        }
    };

    Ok(rows
        .into_iter()
        .map(|r| {
            let id: i64 = r.get("id");
            let raw_lid: String = r.get("log_id");
            let log_id = if raw_lid.is_empty() { id.to_string() } else { raw_lid };
            ApiLogEntry {
                id,
                log_id,
                method: r.get("method"),
                path: r.get("path"),
                status: r.get("status"),
                duration_ms: r.get("duration_ms"),
                auth: r.get("auth"),
                referer: r.get("referer"),
                remote_ip: r.get("remote_ip"),
                user_ip: r.get("user_ip"),
                user_agent: r.get("user_agent"),
                created: r.get("created"),
            }
        })
        .collect())
}


pub async fn list_cron_jobs(pool: &PgPool) -> Result<Vec<CronJob>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, expression, job_type, target, description, enabled, last_run, last_status FROM _pgpocket_crons ORDER BY created ASC, id ASC",
    )
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|r| CronJob {
            id: r.get("id"),
            expression: r.get("expression"),
            job_type: r.get("job_type"),
            target: r.get("target"),
            description: r.get("description"),
            enabled: r.get("enabled"),
            is_system: false,
            last_run: r.get("last_run"),
            last_status: r.get("last_status"),
        })
        .collect())
}

pub async fn get_cron_job(pool: &PgPool, id: &str) -> Result<Option<CronJob>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT id, expression, job_type, target, description, enabled, last_run, last_status FROM _pgpocket_crons WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;

    Ok(row.map(|r| CronJob {
        id: r.get("id"),
        expression: r.get("expression"),
        job_type: r.get("job_type"),
        target: r.get("target"),
        description: r.get("description"),
        enabled: r.get("enabled"),
        is_system: false,
        last_run: r.get("last_run"),
        last_status: r.get("last_status"),
    }))
}

pub async fn create_cron_job(pool: &PgPool, req: &UpsertCronJobRequest) -> Result<CronJob, String> {
    let row = sqlx::query(
        r#"
        INSERT INTO _pgpocket_crons (id, expression, job_type, target, description, enabled)
        VALUES ($1, $2, $3, $4, $5, $6)
        RETURNING id, expression, job_type, target, description, enabled, last_run, last_status
        "#,
    )
    .bind(req.id.trim())
    .bind(req.expression.trim())
    .bind(req.job_type.trim())
    .bind(&req.target)
    .bind(req.description.trim())
    .bind(req.enabled)
    .fetch_one(pool)
    .await
    .map_err(|e| format!("Failed to create cron job: {e}"))?;

    Ok(CronJob {
        id: row.get("id"),
        expression: row.get("expression"),
        job_type: row.get("job_type"),
        target: row.get("target"),
        description: row.get("description"),
        enabled: row.get("enabled"),
        is_system: false,
        last_run: row.get("last_run"),
        last_status: row.get("last_status"),
    })
}

pub async fn update_cron_job(pool: &PgPool, id: &str, req: &UpsertCronJobRequest) -> Result<Option<CronJob>, String> {
    let row = sqlx::query(
        r#"
        UPDATE _pgpocket_crons
        SET expression = $1, job_type = $2, target = $3, description = $4, enabled = $5, updated = now()
        WHERE id = $6
        RETURNING id, expression, job_type, target, description, enabled, last_run, last_status
        "#,
    )
    .bind(req.expression.trim())
    .bind(req.job_type.trim())
    .bind(&req.target)
    .bind(req.description.trim())
    .bind(req.enabled)
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("Failed to update cron job: {e}"))?;

    Ok(row.map(|r| CronJob {
        id: r.get("id"),
        expression: r.get("expression"),
        job_type: r.get("job_type"),
        target: r.get("target"),
        description: r.get("description"),
        enabled: r.get("enabled"),
        is_system: false,
        last_run: r.get("last_run"),
        last_status: r.get("last_status"),
    }))
}

pub async fn delete_cron_job(pool: &PgPool, id: &str) -> Result<bool, String> {
    let res = sqlx::query("DELETE FROM _pgpocket_crons WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| format!("Failed to delete cron job: {e}"))?;
    Ok(res.rows_affected() > 0)
}

pub async fn record_cron_run(pool: &PgPool, id: &str, status_msg: &str) {
    let _ = sqlx::query(
        "UPDATE _pgpocket_crons SET last_run = now(), last_status = $1, updated = now() WHERE id = $2",
    )
    .bind(status_msg)
    .bind(id)
    .execute(pool)
    .await;
}
