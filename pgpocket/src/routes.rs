use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use axum::{
    body::Bytes,
    extract::{Path, Query, Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{
        sse::{Event, KeepAlive, Sse},
        Html, IntoResponse, Redirect, Response,
    },
    routing::{delete, get, patch, post},
    Json, Router,
};
use futures_util::stream::Stream;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sqlx::PgPool;
use tokio::sync::broadcast;
use tokio_stream::{wrappers::errors::BroadcastStreamRecvError, wrappers::BroadcastStream, StreamExt};
use tower_http::cors::CorsLayer;
use uuid::Uuid;

use crate::auth::{
    create_action_token, create_jwt_with_version, hash_password, verify_action_token, verify_jwt,
    verify_password,
};
use crate::db;
use crate::mailer;
use crate::models::{
    AppSettings, AuthAdminRequest, AuthAdminResponse, AuthRecordResponse, BackupFileInfo,
    CreateCollectionRequest, OAuthProviderConfig, RealtimeEvent, UpdateCollectionRequest,
};
use crate::rules::{evaluate_expression, AuthContext};
use crate::storage;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub jwt_secret: String,
    pub data_dir: PathBuf,
    pub realtime_tx: broadcast::Sender<RealtimeEvent>,
    pub instance_id: Uuid,
    pub dev_ui: bool,
    pub public_dir: Option<PathBuf>,
}

fn emit_realtime(state: &AppState, action: &str, collection: &str, record: Value) {
    let evt = RealtimeEvent {
        action: action.to_string(),
        collection: collection.to_string(),
        record,
    };
    let _ = state.realtime_tx.send(evt.clone());

    let pool = state.pool.clone();
    let instance_id = state.instance_id.to_string();
    tokio::spawn(async move {
        if let Ok(payload) = serde_json::to_string(&json!({
            "instance_id": instance_id,
            "event": evt,
        })) {
            if payload.len() <= 7500 {
                let _ = sqlx::query("SELECT pg_notify('pgpocket_events', $1)")
                    .bind(payload)
                    .execute(&pool)
                    .await;
            }
        }
    });
}

const ADMIN_UI_HTML: &str = include_str!("admin_ui.html");
const NOTO_SANS_WOFF2: &[u8] = include_bytes!("assets/NotoSans.woff2");
const LOGO_SVG: &str = include_str!("assets/logo.svg");

pub fn build_router(state: Arc<AppState>) -> Router {
    let api_routes = Router::new()
        .route("/health", get(health_handler))
        .route("/admins/auth-with-password", post(auth_admin_handler))
        .route("/admins/auth-refresh", post(refresh_admin_handler))
        .route("/admins/auth-revoke", post(revoke_admin_auth_handler))
        .route("/admins", get(list_admins_handler).post(create_admin_handler))
        .route(
            "/collections",
            get(list_collections_handler).post(create_collection_handler),
        )
        .route("/collections/import", post(import_collections_handler))
        .route(
            "/collections/{name}",
            patch(update_collection_handler).delete(delete_collection_handler),
        )
        .route("/backups", get(list_backups_handler).post(create_backup_handler))
        .route("/backups/restore", post(upload_restore_backup_handler))
        .route(
            "/backups/{name}",
            get(download_backup_handler).delete(delete_backup_handler),
        )
        .route("/backups/{name}/restore", post(restore_backup_handler))
        .route("/crons", get(list_crons_handler).post(create_cron_handler))
        .route(
            "/crons/{id}",
            post(run_cron_handler)
                .patch(update_cron_handler)
                .delete(delete_cron_handler),
        )
        .route("/sql", post(sql_console_handler))
        .route(
            "/collections/{name}/auth-with-password",
            post(auth_collection_handler),
        )
        .route(
            "/collections/{name}/auth-refresh",
            post(refresh_collection_handler),
        )
        .route(
            "/collections/{name}/auth-revoke",
            post(revoke_collection_auth_handler),
        )
        .route(
            "/collections/{name}/request-verification",
            post(request_verification_handler),
        )
        .route(
            "/collections/{name}/confirm-verification",
            post(confirm_verification_handler),
        )
        .route(
            "/collections/{name}/request-password-reset",
            post(request_password_reset_handler),
        )
        .route(
            "/collections/{name}/confirm-password-reset",
            post(confirm_password_reset_handler),
        )
        .route(
            "/collections/{name}/request-email-change",
            post(request_email_change_handler),
        )
        .route(
            "/collections/{name}/confirm-email-change",
            post(confirm_email_change_handler),
        )
        .route(
            "/collections/{name}/auth-methods",
            get(auth_methods_handler),
        )
        .route(
            "/collections/{name}/oauth2/{provider}",
            get(oauth2_redirect_handler),
        )
        .route(
            "/collections/{name}/oauth2/{provider}/callback",
            get(oauth2_callback_handler),
        )
        .route(
            "/collections/{name}/auth-with-oauth2",
            post(auth_with_oauth2_handler),
        )
        .route("/settings/test-email", post(test_email_handler))
        .route(
            "/collections/{name}/records",
            get(list_records_handler).post(create_record_handler),
        )
        .route(
            "/collections/{name}/records/{id}",
            get(get_record_handler)
                .patch(update_record_handler)
                .delete(delete_record_handler),
        )
        .route("/settings", get(get_settings_handler).patch(update_settings_handler))
        .route("/api-keys", get(list_api_keys_handler).post(create_api_key_handler))
        .route("/api-keys/{id}", delete(delete_api_key_handler))
        .route(
            "/oauth-providers",
            get(list_oauth_providers_handler).put(upsert_oauth_provider_handler),
        )
        .route("/oauth-providers/{id}", delete(delete_oauth_provider_handler))
        .route("/client-ip", get(client_ip_handler))
        .route("/batch", post(batch_api_handler))
        .route("/logs", get(list_logs_handler))
        .route("/realtime", get(realtime_sse_handler))
        .route(
            "/files/{collection}/{record_id}/{filename}",
            get(serve_file_handler)
                .post(upload_file_handler)
                .delete(delete_file_handler),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            log_requests_middleware,
        ));

    let has_public_dir = state.public_dir.is_some();
    let mut router = Router::new()
        .route("/_/", get(admin_ui_handler))
        .route("/_", get(|| async { Redirect::temporary("/_/") }))
        .route("/_/fonts/noto-sans.woff2", get(noto_font_handler))
        .route("/_/logo.svg", get(logo_svg_handler))
        .nest("/api", api_routes);

    if has_public_dir {
        router = router
            .route("/", get(public_spa_handler))
            .fallback(public_spa_handler);
    } else {
        router = router.route("/", get(|| async { Redirect::temporary("/_/") }));
    }

    router
        .layer(middleware::from_fn(security_headers_middleware))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

fn content_type_for_path(path: &std::path::Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase().as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "txt" => "text/plain; charset=utf-8",
        "wasm" => "application/wasm",
        _ => "application/octet-stream",
    }
}

async fn public_spa_handler(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let Some(base_dir) = state.public_dir.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let raw_path = req.uri().path().trim_start_matches('/');
    let mut rel = PathBuf::new();
    for seg in raw_path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains('\\') {
            return StatusCode::BAD_REQUEST.into_response();
        }
        rel.push(seg);
    }

    let mut target = base_dir.join(&rel);
    if target.is_dir() {
        target = target.join("index.html");
    }
    if !target.is_file() {
        target = base_dir.join("index.html");
    }

    match tokio::fs::read(&target).await {
        Ok(bytes) => {
            let ct = content_type_for_path(&target);
            ([(header::CONTENT_TYPE, ct)], bytes).into_response()
        }
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::X_FRAME_OPTIONS,
        header::HeaderValue::from_static("SAMEORIGIN"),
    );
    h.insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        header::HeaderValue::from_static("default-src 'self' 'unsafe-inline' data: blob:; img-src * data: blob:; connect-src *; frame-ancestors 'self';"),
    );
    h.insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    res
}

async fn log_requests_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().to_string();
    let path = req.uri().path().to_string();
    let hdrs = req.headers();
    let referer = hdrs
        .get(header::REFERER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let user_agent = hdrs
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let remote_ip = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|ci| ci.0.ip().to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let user_ip = hdrs
        .get("cf-connecting-ip")
        .or_else(|| hdrs.get("x-real-ip"))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| {
            hdrs.get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.split(',').next())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        })
        .unwrap_or_else(|| remote_ip.clone());
    let auth = if hdrs
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().starts_with("pgp_sk_"))
        .unwrap_or(false)
    {
        "api_key".to_string()
    } else {
        let tok = hdrs
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::trim)
            .unwrap_or("");
        if tok.starts_with("pgp_sk_") {
            "api_key".to_string()
        } else if let Ok(claims) = verify_jwt(tok, &state.jwt_secret) {
            claims.role
        } else {
            String::new()
        }
    };

    let start = Instant::now();
    let res = next.run(req).await;
    if path != "/logs" && path != "/api/logs" && path != "/realtime" && path != "/api/realtime" {
        let elapsed = start.elapsed().as_millis() as i32;
        let status = res.status().as_u16() as i32;
        let pool = state.pool.clone();
        tokio::spawn(async move {
            db::insert_log(
                &pool,
                &method,
                &path,
                status,
                elapsed,
                &auth,
                &referer,
                &remote_ip,
                &user_ip,
                &user_agent,
            )
            .await;
        });
    }
    res
}

async fn admin_ui_handler(State(state): State<Arc<AppState>>) -> Response {
    if state.dev_ui {
        for candidate in ["src/admin_ui.html", "pgpocket/src/admin_ui.html"] {
            if let Ok(content) = std::fs::read_to_string(candidate) {
                return ([(header::CACHE_CONTROL, "no-store")], Html(content)).into_response();
            }
        }
    }
    Html(ADMIN_UI_HTML).into_response()
}

async fn noto_font_handler() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "font/woff2"),
            (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
        ],
        NOTO_SANS_WOFF2,
    )
}

async fn logo_svg_handler() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/svg+xml; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
        ],
        LOGO_SVG,
    )
}

async fn health_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let admin_count = db::count_admins(&state.pool).await.unwrap_or(0);
    Json(json!({
        "code": 200,
        "message": "API is healthy.",
        "engine": "postgresql",
        "version": env!("CARGO_PKG_VERSION"),
        "hasAdmins": admin_count > 0
    }))
}

enum CallerAuth {
    Admin,
    User(AuthContext),
    Anonymous,
}

async fn resolve_caller_auth(headers: &HeaderMap, state: &AppState) -> CallerAuth {
    let api_key_hdr = headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if api_key_hdr.starts_with("pgp_sk_") {
        if db::verify_api_key(&state.pool, api_key_hdr).await {
            return CallerAuth::Admin;
        }
        return CallerAuth::Anonymous;
    }

    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let token = auth_header.strip_prefix("Bearer ").unwrap_or(auth_header).trim();
    if token.is_empty() {
        return CallerAuth::Anonymous;
    }
    if token.starts_with("pgp_sk_") {
        if db::verify_api_key(&state.pool, token).await {
            return CallerAuth::Admin;
        }
        return CallerAuth::Anonymous;
    }
    let Ok(claims) = verify_jwt(token, &state.jwt_secret) else {
        return CallerAuth::Anonymous;
    };
    if claims.role == "admin" {
        let is_admin = db::find_admin_for_auth(&state.pool, &claims.email)
            .await
            .ok()
            .flatten()
            .is_some();
        let current_tv = db::get_admin_token_version(&state.pool, &claims.email).await;
        if is_admin && claims.tv == current_tv {
            return CallerAuth::Admin;
        }
        return CallerAuth::Anonymous;
    }
    let col_name = claims.collection.as_deref().unwrap_or("users");
    let current_tv = db::get_record_token_version(&state.pool, col_name, claims.sub).await;
    if claims.tv != current_tv {
        return CallerAuth::Anonymous;
    }
    let mut record = None;
    if let Ok(Some(auth_col)) = db::get_collection_by_name(&state.pool, col_name).await {
        if let Ok(Some(rec)) = db::get_record(&state.pool, &auth_col, claims.sub, None).await {
            record = Some(rec);
        }
    }
    if record.is_none() {
        return CallerAuth::Anonymous;
    }
    CallerAuth::User(AuthContext {
        id: claims.sub.to_string(),
        email: claims.email,
        record,
    })
}

async fn check_record_rule(
    rule: &Option<String>,
    headers: &HeaderMap,
    state: &AppState,
    record: Option<&Value>,
    body: Option<&Map<String, Value>>,
) -> Result<CallerAuth, (StatusCode, Json<Value>)> {
    let caller = resolve_caller_auth(headers, state).await;
    if matches!(caller, CallerAuth::Admin) {
        return Ok(caller);
    }
    match rule {
        Some(r) if r.trim().is_empty() => Ok(caller),
        Some(expr) => {
            let auth_ctx = match &caller {
                CallerAuth::User(ctx) => Some(ctx),
                _ => None,
            };
            match evaluate_expression(expr, auth_ctx, record, body) {
                Ok(true) => Ok(caller),
                Ok(false) => Err((
                    StatusCode::FORBIDDEN,
                    Json(json!({ "error": "You are not allowed to perform this action" })),
                )),
                Err(e) => Err((
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("Invalid collection rule: {e}") })),
                )),
            }
        }
        None => {
            let admin_count = db::count_admins(&state.pool).await.unwrap_or(0);
            if admin_count == 0 {
                return Ok(caller);
            }
            Err((
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "Only admins can perform this action" })),
            ))
        }
    }
}

async fn check_rule(
    rule: &Option<String>,
    headers: &HeaderMap,
    state: &AppState,
) -> Result<(), (StatusCode, Json<Value>)> {
    check_record_rule(rule, headers, state, None, None).await.map(|_| ())
}

async fn token_ttl_hours(pool: &PgPool) -> i64 {
    db::get_settings(pool)
        .await
        .map(|s| s.token_duration_hours)
        .unwrap_or(24)
}

async fn auth_admin_handler(
    State(state): State<Arc<AppState>>,
    Json(body): Json<AuthAdminRequest>,
) -> impl IntoResponse {
    match db::find_admin_for_auth(&state.pool, &body.email).await {
        Ok(Some((admin, hash))) => {
            if !verify_password(&body.password, &hash) {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({ "error": "Invalid email or password" })),
                )
                    .into_response();
            }
            let ttl = token_ttl_hours(&state.pool).await;
            let tv = db::get_admin_token_version(&state.pool, &admin.email).await;
            match create_jwt_with_version(admin.id, &admin.email, "admin", None, ttl, tv, &state.jwt_secret) {
                Ok(token) => Json(AuthAdminResponse { token, admin }).into_response(),
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": e })),
                )
                    .into_response(),
            }
        }
        Ok(None) => (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Invalid email or password" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn refresh_admin_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let raw_token = auth_header.strip_prefix("Bearer ").unwrap_or(auth_header).trim();
    let Ok(claims) = verify_jwt(raw_token, &state.jwt_secret) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Invalid or expired token" })),
        )
            .into_response();
    };
    if claims.role != "admin" {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Admin token required" })),
        )
            .into_response();
    }
    match db::find_admin_for_auth(&state.pool, &claims.email).await {
        Ok(Some((admin, _))) => {
            let current_tv = db::get_admin_token_version(&state.pool, &claims.email).await;
            if claims.tv != current_tv {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({ "error": "Token has been revoked" })),
                )
                    .into_response();
            }
            let ttl = token_ttl_hours(&state.pool).await;
            match create_jwt_with_version(admin.id, &admin.email, "admin", None, ttl, current_tv, &state.jwt_secret) {
                Ok(token) => Json(AuthAdminResponse { token, admin }).into_response(),
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": e })),
                )
                    .into_response(),
            }
        }
        _ => (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Admin account no longer exists" })),
        )
            .into_response(),
    }
}

async fn list_admins_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    match db::list_admins(&state.pool).await {
        Ok(admins) => Json(admins).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn create_admin_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<AuthAdminRequest>,
) -> impl IntoResponse {
    let admin_count: i64 = sqlx::query_scalar("SELECT COUNT(*)::bigint FROM _pgpocket_admins")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    if admin_count > 0 {
        if let Err(err) = check_rule(&None, &headers, &state).await {
            return err.into_response();
        }
    }
    match db::upsert_admin(&state.pool, &body.email, &body.password).await {
        Ok(admin) => (StatusCode::CREATED, Json(admin)).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn list_collections_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    match db::list_collections(&state.pool).await {
        Ok(cols) => Json(cols).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn ensure_smtp_configured_for_login_alert(pool: &sqlx::PgPool) -> Result<(), String> {
    let settings = db::get_settings(pool).await.map_err(|e| e.to_string())?;
    if settings.smtp_host.trim().is_empty() || settings.sender_address.trim().is_empty() {
        return Err("Configure SMTP in Mail settings before enabling login alerts.".to_string());
    }
    Ok(())
}

fn spawn_login_alert_if_enabled(pool: &sqlx::PgPool, col: &crate::models::Collection, recipient_email: &str) {
    if col.collection_type != "auth" || !col.login_alert {
        return;
    }
    let email = recipient_email.trim().to_string();
    if email.is_empty() {
        return;
    }
    let pool = pool.clone();
    tokio::spawn(async move {
        if let Ok(settings) = db::get_settings(&pool).await {
            if !settings.smtp_host.trim().is_empty() && !settings.sender_address.trim().is_empty() {
                let subject = format!("[{}] New login detected", settings.app_name);
                let text = format!(
                    "Hello,\n\nA new login to your {} account ({}) was detected.\n\nIf this was not you, please reset your password immediately.",
                    settings.app_name, email
                );
                if let Err(e) = mailer::send_email(&settings, &email, &subject, &text).await {
                    eprintln!("Failed to send login alert email to {}: {}", email, e);
                }
            }
        }
    });
}

async fn create_collection_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateCollectionRequest>,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    if body.login_alert {
        if let Err(e) = ensure_smtp_configured_for_login_alert(&state.pool).await {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
        }
    }
    match db::create_collection(&state.pool, body).await {
        Ok(col) => (StatusCode::CREATED, Json(col)).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn update_collection_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<UpdateCollectionRequest>,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    if body.login_alert == Some(true) {
        if let Err(e) = ensure_smtp_configured_for_login_alert(&state.pool).await {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
        }
    }
    match db::update_collection(&state.pool, &name, body).await {
        Ok(Some(col)) => Json(col).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Collection not found" })),
        )
            .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn delete_collection_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    match db::delete_collection(&state.pool, &name).await {
        Ok(true) => Json(json!({ "deleted": true })).into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Collection not found" })),
        )
            .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct AuthCollectionPayload {
    identity: Option<String>,
    email: Option<String>,
    password: String,
}

async fn auth_collection_handler(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Json(body): Json<AuthCollectionPayload>,
) -> impl IntoResponse {
    let col = match db::get_collection_by_name(&state.pool, &name).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "Collection not found" })),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    let identity = body.identity.or(body.email).unwrap_or_default();
    match db::authenticate_auth_record(&state.pool, &col, &identity, &body.password).await {
        Ok(Some((id, email, record))) => {
            let ttl = token_ttl_hours(&state.pool).await;
            let tv = db::get_record_token_version(&state.pool, &col.name, id).await;
            match create_jwt_with_version(id, &email, "record", Some(&col.name), ttl, tv, &state.jwt_secret) {
                Ok(token) => {
                    spawn_login_alert_if_enabled(&state.pool, &col, &email);
                    Json(AuthRecordResponse { token, record }).into_response()
                }
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": e })),
                )
                    .into_response(),
            }
        }
        Ok(None) => (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Invalid identity or password" })),
        )
            .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn refresh_collection_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let raw_token = auth_header.strip_prefix("Bearer ").unwrap_or(auth_header).trim();
    let Ok(claims) = verify_jwt(raw_token, &state.jwt_secret) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Invalid or expired token" })),
        )
            .into_response();
    };
    let Ok(Some(col)) = db::get_collection_by_name(&state.pool, &name).await else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Collection not found" })),
        )
            .into_response();
    };
    let current_tv = db::get_record_token_version(&state.pool, &col.name, claims.sub).await;
    if claims.tv != current_tv {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Token has been revoked" })),
        )
            .into_response();
    }
    match db::get_record(&state.pool, &col, claims.sub, None).await {
        Ok(Some(record)) => {
            let email = record
                .get("email")
                .and_then(|v| v.as_str())
                .unwrap_or(&claims.email)
                .to_string();
            let ttl = token_ttl_hours(&state.pool).await;
            match create_jwt_with_version(claims.sub, &email, "record", Some(&col.name), ttl, current_tv, &state.jwt_secret) {
                Ok(token) => Json(AuthRecordResponse { token, record }).into_response(),
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": e })),
                )
                    .into_response(),
            }
        }
        _ => (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Auth record not found" })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListRecordsQuery {
    page: Option<i64>,
    per_page: Option<i64>,
    sort: Option<String>,
    search: Option<String>,
    filter: Option<String>,
    expand: Option<String>,
}

async fn list_records_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(query): Query<ListRecordsQuery>,
) -> impl IntoResponse {
    let col = match db::get_collection_by_name(&state.pool, &name).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "Collection not found" })),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    let caller = resolve_caller_auth(&headers, &state).await;
    if !matches!(caller, CallerAuth::Admin) {
        match &col.list_rule {
            None => {
                if db::count_admins(&state.pool).await.unwrap_or(0) > 0 {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(json!({ "error": "Only admins can perform this action" })),
                    )
                        .into_response();
                }
            }
            Some(r) if r.trim().is_empty() => {}
            Some(_) => {}
        }
    }

    let search = query.search.or(query.filter);
    match db::list_records(
        &state.pool,
        &col,
        query.page.unwrap_or(1),
        query.per_page.unwrap_or(30),
        query.sort.as_deref(),
        search.as_deref(),
        query.expand.as_deref(),
    )
    .await
    {
        Ok(mut res) => {
            if !matches!(caller, CallerAuth::Admin) {
                if let Some(expr) = col.list_rule.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    let auth_ctx = match &caller {
                        CallerAuth::User(ctx) => Some(ctx),
                        _ => None,
                    };
                    let mut filtered = Vec::with_capacity(res.items.len());
                    for item in res.items {
                        match evaluate_expression(expr, auth_ctx, Some(&item), None) {
                            Ok(true) => filtered.push(item),
                            Ok(false) => {}
                            Err(e) => {
                                return (
                                    StatusCode::BAD_REQUEST,
                                    Json(json!({ "error": format!("Invalid collection rule: {e}") })),
                                )
                                    .into_response();
                            }
                        }
                    }
                    res.total_items = filtered.len() as i64;
                    res.total_pages = if res.total_items == 0 {
                        0
                    } else {
                        ((res.total_items - 1) / res.per_page.max(1)) + 1
                    };
                    res.items = filtered;
                }
            }
            Json(res).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct ExpandQuery {
    expand: Option<String>,
}

async fn get_record_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((name, id)): Path<(String, Uuid)>,
    Query(query): Query<ExpandQuery>,
) -> impl IntoResponse {
    let col = match db::get_collection_by_name(&state.pool, &name).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "Collection not found" })),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    match db::get_record(&state.pool, &col, id, query.expand.as_deref()).await {
        Ok(Some(record)) => {
            if let Err(err) = check_record_rule(&col.view_rule, &headers, &state, Some(&record), None).await {
                return err.into_response();
            }
            Json(record).into_response()
        }
        Ok(None) => {
            if let Err(err) = check_record_rule(&col.view_rule, &headers, &state, None, None).await {
                return err.into_response();
            }
            (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "Record not found" })),
            )
                .into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn create_record_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(payload): Json<Map<String, Value>>,
) -> impl IntoResponse {
    let col = match db::get_collection_by_name(&state.pool, &name).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "Collection not found" })),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    let mut payload = payload;
    let payload_val = Value::Object(payload.clone());
    let caller = match check_record_rule(&col.create_rule, &headers, &state, Some(&payload_val), Some(&payload)).await {
        Ok(c) => c,
        Err(err) => return err.into_response(),
    };
    if col.collection_type == "auth" && !matches!(caller, CallerAuth::Admin) {
        payload.remove("role");
        payload.remove("verified");
    }

    match db::insert_record(&state.pool, &col, payload).await {
        Ok(record) => {
            emit_realtime(&state, "create", &col.name, record.clone());
            (StatusCode::CREATED, Json(record)).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn update_record_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((name, id)): Path<(String, Uuid)>,
    Json(payload): Json<Map<String, Value>>,
) -> impl IntoResponse {
    let col = match db::get_collection_by_name(&state.pool, &name).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "Collection not found" })),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    let existing = match db::get_record(&state.pool, &col, id, None).await {
        Ok(Some(rec)) => rec,
        Ok(None) => {
            if let Err(err) = check_record_rule(&col.update_rule, &headers, &state, None, Some(&payload)).await {
                return err.into_response();
            }
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "Record not found" })),
            )
                .into_response();
        }
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };

    let mut payload = payload;
    let caller = match check_record_rule(&col.update_rule, &headers, &state, Some(&existing), Some(&payload)).await {
        Ok(c) => c,
        Err(err) => return err.into_response(),
    };
    if col.collection_type == "auth" && !matches!(caller, CallerAuth::Admin) {
        payload.remove("role");
        payload.remove("verified");
    }

    match db::update_record(&state.pool, &col, id, payload).await {
        Ok(Some(record)) => {
            emit_realtime(&state, "update", &col.name, record.clone());
            Json(record).into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Record not found" })),
        )
            .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn delete_record_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((name, id)): Path<(String, Uuid)>,
) -> impl IntoResponse {
    let col = match db::get_collection_by_name(&state.pool, &name).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "Collection not found" })),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    let existing = match db::get_record(&state.pool, &col, id, None).await {
        Ok(Some(rec)) => rec,
        Ok(None) => {
            if let Err(err) = check_record_rule(&col.delete_rule, &headers, &state, None, None).await {
                return err.into_response();
            }
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "Record not found" })),
            )
                .into_response();
        }
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };

    if let Err(err) = check_record_rule(&col.delete_rule, &headers, &state, Some(&existing), None).await {
        return err.into_response();
    }

    match db::delete_record(&state.pool, &col, id).await {
        Ok(true) => {
            emit_realtime(&state, "delete", &col.name, json!({ "id": id }));
            Json(json!({ "deleted": true })).into_response()
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Record not found" })),
        )
            .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn client_ip_handler(headers: HeaderMap) -> impl IntoResponse {
    let mut detected_header = "N/A".to_string();
    let mut resolved_ip = "127.0.0.1".to_string();
    for h in ["x-forwarded-for", "fly-client-ip", "cf-connecting-ip", "x-real-ip"] {
        if let Some(val) = headers.get(h).and_then(|v| v.to_str().ok()) {
            if !val.trim().is_empty() {
                detected_header = h.to_string();
                resolved_ip = val.split(',').next().unwrap_or("127.0.0.1").trim().to_string();
                break;
            }
        }
    }
    Json(json!({
        "ip": resolved_ip,
        "header": detected_header
    }))
}

async fn get_settings_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    match db::get_settings(&state.pool).await {
        Ok(s) => Json(s).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn update_settings_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<AppSettings>,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    match db::update_settings(&state.pool, body).await {
        Ok(s) => Json(s).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct BatchSubRequest {
    method: String,
    collection: String,
    #[serde(default)]
    id: Option<Uuid>,
    #[serde(default)]
    body: Map<String, Value>,
}

#[derive(Debug, Deserialize)]
struct BatchPayload {
    requests: Vec<BatchSubRequest>,
}

async fn batch_api_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<BatchPayload>,
) -> impl IntoResponse {
    let settings = db::get_settings(&state.pool).await.ok();
    if let Some(ref s) = settings {
        if !s.batch_enabled {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "Batch Web API is disabled in settings" })),
            )
                .into_response();
        }
        if payload.requests.len() > s.batch_max_requests.max(1) as usize {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Batch request limit exceeded" })),
            )
                .into_response();
        }
    }

    let mut results = Vec::new();
    for req in payload.requests {
        let Ok(Some(col)) = db::get_collection_by_name(&state.pool, &req.collection).await else {
            results.push(json!({ "status": 404, "error": "Collection not found" }));
            continue;
        };
        let method = req.method.to_uppercase();
        if method == "POST" {
            let body_val = Value::Object(req.body.clone());
            if check_record_rule(&col.create_rule, &headers, &state, Some(&body_val), Some(&req.body)).await.is_err() {
                results.push(json!({ "status": 403, "error": "Forbidden" }));
                continue;
            }
            match db::insert_record(&state.pool, &col, req.body).await {
                Ok(rec) => results.push(json!({ "status": 201, "body": rec })),
                Err(e) => results.push(json!({ "status": 400, "error": e })),
            }
        } else if method == "PATCH" {
            let Some(uid) = req.id else {
                results.push(json!({ "status": 400, "error": "Missing id" }));
                continue;
            };
            let existing = db::get_record(&state.pool, &col, uid, None).await.ok().flatten();
            if check_record_rule(&col.update_rule, &headers, &state, existing.as_ref(), Some(&req.body)).await.is_err() {
                results.push(json!({ "status": 403, "error": "Forbidden" }));
                continue;
            }
            match db::update_record(&state.pool, &col, uid, req.body).await {
                Ok(Some(rec)) => results.push(json!({ "status": 200, "body": rec })),
                Ok(None) => results.push(json!({ "status": 404, "error": "Not found" })),
                Err(e) => results.push(json!({ "status": 400, "error": e })),
            }
        } else if method == "DELETE" {
            let Some(uid) = req.id else {
                results.push(json!({ "status": 400, "error": "Missing id" }));
                continue;
            };
            let existing = db::get_record(&state.pool, &col, uid, None).await.ok().flatten();
            if check_record_rule(&col.delete_rule, &headers, &state, existing.as_ref(), None).await.is_err() {
                results.push(json!({ "status": 403, "error": "Forbidden" }));
                continue;
            }
            match db::delete_record(&state.pool, &col, uid).await {
                Ok(true) => results.push(json!({ "status": 200, "deleted": true })),
                Ok(false) => results.push(json!({ "status": 404, "error": "Not found" })),
                Err(e) => results.push(json!({ "status": 400, "error": e })),
            }
        } else {
            results.push(json!({ "status": 405, "error": "Unsupported method" }));
        }
    }

    Json(results).into_response()
}

#[derive(Debug, Deserialize)]
struct FileTokenQuery {
    token: Option<String>,
}

struct FileContext {
    col: crate::models::Collection,
    safe_col: String,
    safe_record_id: String,
    safe_filename: String,
    record: Option<Value>,
}

async fn resolve_file_context(
    state: &AppState,
    collection: &str,
    record_id: &str,
    filename: &str,
) -> Result<FileContext, (StatusCode, Json<Value>)> {
    let safe_col = storage::sanitize_segment(collection).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Invalid collection segment" })),
        )
    })?;
    let safe_record_id = storage::sanitize_segment(record_id).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Invalid record id segment" })),
        )
    })?;
    let safe_filename = storage::sanitize_filename(filename).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Invalid filename" })),
        )
    })?;

    let col = db::get_collection_by_name(&state.pool, &safe_col)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
        })?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "Collection not found" })),
            )
        })?;

    let record = if let Ok(uid) = Uuid::parse_str(&safe_record_id) {
        db::get_record(&state.pool, &col, uid, None)
            .await
            .ok()
            .flatten()
    } else {
        None
    };

    Ok(FileContext {
        col,
        safe_col,
        safe_record_id,
        safe_filename,
        record,
    })
}

async fn upload_file_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((collection, record_id, filename)): Path<(String, String, String)>,
    body: Bytes,
) -> impl IntoResponse {
    let ctx = match resolve_file_context(&state, &collection, &record_id, &filename).await {
        Ok(c) => c,
        Err(err) => return err.into_response(),
    };

    let rule = if ctx.record.is_some() {
        &ctx.col.update_rule
    } else {
        &ctx.col.create_rule
    };
    if let Err(err) =
        check_record_rule(rule, &headers, &state, ctx.record.as_ref(), None).await
    {
        return err.into_response();
    }

    let settings = match db::get_settings(&state.pool).await {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    if settings.s3_enabled {
        let key = format!("{}/{}/{}", ctx.safe_col, ctx.safe_record_id, ctx.safe_filename);
        let mime = storage::detect_mime_type(&ctx.safe_filename);
        if let Err(e) = storage::s3_put_object(&settings, &key, body.to_vec(), mime).await {
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "error": e })),
            )
                .into_response();
        }
        return (
            StatusCode::CREATED,
            Json(json!({ "filename": ctx.safe_filename, "size": body.len(), "storage": "s3" })),
        )
            .into_response();
    }

    let dir = state
        .data_dir
        .join("storage")
        .join(&ctx.safe_col)
        .join(&ctx.safe_record_id);
    if let Err(e) = std::fs::create_dir_all(&dir) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response();
    }
    let path = dir.join(&ctx.safe_filename);
    if let Err(e) = std::fs::write(&path, &body) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response();
    }
    (
        StatusCode::CREATED,
        Json(json!({ "filename": ctx.safe_filename, "size": body.len(), "storage": "local" })),
    )
        .into_response()
}

async fn serve_file_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((collection, record_id, filename)): Path<(String, String, String)>,
    Query(query): Query<FileTokenQuery>,
) -> impl IntoResponse {
    let ctx = match resolve_file_context(&state, &collection, &record_id, &filename).await {
        Ok(c) => c,
        Err(err) => return err.into_response(),
    };

    let mut effective_headers = headers;
    if !effective_headers.contains_key(header::AUTHORIZATION) {
        if let Some(tok) = query.token.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if let Ok(val) = format!("Bearer {tok}").parse() {
                effective_headers.insert(header::AUTHORIZATION, val);
            }
        }
    }

    if let Err(err) = check_record_rule(
        &ctx.col.view_rule,
        &effective_headers,
        &state,
        ctx.record.as_ref(),
        None,
    )
    .await
    {
        return err.into_response();
    }

    let mime = storage::detect_mime_type(&ctx.safe_filename);
    let settings = match db::get_settings(&state.pool).await {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    if settings.s3_enabled {
        let key = format!("{}/{}/{}", ctx.safe_col, ctx.safe_record_id, ctx.safe_filename);
        match storage::s3_get_object(&settings, &key).await {
            Ok(Some(bytes)) => return ([(header::CONTENT_TYPE, mime)], bytes).into_response(),
            Ok(None) => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "error": "File not found" })),
                )
                    .into_response();
            }
            Err(e) => {
                return (StatusCode::BAD_GATEWAY, Json(json!({ "error": e }))).into_response();
            }
        }
    }

    let path = state
        .data_dir
        .join("storage")
        .join(&ctx.safe_col)
        .join(&ctx.safe_record_id)
        .join(&ctx.safe_filename);
    match std::fs::read(&path) {
        Ok(bytes) => ([(header::CONTENT_TYPE, mime)], bytes).into_response(),
        Err(_) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "File not found" })),
        )
            .into_response(),
    }
}

async fn delete_file_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((collection, record_id, filename)): Path<(String, String, String)>,
) -> impl IntoResponse {
    let ctx = match resolve_file_context(&state, &collection, &record_id, &filename).await {
        Ok(c) => c,
        Err(err) => return err.into_response(),
    };

    if let Err(err) = check_record_rule(
        &ctx.col.update_rule,
        &headers,
        &state,
        ctx.record.as_ref(),
        None,
    )
    .await
    {
        return err.into_response();
    }

    let settings = match db::get_settings(&state.pool).await {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    if settings.s3_enabled {
        let key = format!("{}/{}/{}", ctx.safe_col, ctx.safe_record_id, ctx.safe_filename);
        if let Err(e) = storage::s3_delete_object(&settings, &key).await {
            return (StatusCode::BAD_GATEWAY, Json(json!({ "error": e }))).into_response();
        }
        return StatusCode::NO_CONTENT.into_response();
    }

    let path = state
        .data_dir
        .join("storage")
        .join(&ctx.safe_col)
        .join(&ctx.safe_record_id)
        .join(&ctx.safe_filename);
    match std::fs::remove_file(&path) {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "File not found" })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize, Default)]
struct LogsQuery {
    limit: Option<i64>,
}

async fn list_logs_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<LogsQuery>,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    match db::list_logs(&state.pool, q.limit).await {
        Ok(logs) => Json(logs).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct ImportCollectionsPayload {
    collections: Vec<CreateCollectionRequest>,
}

async fn import_collections_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<ImportCollectionsPayload>,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    let mut imported = 0usize;
    let mut errors = Vec::new();
    for req in body.collections {
        let name = req.name.clone();
        match db::create_collection(&state.pool, req).await {
            Ok(_) => imported += 1,
            Err(e) => errors.push(format!("{name}: {e}")),
        }
    }
    Json(json!({ "imported": imported, "errors": errors })).into_response()
}

#[derive(Debug, Deserialize)]
struct SqlConsolePayload {
    sql: String,
}

async fn sql_console_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<SqlConsolePayload>,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    match db::execute_sql_console(&state.pool, &body.sql).await {
        Ok(res) => Json(res).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn list_backups_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    if let Ok(settings) = db::get_settings(&state.pool).await {
        if settings.s3_enabled && settings.backups_s3_enabled {
            match storage::s3_list_objects(&settings, "backups/").await {
                Ok(objs) => {
                    let mut list: Vec<BackupFileInfo> = objs
                        .into_iter()
                        .filter_map(|(key, size, created)| {
                            let name = key.strip_prefix("backups/").unwrap_or(&key).to_string();
                            if name.is_empty() || name.ends_with('/') {
                                return None;
                            }
                            Some(BackupFileInfo { name, size, created })
                        })
                        .collect();
                    list.sort_by(|a, b| b.created.cmp(&a.created));
                    return Json(list).into_response();
                }
                Err(e) => {
                    return (StatusCode::BAD_GATEWAY, Json(json!({ "error": e }))).into_response();
                }
            }
        }
    }
    let dir = state.data_dir.join("backups");
    let _ = std::fs::create_dir_all(&dir);
    let mut list = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            if let Ok(meta) = entry.metadata() {
                if meta.is_file() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    let created: chrono::DateTime<chrono::Utc> = meta
                        .modified()
                        .unwrap_or(std::time::SystemTime::UNIX_EPOCH)
                        .into();
                    list.push(BackupFileInfo {
                        name,
                        size: meta.len(),
                        created: created.to_rfc3339(),
                    });
                }
            }
        }
    }
    list.sort_by(|a, b| b.created.cmp(&a.created));
    Json(list).into_response()
}

fn build_backup_zip(snapshot_json: &[u8]) -> Result<Vec<u8>, String> {
    use std::io::Write;
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut zip = zip::ZipWriter::new(&mut buf);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        zip.start_file("backup.json", options)
            .map_err(|e| format!("Failed creating zip entry: {e}"))?;
        zip.write_all(snapshot_json)
            .map_err(|e| format!("Failed writing zip entry: {e}"))?;
        zip.finish()
            .map_err(|e| format!("Failed finalizing zip archive: {e}"))?;
    }
    Ok(buf.into_inner())
}

#[derive(Debug, Deserialize, Default)]
struct CreateBackupRequest {
    name: Option<String>,
}

pub async fn perform_backup_snapshot(
    pool: &sqlx::PgPool,
    data_dir: &std::path::Path,
    custom_name: Option<String>,
) -> Result<(String, &'static str), (StatusCode, String)> {
    let ts = chrono::Utc::now().format("%Y%m%d_%H%M%S");
    let custom = custom_name
        .map(|s| {
            let trimmed = s.trim();
            let stripped = trimmed
                .strip_suffix(".zip")
                .or_else(|| trimmed.strip_suffix(".json"))
                .unwrap_or(trimmed);
            stripped
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' { c } else { '_' })
                .collect::<String>()
        })
        .map(|s| s.trim_matches('.').to_string())
        .filter(|s| !s.is_empty());
    let filename = match custom {
        Some(base) => format!("{base}.zip"),
        None => format!("pgpocket_backup_{ts}.zip"),
    };
    let collections = db::list_collections(pool).await.unwrap_or_default();
    let mut data_map = Map::new();
    for col in &collections {
        if col.collection_type != "view" {
            let mut all_items = Vec::new();
            let mut page = 1i64;
            loop {
                match db::list_records(pool, col, page, 500, None, None, None).await {
                    Ok(res) => {
                        let count = res.items.len();
                        all_items.extend(res.items);
                        if page >= res.total_pages || count == 0 {
                            break;
                        }
                        page += 1;
                    }
                    Err(_) => break,
                }
            }
            data_map.insert(col.name.clone(), Value::Array(all_items));
        }
    }
    let snapshot = json!({
        "created": chrono::Utc::now().to_rfc3339(),
        "collections": collections,
        "records": data_map,
    });
    let json_bytes = serde_json::to_vec_pretty(&snapshot).unwrap_or_default();
    let zip_bytes = build_backup_zip(&json_bytes)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;

    if let Ok(settings) = db::get_settings(pool).await {
        if settings.s3_enabled && settings.backups_s3_enabled {
            let key = format!("backups/{filename}");
            storage::s3_put_object(&settings, &key, zip_bytes, "application/zip")
                .await
                .map_err(|e| (StatusCode::BAD_GATEWAY, e))?;
            return Ok((filename, "s3"));
        }
    }

    let dir = data_dir.join("backups");
    std::fs::create_dir_all(&dir).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let file_path = dir.join(&filename);
    std::fs::write(&file_path, &zip_bytes)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok((filename, "local"))
}

async fn create_backup_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    payload: Option<Json<CreateBackupRequest>>,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    let custom_name = payload.and_then(|Json(b)| b.name);
    match perform_backup_snapshot(&state.pool, &state.data_dir, custom_name).await {
        Ok((filename, storage)) => (
            StatusCode::CREATED,
            Json(json!({ "name": filename, "storage": storage })),
        )
            .into_response(),
        Err((status, msg)) => (status, Json(json!({ "error": msg }))).into_response(),
    }
}

fn cron_last_runs_store() -> &'static tokio::sync::RwLock<std::collections::HashMap<String, String>> {
    static STORE: std::sync::OnceLock<tokio::sync::RwLock<std::collections::HashMap<String, String>>> =
        std::sync::OnceLock::new();
    STORE.get_or_init(|| tokio::sync::RwLock::new(std::collections::HashMap::new()))
}

fn cron_field_matches(field: &str, value: u32, min: u32, max: u32) -> Result<bool, String> {
    let f = field.trim();
    if f.is_empty() {
        return Err("Empty cron field".to_string());
    }
    for part in f.split(',') {
        let p = part.trim();
        if p == "*" {
            return Ok(true);
        }
        if let Some(step_str) = p.strip_prefix("*/") {
            let step: u32 = step_str.parse().map_err(|_| format!("Invalid step '{p}'"))?;
            if step == 0 {
                return Err("Cron step cannot be 0".to_string());
            }
            if (value - min) % step == 0 {
                return Ok(true);
            }
            continue;
        }
        if let Some((a, b)) = p.split_once('-') {
            let start: u32 = a.trim().parse().map_err(|_| format!("Invalid range '{p}'"))?;
            let end: u32 = b.trim().parse().map_err(|_| format!("Invalid range '{p}'"))?;
            if start < min || end > max || start > end {
                return Err(format!("Out-of-bounds range '{p}'"));
            }
            if value >= start && value <= end {
                return Ok(true);
            }
            continue;
        }
        let num: u32 = p.parse().map_err(|_| format!("Invalid cron token '{p}'"))?;
        if num < min || num > max {
            return Err(format!("Out-of-bounds value '{p}'"));
        }
        if num == value {
            return Ok(true);
        }
    }
    Ok(false)
}

fn cron_matches_utc(expr: &str, dt: &chrono::DateTime<chrono::Utc>) -> Result<bool, String> {
    use chrono::{Datelike, Timelike};
    let parts: Vec<&str> = expr.split_whitespace().collect();
    if parts.len() != 5 {
        return Err("Cron expression must have 5 space-separated fields (min hour day month weekday)".to_string());
    }
    let m = cron_field_matches(parts[0], dt.minute(), 0, 59)?;
    let h = cron_field_matches(parts[1], dt.hour(), 0, 23)?;
    let d = cron_field_matches(parts[2], dt.day(), 1, 31)?;
    let mo = cron_field_matches(parts[3], dt.month(), 1, 12)?;
    let dow = dt.weekday().num_days_from_sunday();
    let wd = cron_field_matches(parts[4], dow, 0, 7)?
        || (dow == 0 && cron_field_matches(parts[4], 7, 0, 7)?);
    Ok(m && h && d && mo && wd)
}

fn validate_cron_request(req: &crate::models::UpsertCronJobRequest, require_id: bool) -> Result<(), String> {
    if require_id {
        let id = req.id.trim();
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            return Err("Job ID must be non-empty and use only letters, numbers, '_' or '-'.".to_string());
        }
        if id.starts_with("__pgpocket") {
            return Err("Job IDs starting with '__pgpocket' are reserved.".to_string());
        }
    }
    let _ = cron_matches_utc(&req.expression, &chrono::Utc::now())?;
    let jt = req.job_type.trim();
    if jt != "sql" && jt != "webhook" {
        return Err("Job type must be 'sql' or 'webhook'.".to_string());
    }
    if req.target.trim().is_empty() {
        return Err(if jt == "sql" {
            "SQL statement is required.".to_string()
        } else {
            "Webhook URL is required.".to_string()
        });
    }
    if jt == "webhook" {
        let url_part = req.target.trim().strip_prefix("GET ").unwrap_or(req.target.trim()).trim();
        if !url_part.starts_with("http://") && !url_part.starts_with("https://") {
            return Err("Webhook URL must start with http:// or https://".to_string());
        }
    }
    Ok(())
}

pub async fn run_cron_job_by_id(
    pool: &sqlx::PgPool,
    data_dir: &std::path::Path,
    id: &str,
) -> Result<String, (StatusCode, String)> {
    let result_msg = match id {
        "__pgpocketLogsCleanup__" => {
            let res = sqlx::query("DELETE FROM _pgpocket_logs WHERE created < now() - interval '7 days'")
                .execute(pool)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            format!("Pruned {} log entries older than 7 days.", res.rows_affected())
        }
        "__pgpocketAutoBackup__" => {
            let (filename, storage) = perform_backup_snapshot(pool, data_dir, None).await?;
            format!("Created backup {filename} ({storage}).")
        }
        custom_id => {
            let Some(job) = db::get_cron_job(pool, custom_id)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            else {
                return Err((StatusCode::NOT_FOUND, format!("Cron job '{id}' not found.")));
            };
            let outcome: Result<String, String> = if job.job_type == "webhook" {
                let raw = job.target.trim();
                let (is_get, url) = if let Some(u) = raw.strip_prefix("GET ") {
                    (true, u.trim())
                } else {
                    (false, raw)
                };
                let client = reqwest::Client::builder()
                    .timeout(std::time::Duration::from_secs(30))
                    .build()
                    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
                let resp = if is_get {
                    client.get(url).send().await
                } else {
                    client
                        .post(url)
                        .header("Content-Type", "application/json")
                        .body(serde_json::to_string(&json!({ "cronId": job.id })).unwrap_or_default())
                        .send()
                        .await
                };
                match resp {
                    Ok(r) if r.status().is_success() => Ok(format!("Webhook HTTP {}", r.status().as_u16())),
                    Ok(r) => Err(format!("Webhook HTTP {}", r.status().as_u16())),
                    Err(e) => Err(format!("Webhook failed: {e}")),
                }
            } else {
                match sqlx::raw_sql(job.target.trim()).execute(pool).await {
                    Ok(res) => Ok(format!("SQL executed ({} rows affected).", res.rows_affected())),
                    Err(e) => Err(format!("SQL failed: {e}")),
                }
            };
            match outcome {
                Ok(msg) => {
                    db::record_cron_run(pool, &job.id, &msg).await;
                    return Ok(msg);
                }
                Err(err_msg) => {
                    db::record_cron_run(pool, &job.id, &err_msg).await;
                    return Err((StatusCode::BAD_GATEWAY, err_msg));
                }
            }
        }
    };
    let ts = chrono::Utc::now().to_rfc3339();
    cron_last_runs_store().write().await.insert(id.to_string(), ts);
    Ok(result_msg)
}

pub fn spawn_cron_scheduler(pool: sqlx::PgPool, data_dir: std::path::PathBuf) {
    use chrono::Timelike;
    tokio::spawn(async move {
        let mut last_tick_minute: Option<(String, u32, u32)> = None;
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            interval.tick().await;
            let now = chrono::Utc::now();
            let date_key = now.format("%Y-%m-%d").to_string();
            let key = (date_key, now.hour(), now.minute());
            if last_tick_minute.as_ref() == Some(&key) {
                continue;
            }
            last_tick_minute = Some(key.clone());

            if key.1 == 0 && key.2 == 0 {
                if let Err((_, e)) = run_cron_job_by_id(&pool, &data_dir, "__pgpocketLogsCleanup__").await {
                    eprintln!("[cron] __pgpocketLogsCleanup__ failed: {e}");
                }
            }
            if key.1 == 2 && key.2 == 0 {
                if let Err((_, e)) = run_cron_job_by_id(&pool, &data_dir, "__pgpocketAutoBackup__").await {
                    eprintln!("[cron] __pgpocketAutoBackup__ failed: {e}");
                }
            }

            if let Ok(jobs) = db::list_cron_jobs(&pool).await {
                for job in jobs {
                    if !job.enabled {
                        continue;
                    }
                    if matches!(cron_matches_utc(&job.expression, &now), Ok(true)) {
                        let pool_c = pool.clone();
                        let dir_c = data_dir.clone();
                        let jid = job.id.clone();
                        tokio::spawn(async move {
                            if let Err((_, e)) = run_cron_job_by_id(&pool_c, &dir_c, &jid).await {
                                eprintln!("[cron] {jid} failed: {e}");
                            }
                        });
                    }
                }
            }
        }
    });
}

async fn list_crons_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    let runs = cron_last_runs_store().read().await;
    let mut items = vec![
        json!({
            "id": "__pgpocketLogsCleanup__",
            "expression": "0 0 * * *",
            "jobType": "system",
            "target": "",
            "description": "Prune API logs older than 7 days",
            "enabled": true,
            "isSystem": true,
            "lastRun": runs.get("__pgpocketLogsCleanup__").cloned(),
            "lastStatus": "",
        }),
        json!({
            "id": "__pgpocketAutoBackup__",
            "expression": "0 2 * * *",
            "jobType": "system",
            "target": "",
            "description": "Automatic daily JSON/PostgreSQL snapshot",
            "enabled": true,
            "isSystem": true,
            "lastRun": runs.get("__pgpocketAutoBackup__").cloned(),
            "lastStatus": "",
        }),
    ];
    if let Ok(custom_jobs) = db::list_cron_jobs(&state.pool).await {
        for j in custom_jobs {
            items.push(serde_json::to_value(j).unwrap_or(Value::Null));
        }
    }
    Json(items).into_response()
}

async fn create_cron_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<crate::models::UpsertCronJobRequest>,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    if let Err(e) = validate_cron_request(&body, true) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
    }
    match db::create_cron_job(&state.pool, &body).await {
        Ok(job) => (StatusCode::CREATED, Json(job)).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn update_cron_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<crate::models::UpsertCronJobRequest>,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    if id.starts_with("__pgpocket") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "System cron jobs cannot be modified." })),
        )
            .into_response();
    }
    if let Err(e) = validate_cron_request(&body, false) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
    }
    match db::update_cron_job(&state.pool, &id, &body).await {
        Ok(Some(job)) => Json(job).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Cron job not found" })),
        )
            .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn delete_cron_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    if id.starts_with("__pgpocket") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "System cron jobs cannot be deleted." })),
        )
            .into_response();
    }
    match db::delete_cron_job(&state.pool, &id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Cron job not found" })),
        )
            .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn run_cron_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    match run_cron_job_by_id(&state.pool, &state.data_dir, &id).await {
        Ok(message) => {
            let last_run = cron_last_runs_store().read().await.get(&id).cloned();
            Json(json!({ "id": id, "message": message, "lastRun": last_run })).into_response()
        }
        Err((status, msg)) => (status, Json(json!({ "error": msg }))).into_response(),
    }
}

async fn download_backup_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(query): Query<FileTokenQuery>,
) -> impl IntoResponse {
    let mut effective_headers = headers;
    if !effective_headers.contains_key(header::AUTHORIZATION) {
        if let Some(tok) = query.token.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if let Ok(val) = format!("Bearer {tok}").parse() {
                effective_headers.insert(header::AUTHORIZATION, val);
            }
        }
    }
    if let Err(err) = check_rule(&None, &effective_headers, &state).await {
        return err.into_response();
    }
    let safe = name.replace(['/', '\\'], "");
    let mime = if safe.ends_with(".zip") {
        "application/zip"
    } else {
        "application/json"
    };

    if let Ok(settings) = db::get_settings(&state.pool).await {
        if settings.s3_enabled && settings.backups_s3_enabled {
            let key = format!("backups/{safe}");
            return match storage::s3_get_object(&settings, &key).await {
                Ok(Some(bytes)) => (
                    [
                        (header::CONTENT_TYPE, mime.to_string()),
                        (
                            header::CONTENT_DISPOSITION,
                            format!("attachment; filename=\"{safe}\""),
                        ),
                    ],
                    bytes,
                )
                    .into_response(),
                Ok(None) => (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "error": "Backup not found" })),
                )
                    .into_response(),
                Err(e) => (StatusCode::BAD_GATEWAY, Json(json!({ "error": e }))).into_response(),
            };
        }
    }

    let path = state.data_dir.join("backups").join(&safe);
    match std::fs::read(&path) {
        Ok(bytes) => (
            [
                (header::CONTENT_TYPE, mime.to_string()),
                (
                    header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"{safe}\""),
                ),
            ],
            bytes,
        )
            .into_response(),
        Err(_) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Backup not found" })),
        )
            .into_response(),
    }
}

async fn delete_backup_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    let safe = name.replace(['/', '\\'], "");
    if let Ok(settings) = db::get_settings(&state.pool).await {
        if settings.s3_enabled && settings.backups_s3_enabled {
            let key = format!("backups/{safe}");
            if let Err(e) = storage::s3_delete_object(&settings, &key).await {
                return (StatusCode::BAD_GATEWAY, Json(json!({ "error": e }))).into_response();
            }
            return Json(json!({ "deleted": true })).into_response();
        }
    }

    let path = state.data_dir.join("backups").join(&safe);
    match std::fs::remove_file(&path) {
        Ok(_) => Json(json!({ "deleted": true })).into_response(),
        Err(_) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Backup not found" })),
        )
            .into_response(),
    }
}

fn extract_backup_json(raw: &[u8]) -> Result<Value, String> {
    use std::io::Read;
    if raw.starts_with(b"PK") {
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(raw))
            .map_err(|e| format!("Invalid zip archive: {e}"))?;
        let target_idx = (0..archive.len())
            .find(|&i| {
                archive
                    .by_index(i)
                    .ok()
                    .map(|f| f.name() == "backup.json" || f.name().ends_with(".json"))
                    .unwrap_or(false)
            })
            .ok_or_else(|| "No backup.json found inside zip archive".to_string())?;
        let mut file = archive
            .by_index(target_idx)
            .map_err(|e| format!("Failed reading zip entry: {e}"))?;
        let mut content = String::new();
        file.read_to_string(&mut content)
            .map_err(|e| format!("Failed decoding backup JSON: {e}"))?;
        serde_json::from_str(&content).map_err(|e| format!("Invalid backup JSON: {e}"))
    } else {
        serde_json::from_slice(raw).map_err(|e| format!("Invalid backup JSON: {e}"))
    }
}

async fn restore_backup_bytes(pool: &sqlx::PgPool, raw: &[u8]) -> Result<(usize, usize), String> {
    let snapshot = extract_backup_json(raw)?;
    let cols_val = snapshot
        .get("collections")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "Backup is missing 'collections' array".to_string())?;

    let mut restored_collections = 0usize;
    let mut col_types = std::collections::HashMap::new();
    for c_val in cols_val {
        let col: crate::models::Collection = serde_json::from_value(c_val.clone())
            .map_err(|e| format!("Invalid collection entry in backup: {e}"))?;
        col_types.insert(col.name.clone(), col.collection_type.clone());
        if db::get_collection_by_name(pool, &col.name)
            .await
            .map_err(|e| e.to_string())?
            .is_none()
        {
            let req = CreateCollectionRequest {
                name: col.name,
                collection_type: col.collection_type,
                schema: col.schema,
                view_query: col.view_query,
                list_rule: col.list_rule,
                view_rule: col.view_rule,
                create_rule: col.create_rule,
                update_rule: col.update_rule,
                delete_rule: col.delete_rule,
                login_alert: col.login_alert,
            };
            db::create_collection(pool, req).await?;
            restored_collections += 1;
        }
    }

    let mut restored_records = 0usize;
    if let Some(records_obj) = snapshot.get("records").and_then(|v| v.as_object()) {
        // Two passes handle foreign-key dependencies regardless of collection order.
        for pass in 0..2 {
            for (table_name, rows_val) in records_obj {
                if !db::is_valid_table_name(table_name) {
                    continue;
                }
                let is_auth = col_types
                    .get(table_name)
                    .map(|t| t == "auth")
                    .unwrap_or(false);
                let Some(rows) = rows_val.as_array() else {
                    continue;
                };
                for row in rows {
                    let mut row_val = row.clone();
                    if is_auth {
                        if let Some(obj) = row_val.as_object_mut() {
                            if !obj.contains_key("password_hash") {
                                obj.insert("password_hash".to_string(), Value::String(String::new()));
                            }
                        }
                    }
                    let sql = format!(
                        "INSERT INTO \"{table_name}\" SELECT * FROM jsonb_populate_record(NULL::\"{table_name}\", $1::jsonb) ON CONFLICT (id) DO NOTHING"
                    );
                    match sqlx::query(&sql).bind(&row_val).execute(pool).await {
                        Ok(res) => {
                            restored_records += res.rows_affected() as usize;
                        }
                        Err(e) => {
                            if pass == 1 {
                                let _ = e;
                            }
                        }
                    }
                }
            }
        }
    }

    Ok((restored_collections, restored_records))
}

async fn upload_restore_backup_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    match restore_backup_bytes(&state.pool, &body).await {
        Ok((collections, records)) => Json(json!({
            "restored": true,
            "collections": collections,
            "records": records
        }))
        .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn restore_backup_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    let safe = name.replace(['/', '\\'], "");
    let raw = if let Ok(settings) = db::get_settings(&state.pool).await {
        if settings.s3_enabled && settings.backups_s3_enabled {
            let key = format!("backups/{safe}");
            match storage::s3_get_object(&settings, &key).await {
                Ok(Some(b)) => b,
                Ok(None) => {
                    return (
                        StatusCode::NOT_FOUND,
                        Json(json!({ "error": "Backup not found" })),
                    )
                        .into_response();
                }
                Err(e) => {
                    return (StatusCode::BAD_GATEWAY, Json(json!({ "error": e }))).into_response();
                }
            }
        } else {
            let path = state.data_dir.join("backups").join(&safe);
            match std::fs::read(&path) {
                Ok(b) => b,
                Err(_) => {
                    return (
                        StatusCode::NOT_FOUND,
                        Json(json!({ "error": "Backup not found" })),
                    )
                        .into_response();
                }
            }
        }
    } else {
        let path = state.data_dir.join("backups").join(&safe);
        match std::fs::read(&path) {
            Ok(b) => b,
            Err(_) => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "error": "Backup not found" })),
                )
                    .into_response();
            }
        }
    };

    match restore_backup_bytes(&state.pool, &raw).await {
        Ok((collections, records)) => Json(json!({
            "restored": true,
            "collections": collections,
            "records": records
        }))
        .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct RealtimeQuery {
    collections: Option<String>,
}

async fn realtime_sse_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<RealtimeQuery>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let allowed_cols: Option<Vec<String>> = query.collections.map(|s| {
        s.split(',')
            .map(|item| item.trim().to_string())
            .filter(|item| !item.is_empty())
            .collect()
    });
    let caller = Arc::new(resolve_caller_auth(&headers, &state).await);
    let rx = state.realtime_tx.subscribe();

    let stream = BroadcastStream::new(rx).then(move |msg| {
        let state = state.clone();
        let allowed_cols = allowed_cols.clone();
        let caller = caller.clone();
        async move {
            match msg {
                Ok(evt) => {
                    if let Some(cols) = &allowed_cols {
                        if !cols.iter().any(|c| c == &evt.collection) {
                            return None;
                        }
                    }
                    if !matches!(caller.as_ref(), CallerAuth::Admin) {
                        if let Ok(Some(col)) = db::get_collection_by_name(&state.pool, &evt.collection).await {
                            let rule = col.view_rule.as_ref().or(col.list_rule.as_ref());
                            let allowed = match rule {
                                Some(r) if r.trim().is_empty() => true,
                                Some(expr) => {
                                    let auth_ctx = match caller.as_ref() {
                                        CallerAuth::User(ctx) => Some(ctx),
                                        _ => None,
                                    };
                                    evaluate_expression(expr, auth_ctx, Some(&evt.record), None)
                                        .unwrap_or(false)
                                }
                                None => db::count_admins(&state.pool).await.unwrap_or(0) == 0,
                            };
                            if !allowed {
                                return None;
                            }
                        }
                    }
                    let data = serde_json::to_string(&evt).unwrap_or_default();
                    Some(Ok(Event::default().event("pgpocket").data(data)))
                }
                Err(BroadcastStreamRecvError::Lagged(skipped)) => {
                    let data = json!({ "missed": skipped }).to_string();
                    Some(Ok(Event::default().event("resync").data(data)))
                }
            }
        }
    }).filter_map(|opt| opt);

    Sse::new(stream).keep_alive(KeepAlive::default())
}

#[derive(Debug, Deserialize)]
struct EmailOnlyRequest {
    email: String,
}

#[derive(Debug, Deserialize)]
struct TokenOnlyRequest {
    token: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConfirmPasswordResetRequest {
    token: String,
    password: String,
    password_confirm: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RequestEmailChangeRequest {
    new_email: String,
}

#[derive(Debug, Deserialize)]
struct ConfirmEmailChangeRequest {
    token: String,
    password: String,
}

async fn find_auth_user_by_email(
    pool: &sqlx::PgPool,
    collection_name: &str,
    email: &str,
) -> Result<Option<(Uuid, String)>, String> {
    let col = db::get_collection_by_name(pool, collection_name)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Collection not found".to_string())?;
    if col.collection_type != "auth" {
        return Err("Collection is not an auth collection".to_string());
    }
    if !db::is_valid_table_name(&col.name) {
        return Err("Invalid collection name".to_string());
    }
    let clean = email.trim().to_lowercase();
    let sql = format!("SELECT id, email FROM \"{}\" WHERE lower(email) = $1 LIMIT 1", col.name);
    let row = sqlx::query(&sql)
        .bind(&clean)
        .fetch_optional(pool)
        .await
        .map_err(|e| e.to_string())?;
    Ok(row.map(|r| {
        use sqlx::Row;
        (r.get("id"), r.get("email"))
    }))
}

async fn test_email_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<EmailOnlyRequest>,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    let settings = match db::get_settings(&state.pool).await {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };
    let subject = format!("{} — Test Email", settings.app_name);
    let msg = format!(
        "This is a test email from {} ({}) confirming your SMTP settings are working.",
        settings.app_name, settings.app_url
    );
    match mailer::send_email(&settings, &body.email, &subject, &msg).await {
        Ok(_) => Json(json!({ "sent": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn request_verification_handler(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Json(body): Json<EmailOnlyRequest>,
) -> impl IntoResponse {
    let settings = match db::get_settings(&state.pool).await {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };
    if let Ok(Some((uid, email))) = find_auth_user_by_email(&state.pool, &name, &body.email).await {
        if let Ok(token) = create_action_token(uid, &email, &name, "verification", None, &state.jwt_secret) {
            let link = format!("{}/_/?verifyToken={}", settings.app_url.trim_end_matches('/'), token);
            let subject = format!("Verify your {} account", settings.app_name);
            let text = format!("Hello,\n\nVerify your email address using this token:\n{}\n\nOr open: {}\n", token, link);
            if let Err(e) = mailer::send_email(&settings, &email, &subject, &text).await {
                return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
            }
        }
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn confirm_verification_handler(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Json(body): Json<TokenOnlyRequest>,
) -> impl IntoResponse {
    let claims = match verify_action_token(&body.token, "verification", &name, &state.jwt_secret) {
        Ok(c) => c,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };
    if !db::is_valid_table_name(&name) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Invalid collection" }))).into_response();
    }
    let sql = format!("UPDATE \"{name}\" SET verified = true, updated = now() WHERE id = $1");
    if let Err(e) = sqlx::query(&sql).bind(claims.sub).execute(&state.pool).await {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response();
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn request_password_reset_handler(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Json(body): Json<EmailOnlyRequest>,
) -> impl IntoResponse {
    let settings = match db::get_settings(&state.pool).await {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };
    if let Ok(Some((uid, email))) = find_auth_user_by_email(&state.pool, &name, &body.email).await {
        if let Ok(token) = create_action_token(uid, &email, &name, "password-reset", None, &state.jwt_secret) {
            let link = format!("{}/_/?resetToken={}", settings.app_url.trim_end_matches('/'), token);
            let subject = format!("Reset your {} password", settings.app_name);
            let text = format!("Hello,\n\nUse this token to reset your password:\n{}\n\nOr open: {}\n", token, link);
            if let Err(e) = mailer::send_email(&settings, &email, &subject, &text).await {
                return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
            }
        }
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn confirm_password_reset_handler(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Json(body): Json<ConfirmPasswordResetRequest>,
) -> impl IntoResponse {
    if body.password.is_empty() || body.password != body.password_confirm {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Passwords must match and cannot be empty" })),
        )
            .into_response();
    }
    let claims = match verify_action_token(&body.token, "password-reset", &name, &state.jwt_secret) {
        Ok(c) => c,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };
    if !db::is_valid_table_name(&name) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Invalid collection" }))).into_response();
    }
    let pw_hash = match hash_password(&body.password) {
        Ok(h) => h,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))).into_response(),
    };
    let sql = format!("UPDATE \"{name}\" SET password_hash = $1, token_version = COALESCE(token_version, 1) + 1, updated = now() WHERE id = $2");
    if let Err(e) = sqlx::query(&sql).bind(&pw_hash).bind(claims.sub).execute(&state.pool).await {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response();
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn request_email_change_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<RequestEmailChangeRequest>,
) -> impl IntoResponse {
    let caller = resolve_caller_auth(&headers, &state).await;
    let (uid, current_email) = match caller {
        CallerAuth::User(ctx) => {
            let uid = match Uuid::parse_str(&ctx.id) {
                Ok(u) => u,
                Err(_) => return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Invalid user ID" }))).into_response(),
            };
            (uid, ctx.email)
        }
        _ => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "Authentication required" })),
            )
                .into_response();
        }
    };
    let new_email = body.new_email.trim().to_lowercase();
    if new_email.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "newEmail is required" }))).into_response();
    }
    let settings = match db::get_settings(&state.pool).await {
        Ok(s) => s,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    };
    let token = match create_action_token(uid, &current_email, &name, "email-change", Some(&new_email), &state.jwt_secret) {
        Ok(t) => t,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))).into_response(),
    };
    let link = format!("{}/_/?emailChangeToken={}", settings.app_url.trim_end_matches('/'), token);
    let subject = format!("Confirm your {} email change", settings.app_name);
    let text = format!("Hello,\n\nConfirm your new email address using this token:\n{}\n\nOr open: {}\n", token, link);
    match mailer::send_email(&settings, &new_email, &subject, &text).await {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn confirm_email_change_handler(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Json(body): Json<ConfirmEmailChangeRequest>,
) -> impl IntoResponse {
    let claims = match verify_action_token(&body.token, "email-change", &name, &state.jwt_secret) {
        Ok(c) => c,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };
    let Some(new_email) = claims.new_email.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Missing new email in token" }))).into_response();
    };
    if !db::is_valid_table_name(&name) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Invalid collection" }))).into_response();
    }
    let check_sql = format!("SELECT password_hash FROM \"{name}\" WHERE id = $1");
    let row = match sqlx::query(&check_sql).bind(claims.sub).fetch_optional(&state.pool).await {
        Ok(Some(r)) => r,
        Ok(None) => return (StatusCode::NOT_FOUND, Json(json!({ "error": "User not found" }))).into_response(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    };
    use sqlx::Row;
    let pw_hash: String = row.get("password_hash");
    if !verify_password(&body.password, &pw_hash) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Invalid password" }))).into_response();
    }
    let upd_sql = format!("UPDATE \"{name}\" SET email = $1, verified = true, token_version = COALESCE(token_version, 1) + 1, updated = now() WHERE id = $2");
    if let Err(e) = sqlx::query(&upd_sql).bind(new_email).bind(claims.sub).execute(&state.pool).await {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response();
    }
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Debug, Deserialize)]
struct CreateApiKeyRequest {
    name: String,
}

async fn list_api_keys_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    match db::list_api_keys(&state.pool).await {
        Ok(keys) => Json(keys).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn create_api_key_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateApiKeyRequest>,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    match db::create_api_key(&state.pool, &body.name).await {
        Ok((key, secret)) => (StatusCode::CREATED, Json(json!({ "key": key, "secret": secret }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn delete_api_key_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    match db::delete_api_key(&state.pool, id).await {
        Ok(true) => Json(json!({ "deleted": true })).into_response(),
        Ok(false) => (StatusCode::NOT_FOUND, Json(json!({ "error": "API key not found" }))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn revoke_admin_auth_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let raw_token = auth_header.strip_prefix("Bearer ").unwrap_or(auth_header).trim();
    let Ok(claims) = verify_jwt(raw_token, &state.jwt_secret) else {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Invalid token" }))).into_response();
    };
    if claims.role != "admin" {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Admin token required" }))).into_response();
    }
    let _ = db::bump_admin_token_version(&state.pool, claims.sub).await;
    StatusCode::NO_CONTENT.into_response()
}

async fn revoke_collection_auth_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let caller = resolve_caller_auth(&headers, &state).await;
    let uid = match caller {
        CallerAuth::User(ctx) => match Uuid::parse_str(&ctx.id) {
            Ok(u) => u,
            Err(_) => return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Invalid user ID" }))).into_response(),
        },
        _ => return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Authentication required" }))).into_response(),
    };
    if let Err(e) = db::bump_record_token_version(&state.pool, &name, uid).await {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
    }
    StatusCode::NO_CONTENT.into_response()
}

fn oauth_provider_defaults(provider: &str) -> (&'static str, &'static str, &'static str, &'static str, &'static str) {
    match provider {
        "google" => (
            "Google",
            "https://accounts.google.com/o/oauth2/v2/auth",
            "https://oauth2.googleapis.com/token",
            "https://www.googleapis.com/oauth2/v2/userinfo",
            "openid email profile",
        ),
        "github" => (
            "GitHub",
            "https://github.com/login/oauth/authorize",
            "https://github.com/login/oauth/access_token",
            "https://api.github.com/user",
            "read:user user:email",
        ),
        "discord" => (
            "Discord",
            "https://discord.com/api/oauth2/authorize",
            "https://discord.com/api/oauth2/token",
            "https://discord.com/api/users/@me",
            "identify email",
        ),
        _ => ("Custom", "", "", "", "openid email profile"),
    }
}

fn url_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'~' {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

#[derive(Debug, Deserialize)]
struct OAuthListQuery {
    collection: Option<String>,
}

async fn list_oauth_providers_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<OAuthListQuery>,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    match db::list_oauth_providers(&state.pool, q.collection.as_deref()).await {
        Ok(list) => Json(list).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn upsert_oauth_provider_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<OAuthProviderConfig>,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    match db::upsert_oauth_provider(&state.pool, body).await {
        Ok(cfg) => Json(cfg).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn delete_oauth_provider_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    match db::delete_oauth_provider(&state.pool, id).await {
        Ok(true) => Json(json!({ "deleted": true })).into_response(),
        Ok(false) => (StatusCode::NOT_FOUND, Json(json!({ "error": "OAuth provider not found" }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn auth_methods_handler(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let settings = db::get_settings(&state.pool).await.ok();
    let app_url = settings
        .map(|s| s.app_url.trim_end_matches('/').to_string())
        .unwrap_or_else(|| "http://127.0.0.1:8090".to_string());
    let providers = db::list_oauth_providers(&state.pool, Some(&name))
        .await
        .unwrap_or_default();
    let enabled_list: Vec<Value> = providers
        .into_iter()
        .filter(|p| p.enabled && !p.client_id.trim().is_empty())
        .map(|p| {
            let (display, _, _, _, _) = oauth_provider_defaults(&p.provider);
            json!({
                "name": p.provider,
                "displayName": display,
                "authUrl": format!("{app_url}/api/collections/{name}/oauth2/{}", p.provider),
            })
        })
        .collect();
    Json(json!({
        "password": { "enabled": true },
        "oauth2": {
            "enabled": !enabled_list.is_empty(),
            "providers": enabled_list,
        }
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
struct OAuthRedirectQuery {
    redirect_to: Option<String>,
}

async fn oauth2_redirect_handler(
    State(state): State<Arc<AppState>>,
    Path((name, provider)): Path<(String, String)>,
    Query(q): Query<OAuthRedirectQuery>,
) -> impl IntoResponse {
    let prov = provider.trim().to_lowercase();
    let cfg = match db::get_oauth_provider_secret(&state.pool, &name, &prov).await {
        Ok(Some(c)) if c.enabled && !c.client_id.is_empty() => c,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "OAuth provider is not enabled or configured" })),
            )
                .into_response();
        }
    };
    let settings = match db::get_settings(&state.pool).await {
        Ok(s) => s,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    };
    let (_, def_auth, _, _, def_scopes) = oauth_provider_defaults(&prov);
    let auth_url = if cfg.auth_url.trim().is_empty() { def_auth } else { cfg.auth_url.trim() };
    let scopes = if cfg.scopes.trim().is_empty() { def_scopes } else { cfg.scopes.trim() };
    if auth_url.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "OAuth auth_url is not configured" }))).into_response();
    }
    let callback_uri = format!(
        "{}/api/collections/{}/oauth2/{}/callback",
        settings.app_url.trim_end_matches('/'),
        name,
        prov
    );
    let state_token = match create_action_token(
        Uuid::new_v4(),
        &prov,
        &name,
        "oauth2-state",
        q.redirect_to.as_deref(),
        &state.jwt_secret,
    ) {
        Ok(t) => t,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))).into_response(),
    };
    let sep = if auth_url.contains('?') { '&' } else { '?' };
    let full_url = format!(
        "{auth_url}{sep}client_id={}&redirect_uri={}&response_type=code&scope={}&state={}",
        url_encode_component(&cfg.client_id),
        url_encode_component(&callback_uri),
        url_encode_component(scopes),
        url_encode_component(&state_token),
    );
    Redirect::temporary(&full_url).into_response()
}

async fn exchange_oauth_code_and_login(
    state: &AppState,
    collection_name: &str,
    provider: &str,
    code: &str,
    redirect_uri: &str,
) -> Result<(String, Value), String> {
    let prov = provider.trim().to_lowercase();
    let cfg = db::get_oauth_provider_secret(&state.pool, collection_name, &prov)
        .await
        .map_err(|e| e.to_string())?
        .filter(|c| c.enabled && !c.client_id.is_empty() && !c.client_secret.is_empty())
        .ok_or_else(|| "OAuth provider is not configured or missing client secret".to_string())?;

    let col = db::get_collection_by_name(&state.pool, collection_name)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Collection not found".to_string())?;

    let (_, _, def_token, def_userinfo, _) = oauth_provider_defaults(&prov);
    let token_url = if cfg.token_url.trim().is_empty() { def_token } else { cfg.token_url.trim() };
    let userinfo_url = if cfg.user_info_url.trim().is_empty() { def_userinfo } else { cfg.user_info_url.trim() };
    if token_url.is_empty() || userinfo_url.is_empty() {
        return Err("OAuth token_url and user_info_url must be configured".to_string());
    }

    let client = reqwest::Client::new();
    let token_res = client
        .post(token_url)
        .header("Accept", "application/json")
        .form(&[
            ("client_id", cfg.client_id.as_str()),
            ("client_secret", cfg.client_secret.as_str()),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("grant_type", "authorization_code"),
        ])
        .send()
        .await
        .map_err(|e| format!("OAuth token request failed: {e}"))?;
    let token_text = token_res
        .text()
        .await
        .map_err(|e| format!("Invalid OAuth token response: {e}"))?;
    let token_json: Value = serde_json::from_str(&token_text)
        .map_err(|e| format!("Invalid OAuth token JSON: {e}"))?;
    let access_token = token_json
        .get("access_token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("OAuth token exchange failed: {token_json}"))?;

    let user_res = client
        .get(userinfo_url)
        .header("Authorization", format!("Bearer {access_token}"))
        .header("User-Agent", "PgPocket")
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| format!("OAuth userinfo request failed: {e}"))?;
    let user_text = user_res
        .text()
        .await
        .map_err(|e| format!("Invalid OAuth userinfo response: {e}"))?;
    let user_json: Value = serde_json::from_str(&user_text)
        .map_err(|e| format!("Invalid OAuth userinfo JSON: {e}"))?;

    let provider_id = user_json
        .get("id")
        .map(|v| v.as_str().map(ToString::to_string).unwrap_or_else(|| v.to_string()))
        .or_else(|| user_json.get("sub").and_then(|v| v.as_str()).map(ToString::to_string))
        .ok_or_else(|| "OAuth provider did not return a user id".to_string())?;

    let mut email = user_json
        .get("email")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    if email.is_empty() && prov == "github" {
        if let Ok(emails_res) = client
            .get("https://api.github.com/user/emails")
            .header("Authorization", format!("Bearer {access_token}"))
            .header("User-Agent", "PgPocket")
            .header("Accept", "application/json")
            .send()
            .await
        {
            if let Ok(emails_text) = emails_res.text().await {
                if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&emails_text) {
                    if let Some(primary) = items
                        .iter()
                        .find(|e| e.get("primary").and_then(|v| v.as_bool()).unwrap_or(false))
                        .or_else(|| items.first())
                    {
                        if let Some(addr) = primary.get("email").and_then(|v| v.as_str()) {
                            email = addr.to_string();
                        }
                    }
                }
            }
        }
    }

    let display_name = user_json
        .get("name")
        .or_else(|| user_json.get("username"))
        .or_else(|| user_json.get("login"))
        .and_then(|v| v.as_str());

    let (uid, rec_email, record) = db::find_or_create_oauth_record(
        &state.pool,
        &col,
        &prov,
        &provider_id,
        &email,
        display_name,
    )
    .await?;

    let ttl = token_ttl_hours(&state.pool).await;
    let tv = db::get_record_token_version(&state.pool, &col.name, uid).await;
    let jwt = create_jwt_with_version(uid, &rec_email, "record", Some(&col.name), ttl, tv, &state.jwt_secret)?;
    spawn_login_alert_if_enabled(&state.pool, &col, &rec_email);
    Ok((jwt, record))
}

#[derive(Debug, Deserialize)]
struct OAuthCallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

async fn oauth2_callback_handler(
    State(state): State<Arc<AppState>>,
    Path((name, provider)): Path<(String, String)>,
    Query(q): Query<OAuthCallbackQuery>,
) -> impl IntoResponse {
    if let Some(err) = q.error {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": err }))).into_response();
    }
    let (Some(code), Some(state_tok)) = (q.code.as_deref(), q.state.as_deref()) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Missing OAuth code or state" }))).into_response();
    };
    let claims = match verify_action_token(state_tok, "oauth2-state", &name, &state.jwt_secret) {
        Ok(c) => c,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };
    let settings = match db::get_settings(&state.pool).await {
        Ok(s) => s,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    };
    let callback_uri = format!(
        "{}/api/collections/{}/oauth2/{}/callback",
        settings.app_url.trim_end_matches('/'),
        name,
        provider.trim().to_lowercase()
    );
    match exchange_oauth_code_and_login(&state, &name, &provider, code, &callback_uri).await {
        Ok((token, record)) => {
            if let Some(redir) = claims.new_email.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let sep = if redir.contains('?') { '&' } else { '?' };
                let target = format!("{redir}{sep}token={}", url_encode_component(&token));
                return Redirect::temporary(&target).into_response();
            }
            Json(AuthRecordResponse { token, record }).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthWithOAuth2Request {
    provider: String,
    code: String,
    redirect_uri: String,
}

async fn auth_with_oauth2_handler(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Json(body): Json<AuthWithOAuth2Request>,
) -> impl IntoResponse {
    match exchange_oauth_code_and_login(&state, &name, &body.provider, &body.code, &body.redirect_uri).await {
        Ok((token, record)) => Json(AuthRecordResponse { token, record }).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}
