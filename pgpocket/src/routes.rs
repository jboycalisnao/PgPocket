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
    routing::{get, patch, post},
    Json, Router,
};
use futures_util::stream::Stream;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sqlx::PgPool;
use tokio::sync::broadcast;
use tokio_stream::{wrappers::BroadcastStream, StreamExt};
use tower_http::cors::CorsLayer;
use uuid::Uuid;

use crate::auth::{create_jwt, verify_jwt, verify_password, AdminClaims};
use crate::db;
use crate::models::{
    AppSettings, AuthAdminRequest, AuthAdminResponse, AuthRecordResponse, BackupFileInfo,
    CreateCollectionRequest, RealtimeEvent, UpdateCollectionRequest,
};
use crate::rules::{evaluate_expression, AuthContext};

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub jwt_secret: String,
    pub data_dir: PathBuf,
    pub realtime_tx: broadcast::Sender<RealtimeEvent>,
}

const ADMIN_UI_HTML: &str = include_str!("admin_ui.html");
const NOTO_SANS_WOFF2: &[u8] = include_bytes!("assets/NotoSans.woff2");
const LOGO_SVG: &str = include_str!("assets/logo.svg");

pub fn build_router(state: Arc<AppState>) -> Router {
    let api_routes = Router::new()
        .route("/health", get(health_handler))
        .route("/admins/auth-with-password", post(auth_admin_handler))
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
        .route(
            "/backups/{name}",
            get(download_backup_handler).delete(delete_backup_handler),
        )
        .route("/sql", post(sql_console_handler))
        .route(
            "/collections/{name}/auth-with-password",
            post(auth_collection_handler),
        )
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
        .route("/client-ip", get(client_ip_handler))
        .route("/batch", post(batch_api_handler))
        .route("/logs", get(list_logs_handler))
        .route("/realtime", get(realtime_sse_handler))
        .route(
            "/files/{collection}/{record_id}/{filename}",
            get(serve_file_handler).post(upload_file_handler),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            log_requests_middleware,
        ));

    Router::new()
        .route("/", get(|| async { Redirect::temporary("/_/") }))
        .route("/_/", get(admin_ui_handler))
        .route("/_", get(|| async { Redirect::temporary("/_/") }))
        .route("/_/fonts/noto-sans.woff2", get(noto_font_handler))
        .route("/_/logo.svg", get(logo_svg_handler))
        .nest("/api", api_routes)
        .layer(middleware::from_fn(security_headers_middleware))
        .layer(CorsLayer::permissive())
        .with_state(state)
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
    res
}

async fn log_requests_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().to_string();
    let path = req.uri().path().to_string();
    let start = Instant::now();
    let res = next.run(req).await;
    if path != "/api/logs" && path != "/api/realtime" {
        let elapsed = start.elapsed().as_millis() as i32;
        let status = res.status().as_u16() as i32;
        let pool = state.pool.clone();
        tokio::spawn(async move {
            db::insert_log(&pool, &method, &path, status, elapsed).await;
        });
    }
    res
}

async fn admin_ui_handler() -> Html<&'static str> {
    Html(ADMIN_UI_HTML)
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
        "hasAdmins": admin_count > 0
    }))
}

fn extract_claims(headers: &HeaderMap, state: &AppState) -> Result<AdminClaims, (StatusCode, Json<Value>)> {
    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let token = auth_header.strip_prefix("Bearer ").unwrap_or(auth_header);
    if token.is_empty() {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Missing Authorization token" })),
        ));
    }
    verify_jwt(token, &state.jwt_secret).map_err(|e| {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": e })),
        )
    })
}

enum CallerAuth {
    Admin,
    User(AuthContext),
    Anonymous,
}

async fn resolve_caller_auth(headers: &HeaderMap, state: &AppState) -> CallerAuth {
    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let token = auth_header.strip_prefix("Bearer ").unwrap_or(auth_header).trim();
    if token.is_empty() {
        return CallerAuth::Anonymous;
    }
    let Ok(claims) = verify_jwt(token, &state.jwt_secret) else {
        return CallerAuth::Anonymous;
    };
    let is_admin = db::find_admin_for_auth(&state.pool, &claims.email)
        .await
        .ok()
        .flatten()
        .is_some();
    if is_admin {
        return CallerAuth::Admin;
    }
    let mut record = None;
    if let Ok(Some(users_col)) = db::get_collection_by_name(&state.pool, "users").await {
        if let Ok(Some(rec)) = db::get_record(&state.pool, &users_col, claims.sub, None).await {
            record = Some(rec);
        }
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
            match create_jwt(admin.id, &admin.email, &state.jwt_secret) {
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

async fn create_collection_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateCollectionRequest>,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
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
        Ok(Some((id, email, record))) => match create_jwt(id, &email, &state.jwt_secret) {
            Ok(token) => Json(AuthRecordResponse { token, record }).into_response(),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e })),
            )
                .into_response(),
        },
        Ok(None) => (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Invalid identity or password" })),
        )
            .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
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

    let payload_val = Value::Object(payload.clone());
    if let Err(err) = check_record_rule(&col.create_rule, &headers, &state, Some(&payload_val), Some(&payload)).await {
        return err.into_response();
    }

    match db::insert_record(&state.pool, &col, payload).await {
        Ok(record) => {
            let _ = state.realtime_tx.send(RealtimeEvent {
                action: "create".to_string(),
                collection: col.name,
                record: record.clone(),
            });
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

    if let Err(err) = check_record_rule(&col.update_rule, &headers, &state, Some(&existing), Some(&payload)).await {
        return err.into_response();
    }

    match db::update_record(&state.pool, &col, id, payload).await {
        Ok(Some(record)) => {
            let _ = state.realtime_tx.send(RealtimeEvent {
                action: "update".to_string(),
                collection: col.name,
                record: record.clone(),
            });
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
            let _ = state.realtime_tx.send(RealtimeEvent {
                action: "delete".to_string(),
                collection: col.name,
                record: json!({ "id": id }),
            });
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

async fn upload_file_handler(
    State(state): State<Arc<AppState>>,
    Path((collection, record_id, filename)): Path<(String, String, String)>,
    body: Bytes,
) -> impl IntoResponse {
    let safe_name = filename.replace(['/', '\\', '.'], "_");
    let dir = state
        .data_dir
        .join("storage")
        .join(&collection)
        .join(&record_id);
    if let Err(e) = std::fs::create_dir_all(&dir) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response();
    }
    let path = dir.join(&filename);
    if let Err(e) = std::fs::write(&path, &body) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response();
    }
    let _ = safe_name;
    (
        StatusCode::CREATED,
        Json(json!({ "filename": filename, "size": body.len() })),
    )
        .into_response()
}

async fn serve_file_handler(
    State(state): State<Arc<AppState>>,
    Path((collection, record_id, filename)): Path<(String, String, String)>,
) -> impl IntoResponse {
    let path = state
        .data_dir
        .join("storage")
        .join(&collection)
        .join(&record_id)
        .join(&filename);
    match std::fs::read(&path) {
        Ok(bytes) => (
            [(header::CONTENT_TYPE, "application/octet-stream")],
            bytes,
        )
            .into_response(),
        Err(_) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "File not found" })),
        )
            .into_response(),
    }
}

async fn list_logs_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    match db::list_logs(&state.pool, 100).await {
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

async fn create_backup_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(err) = check_rule(&None, &headers, &state).await {
        return err.into_response();
    }
    let dir = state.data_dir.join("backups");
    if let Err(e) = std::fs::create_dir_all(&dir) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response();
    }
    let ts = chrono::Utc::now().format("%Y%m%d_%H%M%S");
    let filename = format!("pgpocket_backup_{ts}.json");
    let collections = db::list_collections(&state.pool).await.unwrap_or_default();
    let mut data_map = Map::new();
    for col in &collections {
        if col.collection_type != "view" {
            if let Ok(res) = db::list_records(&state.pool, col, 1, 200, None, None, None).await {
                data_map.insert(col.name.clone(), Value::Array(res.items));
            }
        }
    }
    let snapshot = json!({
        "created": chrono::Utc::now().to_rfc3339(),
        "collections": collections,
        "records": data_map,
    });
    let file_path = dir.join(&filename);
    if let Err(e) = std::fs::write(
        &file_path,
        serde_json::to_string_pretty(&snapshot).unwrap_or_default(),
    ) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response();
    }
    (StatusCode::CREATED, Json(json!({ "name": filename }))).into_response()
}

async fn download_backup_handler(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let safe = name.replace(['/', '\\'], "");
    let path = state.data_dir.join("backups").join(&safe);
    match std::fs::read(&path) {
        Ok(bytes) => (
            [
                (header::CONTENT_TYPE, "application/json".to_string()),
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

async fn realtime_sse_handler(
    State(state): State<Arc<AppState>>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.realtime_tx.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok(evt) => {
            let data = serde_json::to_string(&evt).unwrap_or_default();
            Some(Ok(Event::default().event("pgpocket").data(data)))
        }
        Err(_) => None,
    });

    Sse::new(stream).keep_alive(KeepAlive::default())
}
