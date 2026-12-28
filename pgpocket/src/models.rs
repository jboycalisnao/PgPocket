use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FieldType {
    Text,
    Number,
    Bool,
    Email,
    Url,
    Date,
    Json,
    Relation,
    File,
}

impl FieldType {
    pub fn pg_type(&self) -> &'static str {
        match self {
            FieldType::Text | FieldType::Email | FieldType::Url | FieldType::File => "text",
            FieldType::Number => "double precision",
            FieldType::Bool => "boolean",
            FieldType::Date => "timestamptz",
            FieldType::Json => "jsonb",
            FieldType::Relation => "uuid",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaField {
    pub name: String,
    #[serde(rename = "type")]
    pub field_type: FieldType,
    #[serde(default)]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_collection: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Collection {
    pub id: Uuid,
    pub name: String,
    pub collection_type: String,
    pub schema: Vec<SchemaField>,
    #[serde(default)]
    pub view_query: Option<String>,
    #[serde(default)]
    pub list_rule: Option<String>,
    #[serde(default)]
    pub view_rule: Option<String>,
    #[serde(default)]
    pub create_rule: Option<String>,
    #[serde(default)]
    pub update_rule: Option<String>,
    #[serde(default)]
    pub delete_rule: Option<String>,
    #[serde(default)]
    pub login_alert: bool,
    pub created: DateTime<Utc>,
    pub updated: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct CreateCollectionRequest {
    pub name: String,
    #[serde(default = "default_collection_type")]
    pub collection_type: String,
    #[serde(default)]
    pub schema: Vec<SchemaField>,
    #[serde(default)]
    pub view_query: Option<String>,
    #[serde(default)]
    pub list_rule: Option<String>,
    #[serde(default)]
    pub view_rule: Option<String>,
    #[serde(default)]
    pub create_rule: Option<String>,
    #[serde(default)]
    pub update_rule: Option<String>,
    #[serde(default)]
    pub delete_rule: Option<String>,
    #[serde(default)]
    pub login_alert: bool,
}

#[derive(Debug, Deserialize)]
pub struct UpdateCollectionRequest {
    #[serde(default)]
    pub schema: Option<Vec<SchemaField>>,
    #[serde(default)]
    pub view_query: Option<String>,
    #[serde(default)]
    pub list_rule: Option<Option<String>>,
    #[serde(default)]
    pub view_rule: Option<Option<String>>,
    #[serde(default)]
    pub create_rule: Option<Option<String>>,
    #[serde(default)]
    pub update_rule: Option<Option<String>>,
    #[serde(default)]
    pub delete_rule: Option<Option<String>>,
    #[serde(default)]
    pub login_alert: Option<bool>,
}

fn default_collection_type() -> String {
    "base".to_string()
}

#[derive(Debug, Serialize)]
pub struct AdminInfo {
    pub id: Uuid,
    pub email: String,
    pub created: DateTime<Utc>,
    pub updated: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct AuthAdminRequest {
    pub email: String,
    pub password: String,
}

#[derive(Debug, Serialize)]
pub struct AuthAdminResponse {
    pub token: String,
    pub admin: AdminInfo,
}

#[derive(Debug, Serialize)]
pub struct AuthRecordResponse {
    pub token: String,
    pub record: Value,
}

#[derive(Debug, Serialize)]
pub struct PaginatedRecords {
    pub page: i64,
    pub per_page: i64,
    pub total_items: i64,
    pub total_pages: i64,
    pub items: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RealtimeEvent {
    pub action: String,
    pub collection: String,
    pub record: Value,
}

#[derive(Debug, Serialize)]
pub struct ApiLogEntry {
    pub id: i64,
    pub log_id: String,
    pub method: String,
    pub path: String,
    pub status: i32,
    pub duration_ms: i32,
    pub auth: String,
    pub referer: String,
    pub remote_ip: String,
    pub user_ip: String,
    pub user_agent: String,
    pub created: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitRule {
    pub label: String,
    pub max_requests: i32,
    pub interval_sec: i32,
    pub audience: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    pub app_name: String,
    pub app_url: String,
    pub token_duration_hours: i64,
    #[serde(default = "default_accent_color")]
    pub accent_color: String,
    #[serde(default = "default_true")]
    pub batch_enabled: bool,
    #[serde(default = "default_batch_max")]
    pub batch_max_requests: i32,
    #[serde(default = "default_batch_timeout")]
    pub batch_timeout_sec: i32,
    #[serde(default)]
    pub batch_max_body_size: Option<i64>,
    #[serde(default)]
    pub ip_proxy_enabled: bool,
    #[serde(default)]
    pub trusted_proxy_headers: String,
    #[serde(default = "default_ip_priority")]
    pub ip_priority: String,
    #[serde(default)]
    pub rate_limit_enabled: bool,
    #[serde(default = "default_rate_max")]
    pub rate_limit_max_requests: i32,
    #[serde(default = "default_rate_interval")]
    pub rate_limit_interval_sec: i32,
    #[serde(default = "default_rate_rules")]
    pub rate_limit_rules: Vec<RateLimitRule>,
    #[serde(default)]
    pub rate_limit_excluded_ips: String,
    #[serde(default)]
    pub superuser_ips_enabled: bool,
    #[serde(default)]
    pub superuser_ips: String,
    #[serde(default)]
    pub hide_controls: bool,
    #[serde(default)]
    pub smtp_host: String,
    #[serde(default = "default_smtp_port")]
    pub smtp_port: i32,
    #[serde(default)]
    pub smtp_username: String,
    #[serde(default)]
    pub smtp_password: String,
    #[serde(default)]
    pub sender_name: String,
    #[serde(default)]
    pub sender_address: String,
    #[serde(default)]
    pub s3_enabled: bool,
    #[serde(default)]
    pub s3_endpoint: String,
    #[serde(default)]
    pub s3_bucket: String,
    #[serde(default)]
    pub s3_region: String,
    #[serde(default)]
    pub s3_access_key: String,
    #[serde(default)]
    pub s3_secret_key: String,
    #[serde(default)]
    pub backups_s3_enabled: bool,
}

fn default_accent_color() -> String {
    "#606E8C".to_string()
}

fn default_true() -> bool {
    true
}

fn default_batch_max() -> i32 {
    50
}

fn default_batch_timeout() -> i32 {
    3
}

fn default_ip_priority() -> String {
    "Use rightmost IP".to_string()
}

fn default_rate_rules() -> Vec<RateLimitRule> {
    vec![
        RateLimitRule { label: "*:auth".into(), max_requests: 10, interval_sec: 3, audience: "All".into() },
        RateLimitRule { label: "*:create".into(), max_requests: 20, interval_sec: 5, audience: "All".into() },
        RateLimitRule { label: "/api/batch".into(), max_requests: 3, interval_sec: 1, audience: "All".into() },
        RateLimitRule { label: "/api/".into(), max_requests: 300, interval_sec: 10, audience: "All".into() },
        RateLimitRule { label: "/".into(), max_requests: 300, interval_sec: 5, audience: "All".into() },
    ]
}

fn default_rate_max() -> i32 {
    100
}

fn default_rate_interval() -> i32 {
    60
}

fn default_smtp_port() -> i32 {
    587
}

#[derive(Debug, Serialize)]
pub struct SqlConsoleResult {
    pub columns: Vec<String>,
    pub rows: Vec<Value>,
    pub row_count: usize,
    pub duration_ms: u128,
}

#[derive(Debug, Serialize)]
pub struct BackupFileInfo {
    pub name: String,
    pub size: u64,
    pub created: String,
}

#[derive(Debug, Serialize)]
pub struct ApiKeyInfo {
    pub id: Uuid,
    pub name: String,
    pub key_prefix: String,
    pub last_used_at: Option<DateTime<Utc>>,
    pub created: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthProviderConfig {
    #[serde(default)]
    pub id: Option<Uuid>,
    pub collection_name: String,
    pub provider: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: String,
    #[serde(default)]
    pub has_secret: bool,
    #[serde(default)]
    pub auth_url: String,
    #[serde(default)]
    pub token_url: String,
    #[serde(default)]
    pub user_info_url: String,
    #[serde(default)]
    pub scopes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CronJob {
    pub id: String,
    pub expression: String,
    pub job_type: String,
    pub target: String,
    pub description: String,
    pub enabled: bool,
    pub is_system: bool,
    pub last_run: Option<DateTime<Utc>>,
    pub last_status: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertCronJobRequest {
    #[serde(default)]
    pub id: String,
    pub expression: String,
    #[serde(default = "default_cron_job_type")]
    pub job_type: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_cron_job_type() -> String {
    "sql".to_string()
}
