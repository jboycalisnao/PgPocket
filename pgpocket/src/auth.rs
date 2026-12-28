use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Serialize, Deserialize)]
pub struct AdminClaims {
    pub sub: Uuid,
    pub email: String,
    #[serde(default = "default_role")]
    pub role: String,
    #[serde(default)]
    pub collection: Option<String>,
    #[serde(default = "default_tv")]
    pub tv: i32,
    pub exp: usize,
}

fn default_role() -> String {
    "admin".to_string()
}

fn default_tv() -> i32 {
    1
}

pub fn hash_password(password: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    argon2
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| format!("Password hashing failed: {e}"))
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

pub fn create_jwt_with_version(
    id: Uuid,
    email: &str,
    role: &str,
    collection: Option<&str>,
    duration_hours: i64,
    tv: i32,
    secret: &str,
) -> Result<String, String> {
    let hours = duration_hours.max(1);
    let exp = (Utc::now() + Duration::hours(hours)).timestamp() as usize;
    let claims = AdminClaims {
        sub: id,
        email: email.to_string(),
        role: role.to_string(),
        collection: collection.map(ToString::to_string),
        tv,
        exp,
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .map_err(|e| format!("JWT encode failed: {e}"))
}

pub fn create_jwt_with_options(
    id: Uuid,
    email: &str,
    role: &str,
    collection: Option<&str>,
    duration_hours: i64,
    secret: &str,
) -> Result<String, String> {
    create_jwt_with_version(id, email, role, collection, duration_hours, 1, secret)
}

#[allow(dead_code)]
pub fn create_jwt(admin_id: Uuid, email: &str, secret: &str) -> Result<String, String> {
    create_jwt_with_options(admin_id, email, "admin", None, 24, secret)
}

pub fn verify_jwt(token: &str, secret: &str) -> Result<AdminClaims, String> {
    decode::<AdminClaims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &Validation::default(),
    )
    .map(|data| data.claims)
    .map_err(|e| format!("Invalid token: {e}"))
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ActionClaims {
    pub sub: Uuid,
    pub email: String,
    pub collection: String,
    pub purpose: String,
    #[serde(default)]
    pub new_email: Option<String>,
    pub exp: usize,
}

pub fn create_action_token(
    id: Uuid,
    email: &str,
    collection: &str,
    purpose: &str,
    new_email: Option<&str>,
    secret: &str,
) -> Result<String, String> {
    let exp = (Utc::now() + Duration::hours(1)).timestamp() as usize;
    let claims = ActionClaims {
        sub: id,
        email: email.to_string(),
        collection: collection.to_string(),
        purpose: purpose.to_string(),
        new_email: new_email.map(ToString::to_string),
        exp,
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .map_err(|e| format!("Action token encode failed: {e}"))
}

pub fn verify_action_token(
    token: &str,
    expected_purpose: &str,
    expected_collection: &str,
    secret: &str,
) -> Result<ActionClaims, String> {
    let claims = decode::<ActionClaims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &Validation::default(),
    )
    .map(|data| data.claims)
    .map_err(|e| format!("Invalid or expired token: {e}"))?;
    if claims.purpose != expected_purpose || claims.collection != expected_collection {
        return Err("Token purpose or collection mismatch".to_string());
    }
    Ok(claims)
}
