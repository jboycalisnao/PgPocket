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
    pub exp: usize,
}

fn default_role() -> String {
    "admin".to_string()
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

pub fn create_jwt_with_options(
    id: Uuid,
    email: &str,
    role: &str,
    collection: Option<&str>,
    duration_hours: i64,
    secret: &str,
) -> Result<String, String> {
    let hours = duration_hours.max(1);
    let exp = (Utc::now() + Duration::hours(hours)).timestamp() as usize;
    let claims = AdminClaims {
        sub: id,
        email: email.to_string(),
        role: role.to_string(),
        collection: collection.map(ToString::to_string),
        exp,
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .map_err(|e| format!("JWT encode failed: {e}"))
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
