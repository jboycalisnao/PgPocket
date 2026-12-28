use chrono::Utc;
use hmac::{Hmac, Mac};
use reqwest::Client;
use sha2::{Digest, Sha256};

use crate::models::AppSettings;

type HmacSha256 = Hmac<Sha256>;

/// Validate a single path segment (collection name or record ID) to prevent path traversal.
pub fn sanitize_segment(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 128 || raw == "." || raw == ".." {
        return None;
    }
    if raw
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        Some(raw.to_string())
    } else {
        None
    }
}

/// Sanitize a filename while preserving a clean extension.
pub fn sanitize_filename(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches('.');
    if trimmed.is_empty() || trimmed.len() > 255 {
        return None;
    }
    let mut cleaned = String::with_capacity(trimmed.len());
    let mut prev_dot = false;
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            cleaned.push(ch);
            prev_dot = false;
        } else if ch == '.' {
            if !prev_dot {
                cleaned.push('.');
                prev_dot = true;
            }
        } else {
            cleaned.push('_');
            prev_dot = false;
        }
    }
    let final_name = cleaned.trim_matches('.').to_string();
    if final_name.is_empty() {
        None
    } else {
        Some(final_name)
    }
}

/// Detect MIME type from filename extension.
pub fn detect_mime_type(filename: &str) -> &'static str {
    let ext = filename
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml; charset=utf-8",
        "ico" => "image/x-icon",
        "avif" => "image/avif",
        "pdf" => "application/pdf",
        "txt" | "log" => "text/plain; charset=utf-8",
        "md" => "text/markdown; charset=utf-8",
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "csv" => "text/csv; charset=utf-8",
        "xml" => "application/xml; charset=utf-8",
        "zip" => "application/zip",
        "gz" => "application/gzip",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "ogg" => "audio/ogg",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        _ => "application/octet-stream",
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn s3_url_and_host(
    settings: &AppSettings,
    object_key: &str,
) -> Result<(String, String, String), String> {
    let endpoint = settings.s3_endpoint.trim().trim_end_matches('/');
    let bucket = settings.s3_bucket.trim().trim_matches('/');
    if endpoint.is_empty() || bucket.is_empty() {
        return Err("S3 endpoint and bucket must be configured".to_string());
    }
    let without_scheme = endpoint
        .strip_prefix("https://")
        .or_else(|| endpoint.strip_prefix("http://"))
        .unwrap_or(endpoint);
    let (host, base_path) = match without_scheme.split_once('/') {
        Some((h, p)) => (h.to_string(), format!("/{}", p.trim_matches('/'))),
        None => (without_scheme.to_string(), String::new()),
    };
    let canonical_uri = format!("{}/{}/{}", base_path, bucket, object_key.trim_start_matches('/'));
    let full_url = format!("{}{}", endpoint.trim_end_matches(&base_path), canonical_uri);
    Ok((full_url, host, canonical_uri))
}

fn sign_s3_headers(
    method: &str,
    host: &str,
    canonical_uri: &str,
    canonical_query: &str,
    payload: &[u8],
    settings: &AppSettings,
) -> Result<(String, String, String), String> {
    let access_key = settings.s3_access_key.trim();
    let secret_key = settings.s3_secret_key.trim();
    if access_key.is_empty() || secret_key.is_empty() {
        return Err("S3 access key and secret key must be configured".to_string());
    }
    let region = if settings.s3_region.trim().is_empty() {
        "us-east-1"
    } else {
        settings.s3_region.trim()
    };
    let now = Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_hash = sha256_hex(payload);

    let canonical_headers = format!(
        "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
        host, payload_hash, amz_date
    );
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method, canonical_uri, canonical_query, canonical_headers, signed_headers, payload_hash
    );

    let credential_scope = format!("{}/{}/s3/aws4_request", date_stamp, region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        amz_date,
        credential_scope,
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256(format!("AWS4{}", secret_key).as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        access_key, credential_scope, signed_headers, signature
    );
    Ok((authorization, amz_date, payload_hash))
}

pub async fn s3_put_object(
    settings: &AppSettings,
    object_key: &str,
    body: Vec<u8>,
    content_type: &str,
) -> Result<(), String> {
    let (url, host, uri) = s3_url_and_host(settings, object_key)?;
    let (auth, amz_date, payload_hash) = sign_s3_headers("PUT", &host, &uri, "", &body, settings)?;
    let client = Client::new();
    let res = client
        .put(&url)
        .header("Host", &host)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &payload_hash)
        .header("Authorization", &auth)
        .header("Content-Type", content_type)
        .body(body)
        .send()
        .await
        .map_err(|e| format!("S3 upload request failed: {e}"))?;
    if !res.status().is_success() {
        let status = res.status();
        let text = res.text().await.unwrap_or_default();
        return Err(format!("S3 upload failed ({status}): {text}"));
    }
    Ok(())
}

pub async fn s3_get_object(settings: &AppSettings, object_key: &str) -> Result<Option<Vec<u8>>, String> {
    let (url, host, uri) = s3_url_and_host(settings, object_key)?;
    let (auth, amz_date, payload_hash) = sign_s3_headers("GET", &host, &uri, "", b"", settings)?;
    let client = Client::new();
    let res = client
        .get(&url)
        .header("Host", &host)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &payload_hash)
        .header("Authorization", &auth)
        .send()
        .await
        .map_err(|e| format!("S3 download request failed: {e}"))?;
    if res.status().as_u16() == 404 {
        return Ok(None);
    }
    if !res.status().is_success() {
        let status = res.status();
        let text = res.text().await.unwrap_or_default();
        return Err(format!("S3 download failed ({status}): {text}"));
    }
    let bytes = res
        .bytes()
        .await
        .map_err(|e| format!("Failed reading S3 body: {e}"))?;
    Ok(Some(bytes.to_vec()))
}

pub async fn s3_delete_object(settings: &AppSettings, object_key: &str) -> Result<(), String> {
    let (url, host, uri) = s3_url_and_host(settings, object_key)?;
    let (auth, amz_date, payload_hash) = sign_s3_headers("DELETE", &host, &uri, "", b"", settings)?;
    let client = Client::new();
    let res = client
        .delete(&url)
        .header("Host", &host)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &payload_hash)
        .header("Authorization", &auth)
        .send()
        .await
        .map_err(|e| format!("S3 delete request failed: {e}"))?;
    if !res.status().is_success() && res.status().as_u16() != 404 {
        let status = res.status();
        let text = res.text().await.unwrap_or_default();
        return Err(format!("S3 delete failed ({status}): {text}"));
    }
    Ok(())
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].to_string())
}

pub async fn s3_list_objects(
    settings: &AppSettings,
    prefix: &str,
) -> Result<Vec<(String, u64, String)>, String> {
    let (base_url, host, uri) = s3_url_and_host(settings, "")?;
    let clean_uri = uri.trim_end_matches('/').to_string();
    let clean_url = base_url.trim_end_matches('/').to_string();
    let encoded_prefix = prefix.replace('/', "%2F");
    let canonical_query = format!("list-type=2&prefix={encoded_prefix}");
    let full_url = format!("{clean_url}?{canonical_query}");
    let (auth, amz_date, payload_hash) =
        sign_s3_headers("GET", &host, &clean_uri, &canonical_query, b"", settings)?;

    let client = Client::new();
    let res = client
        .get(&full_url)
        .header("Host", &host)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &payload_hash)
        .header("Authorization", &auth)
        .send()
        .await
        .map_err(|e| format!("S3 list request failed: {e}"))?;
    if !res.status().is_success() {
        let status = res.status();
        let text = res.text().await.unwrap_or_default();
        return Err(format!("S3 list failed ({status}): {text}"));
    }
    let body = res
        .text()
        .await
        .map_err(|e| format!("Failed reading S3 list response: {e}"))?;

    let mut out = Vec::new();
    let mut rest = body.as_str();
    while let Some(start) = rest.find("<Contents>") {
        let after = &rest[start + "<Contents>".len()..];
        let Some(end) = after.find("</Contents>") else {
            break;
        };
        let block = &after[..end];
        if let Some(key) = extract_xml_tag(block, "Key") {
            let size = extract_xml_tag(block, "Size")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let modified = extract_xml_tag(block, "LastModified").unwrap_or_default();
            out.push((key, size, modified));
        }
        rest = &after[end + "</Contents>".len()..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize_segment() {
        assert_eq!(sanitize_segment("users"), Some("users".into()));
        assert_eq!(sanitize_segment("abc-123_def"), Some("abc-123_def".into()));
        assert_eq!(sanitize_segment(".."), None);
        assert_eq!(sanitize_segment("."), None);
        assert_eq!(sanitize_segment("a/b"), None);
        assert_eq!(sanitize_segment(""), None);
    }

    #[test]
    fn test_sanitize_filename() {
        assert_eq!(sanitize_filename("avatar.png"), Some("avatar.png".into()));
        assert_eq!(sanitize_filename("..secret.png"), Some("secret.png".into()));
        assert_eq!(sanitize_filename("my file (1).pdf"), Some("my_file__1_.pdf".into()));
        assert_eq!(sanitize_filename("..."), None);
    }

    #[test]
    fn test_detect_mime_type() {
        assert_eq!(detect_mime_type("photo.JPG"), "image/jpeg");
        assert_eq!(detect_mime_type("doc.pdf"), "application/pdf");
        assert_eq!(detect_mime_type("data.json"), "application/json; charset=utf-8");
        assert_eq!(detect_mime_type("archive.bin"), "application/octet-stream");
    }

    #[test]
    fn test_s3_url_and_signing() {
        let mut settings: AppSettings = serde_json::from_str(
            r#"{"app_name":"PgPocket","app_url":"http://127.0.0.1:8090","token_duration_hours":168}"#,
        )
        .unwrap();
        settings.s3_enabled = true;
        settings.s3_endpoint = "https://s3.us-east-1.amazonaws.com".into();
        settings.s3_bucket = "my-bucket".into();
        settings.s3_region = "us-east-1".into();
        settings.s3_access_key = "AKIAEXAMPLE".into();
        settings.s3_secret_key = "secretkey".into();

        let (url, host, uri) = s3_url_and_host(&settings, "users/123/avatar.png").unwrap();
        assert_eq!(url, "https://s3.us-east-1.amazonaws.com/my-bucket/users/123/avatar.png");
        assert_eq!(host, "s3.us-east-1.amazonaws.com");
        assert_eq!(uri, "/my-bucket/users/123/avatar.png");

        let (auth, amz_date, payload_hash) =
            sign_s3_headers("PUT", &host, &uri, "", b"hello", &settings).unwrap();
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/"));
        assert!(amz_date.ends_with('Z'));
        assert_eq!(payload_hash.len(), 64);
    }
}
