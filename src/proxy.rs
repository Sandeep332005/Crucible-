use crate::evidence;
use reqwest::blocking::Client;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;
use std::str::FromStr;

#[derive(Serialize)]
pub struct ProbeResult {
    pub op_id: String,
    pub url: String,
    pub method: String,
    pub status: u16,
    pub content_hash: String,
    pub size: usize,
    pub response_time_ms: f64,
}

pub fn send_and_store(
    method: &str,
    url: &str,
    headers: &[String],
    body: Option<&str>,
    session_dir: &Path,
) -> Result<ProbeResult, Box<dyn std::error::Error>> {
    let client = Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .danger_accept_invalid_certs(false)
        .build()?;

    let mut header_map = HeaderMap::new();
    for h in headers {
        if let Some((k, v)) = h.split_once(':') {
            let name = HeaderName::from_str(k.trim())?;
            let value = HeaderValue::from_str(v.trim())?;
            header_map.insert(name, value);
        }
    }

    let req = match method.to_uppercase().as_str() {
        "GET" => client.get(url),
        "POST" => client.post(url),
        "PUT" => client.put(url),
        "DELETE" => client.delete(url),
        "PATCH" => client.patch(url),
        "HEAD" => client.head(url),
        "OPTIONS" => client.request(reqwest::Method::OPTIONS, url),
        other => client.request(reqwest::Method::from_str(other)?, url),
    };

    let req = req.headers(header_map);
    let req = if let Some(b) = body {
        req.body(b.to_string())
    } else {
        req
    };

    let start = std::time::Instant::now();
    let resp = req.send()?;
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    let status = resp.status().as_u16();

    let resp_headers: HashMap<String, String> = resp
        .headers()
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();

    let resp_bytes = resp.bytes()?.to_vec();

    let mut hasher = Sha256::new();
    hasher.update(&resp_bytes);
    let content_hash = hex::encode(hasher.finalize());

    let op_id = format!("op_{}", &uuid::Uuid::new_v4().to_string()[..8]);

    evidence::save_body(session_dir, &op_id, &resp_bytes)?;
    evidence::save_meta(
        session_dir,
        &evidence::OpMeta {
            op_id: op_id.clone(),
            url: url.to_string(),
            method: method.to_uppercase(),
            status,
            content_hash: content_hash.clone(),
            size: resp_bytes.len(),
            timestamp: chrono::Utc::now().to_rfc3339(),
            headers: resp_headers,
            response_time_ms: elapsed_ms,
        },
    )?;

    Ok(ProbeResult {
        op_id,
        url: url.to_string(),
        method: method.to_uppercase(),
        status,
        content_hash,
        size: resp_bytes.len(),
        response_time_ms: elapsed_ms,
    })
}
