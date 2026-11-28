use crate::evidence;
use serde::Serialize;
use std::path::Path;

#[derive(Serialize)]
pub struct TriadResult {
    pub verdict: String,
    pub reason: String,
    pub pos_op: String,
    pub neg_op: String,
    pub test_op: String,
}

fn fingerprint(body: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(body);
    hex::encode(hasher.finalize())
}

fn reached_origin(headers: &std::collections::HashMap<String, String>, origin_markers: &[String]) -> bool {
    if origin_markers.is_empty() {
        return true;
    }
    for (key, _) in headers {
        let lower = key.to_lowercase();
        for marker in origin_markers {
            if lower.contains(marker) {
                return true;
            }
        }
    }
    false
}

pub fn evaluate(
    session_dir: &Path,
    pos_op: &str,
    neg_op: &str,
    test_op: &str,
    pos_marker: &str,
    target_marker: &str,
    origin_markers: &[String],
) -> Result<TriadResult, Box<dyn std::error::Error>> {
    let pos_meta = evidence::load_meta(session_dir, pos_op)?;
    let neg_meta = evidence::load_meta(session_dir, neg_op)?;
    let test_meta = evidence::load_meta(session_dir, test_op)?;

    let pos_body = evidence::load_body(session_dir, pos_op)?;
    let neg_body = evidence::load_body(session_dir, neg_op)?;
    let test_body = evidence::load_body(session_dir, test_op)?;

    let pos_text = String::from_utf8_lossy(&pos_body);
    let test_text = String::from_utf8_lossy(&test_body);

    let make = |verdict: &str, reason: &str| TriadResult {
        verdict: verdict.to_string(),
        reason: reason.to_string(),
        pos_op: pos_op.to_string(),
        neg_op: neg_op.to_string(),
        test_op: test_op.to_string(),
    };

    if !pos_text.contains(pos_marker) {
        return Ok(make("UNRESOLVED", "positive control failed: marker not found in positive response"));
    }

    let pos_fp = fingerprint(&pos_body);
    let neg_fp = fingerprint(&neg_body);
    if pos_fp == neg_fp {
        return Ok(make("UNRESOLVED", "endpoint returns identical responses for positive and negative controls"));
    }

    if !reached_origin(&test_meta.headers, origin_markers) {
        return Ok(make("UNRESOLVED", "test request blocked at edge/WAF, did not reach origin"));
    }

    if test_text.contains(target_marker) {
        return Ok(make("CONFIRMED", &format!(
            "target marker '{}' found in test response (status {})",
            target_marker, test_meta.status
        )));
    }

    let test_fp = fingerprint(&test_body);
    if test_fp == neg_fp {
        if !reached_origin(&neg_meta.headers, origin_markers) {
            return Ok(make("UNRESOLVED", "negative control blocked at edge/WAF, did not reach origin"));
        }
        return Ok(make("DISPROVEN", "test response identical to negative control"));
    }

    if test_meta.status == neg_meta.status && test_meta.status != pos_meta.status {
        if !reached_origin(&neg_meta.headers, origin_markers) {
            return Ok(make("UNRESOLVED", "negative control blocked at edge/WAF, did not reach origin"));
        }
        return Ok(make("DISPROVEN", &format!(
            "test status {} matches negative control, differs from positive {}",
            test_meta.status, pos_meta.status
        )));
    }

    if !test_text.contains(target_marker) {
        if test_meta.status == pos_meta.status {
            return Ok(make("DISPROVEN", &format!(
                "target marker '{}' absent from test response despite successful request (status {})",
                target_marker, test_meta.status
            )));
        }
        if test_meta.status >= 400 {
            return Ok(make("DISPROVEN", &format!(
                "target marker '{}' absent and test returned error status {}",
                target_marker, test_meta.status
            )));
        }
    }

    Ok(make("UNRESOLVED", "ambiguous response: does not match positive or negative control"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn test_reached_origin_empty_markers_always_true() {
        let headers = HashMap::new();
        let markers: Vec<String> = vec![];
        assert!(reached_origin(&headers, &markers));
    }

    #[test]
    fn test_reached_origin_with_marker_present() {
        let mut headers = HashMap::new();
        headers.insert("X-Backend-Server".to_string(), "app-worker-01".to_string());
        let markers = vec!["x-backend".to_string()];
        assert!(reached_origin(&headers, &markers));
    }

    #[test]
    fn test_reached_origin_blocked_at_waf() {
        let mut headers = HashMap::new();
        headers.insert("Server".to_string(), "cloudflare".to_string());
        let markers = vec!["x-backend-server".to_string(), "x-origin-id".to_string()];
        assert!(!reached_origin(&headers, &markers));
    }
}
